"""Landing an on-card keyset (SIG/DEC/AUT) on the OpenPGP applet: `plan`/`apply`/`probe`
for a `landings`-kind target, and both recipes those answer for (ADR-0064, ADR-0065):
`generate-on-card`, which mints, and `copy-to-card`, which stages a copy of an already
vault-resident secret (`oct admin import`) without disturbing it.

**The model, per ADR-0075/ADR-0076.** `oct admin generate` mints one certificate per
invocation, unconditionally -- confirmed against `openpgp-card`'s own source
(`generate_key` sends `GENERATE ASYMMETRIC KEY PAIR`, `P1=0x80`, with no "already exists"
check anywhere in the card's own command surface or the tool wrapping it) and against
`gpg --check-sigs` on a real invocation's output (three good signatures: a primary
self-sig, and both subkey bindings). The SIG slot holds that certificate's *primary* --
minted as a certification key bearing `--userid` -- and DEC/AUT are its subkeys, bound by
the card's own PSO: COMPUTE DIGITAL SIGNATURE step. So this plugin's `certification`-
purpose, `hardware`-exposure credential is that primary, with an ordinary landing of its
own, and it is the *only* landing that may call `generate` -- `--userid` is the primary's
field alone, and `--no-dec`/`--no-aut` follow from which `encryption`/`authentication`
subkey credentials name this one through `certifiedBy` and land on the same device
(ADR-0075's co-residency rule is what makes that edge meaningful here: both secrets met
inside the card, at the moment `generate` ran). A subkey's own landing calls `generate`
never; it only ever observes the slot the primary's `generate` populated and commits its
own generation record. This is also why a `signing`-purpose credential's own
`generate-on-card` landing is refused outright (ADR-0070's SIG-collision refusal, and
ADR-0076's reason underneath it): the SIG slot is the keyset's primary, not a subkey, and
never-off-token signing under a declared identity wants `copy-to-card` under an offline
primary of its own token instead.

That is what removes the hazard the previous design confirmed rather than avoided: under
the earlier userids-correlated joint-generate scheme, any subkey's `apply` could remint
SIG as a side effect, reported `destructive` (ADR-0062) and gated on confirmation. Here no
subkey landing ever calls `generate`, so there is no step at which that could happen.

**The token is shared, and cryptid is a guest on it (ADR-0076).** A slot populated with no
record here is not a defect -- a token may carry keys from before cryptid, from another
tool, or for a purpose cryptid was never told about. A declared landing's populated slot
is *adopted*: committed as that landing's own generation without touching the card, the
same idiom every other `apply` in this plugin uses for its own credential. Material in a
slot nobody declared is reported, not touched: `verify` emits `undeclared-on-card-key`
(default `info`, ADR-0073). If the primary's own `generate` would write a slot that is
already populated and unrecorded, `apply` refuses rather than overwriting it -- the
remedy is reprovisioning the applet, a declared wipe (ADR-0056), because cryptid does not
overwrite what it did not make.
"""

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from ..manual import Command, Step
from . import scope, tool
from .constants import (
    APPLET,
    AUT_PROOF_UNSUPPORTED,
    BAD_SIGNATURES,
    CERT,
    COPY_TO_CARD,
    GENERATE_ON_CARD,
    KEY,
    LANDING_RECORD,
    OCT_ALGORITHMS,
    PROOF_SAMPLE,
    PURPOSE_IMPORT_FLAG,
    PURPOSE_SLOT,
    PURPOSE_TOUCH_SLOT,
)
from .errors import Refused


def resolve_identifier(serial: str) -> str:
    """The `oct --card` ident for the token reporting this `serial`.

    `oct list` never reports a serial at all -- `openpgp-card-tools`' own `ListCommand`
    carries only idents (`nixpkgs#openpgp-card-tools.src`, `src/output/list.rs`), text or
    JSON, with or without `--idents-only` -- so this asks `oct info` once per ident and
    reads the serial out of the application ID it reports, printed space-separated as
    `RID AID version manufacturer serial RFU`; the serial is the second-to-last group. A
    YubiKey's OpenPGP serial is the same integer as its USB serial, encoded there as four
    big-endian bytes -- unverified against a live card, the same caveat
    `plugin_yubikey.provision.resolve_identifier`'s own version carries, and for the same
    reason: none has been available to test against.

    `--output-format` is a flag on `oct` itself, before the subcommand, not one `list` or
    `info` accept on their own (confirmed the same way, against the same source) --
    `plugin_yubikey.provision.resolve_identifier` places it the other way and is wrong to;
    not fixed here, since this plugin owns no line of that file, but worth fixing there
    too.
    """
    listing = json.loads(tool.oct("--output-format", "json", "list", "--idents-only"))

    for ident in listing.get("idents", []):
        info = json.loads(tool.oct("--output-format", "json", "info", "--card", ident))
        groups = str(info.get("application_id", "")).split()

        if len(groups) >= 2 and str(int(groups[-2], 16)) == str(serial):
            return ident

    raise Refused(f"no oct card found with serial '{serial}'")


def status(identifier: str) -> dict[str, Any]:
    """`oct status` for one card -- read without a PIN, so `probe` and the read-only half
    of `plan`/`apply` stay touchless (task 03's own note; confirmed against
    `__git-ignored-legacy-files/oct-status-example.json`)."""
    return json.loads(
        tool.oct("--output-format", "json", "status", "--card", identifier)
    )


def check_landing_scope(
    target: dict[str, Any], schema: dict[str, Any]
) -> dict[str, Any]:
    """Refuse what this module does not implement, and fold the landing's own attributes
    together with the credential's -- the way `scope.check_scope` does for a lone
    credential, because a landing's `purpose`/`algorithm`/`userids` are the *credential's*,
    carried by reference (`landings.<credential>.<device>` names it, ADR-0064) rather than
    declared twice."""
    attributes = target["attributes"]
    recipe = attributes["recipe"]

    if recipe not in (GENERATE_ON_CARD, COPY_TO_CARD):
        raise Refused(f"'{target['name']}' selects an unknown recipe '{recipe}'")

    credential = schema.get("credentials", {}).get(attributes["credential"])

    if credential is None:
        raise Refused(
            f"'{target['name']}' names an undeclared credential '{attributes['credential']}'"
        )

    purpose = credential["purpose"]

    if purpose == "signing" and recipe == GENERATE_ON_CARD:
        raise Refused(
            f"'{target['name']}' lands a signing credential with `generate-on-card`; "
            "the OpenPGP applet's SIG slot holds the keyset's certification primary "
            "when generated, not a signing-purpose subkey -- `sq` cannot author the "
            "embedded backsig a resident signing subkey needs without both secrets in "
            "one place at the moment of minting (ADR-0070, ADR-0075, ADR-0076) -- land "
            "a certification-purpose credential instead, or use `copy-to-card` under "
            "an offline primary, which mints the backsig in the vault first"
        )

    if purpose not in PURPOSE_SLOT:
        raise Refused(
            f"'{target['name']}' lands a '{purpose}' credential; this plugin lands only "
            f"{', '.join(PURPOSE_SLOT)}"
        )

    # `generate-on-card` mints on the token itself, so its credential wears no vault
    # artifact of its own (ADR-0064's own corollary) and must declare `hardware` exposure.
    # `copy-to-card` stages a copy of material that already exists, so its credential must
    # be `offline` -- there has to be a vault-resident secret to copy from (ADR-0075's
    # residency vocabulary; this plugin's own module docstring).
    required_exposure = "hardware" if recipe == GENERATE_ON_CARD else "offline"

    if credential["exposure"] != required_exposure:
        raise Refused(
            f"'{target['name']}' selects '{recipe}' on a credential of exposure "
            f"'{credential['exposure']}'; that recipe applies only to a "
            f"'{required_exposure}'-exposure credential"
        )

    if credential["config"]["algorithm"] not in OCT_ALGORITHMS:
        known = ", ".join(sorted(OCT_ALGORITHMS))
        raise Refused(
            f"'{target['name']}' records algorithm '{credential['config']['algorithm']}', "
            f"which this plugin cannot land on card; it knows {known}"
        )

    if not attributes.get("serial"):
        raise Refused(
            f"'{target['name']}' lands on '{attributes['device']}', which declares no "
            "serial to scope this operation to a single physical token"
        )

    return {
        "recipe": recipe,
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": attributes["serial"],
        "purpose": purpose,
        "algorithm": credential["config"]["algorithm"],
        "userids": credential["config"]["userids"],
        "certified_by": credential["config"].get("certifiedBy"),
        "touch_policy": attributes["config"]["touchPolicy"],
    }


def keyset_members(schema: dict[str, Any], primary: str, device: str) -> dict[str, str]:
    """The `encryption`/`authentication` subkey credentials this keyset's `primary` mints
    jointly with itself: landed on the same `device` by `generate-on-card`, and naming
    `primary` through `certifiedBy` -- the declared edge ADR-0076 replaces the old
    userids-matching heuristic with (ADR-0009 forbids inferring composition). Keyed by
    purpose, valued by credential name."""
    found = {}

    for landing in schema.get("landings", {}).values():
        if (
            landing["type"] != "pgp"
            or landing["device"] != device
            or landing["recipe"] != GENERATE_ON_CARD
        ):
            continue

        credential = schema.get("credentials", {}).get(landing["credential"])

        if credential is None or credential["purpose"] not in (
            "encryption",
            "authentication",
        ):
            continue

        if credential["config"].get("certifiedBy") != primary:
            continue

        found[credential["purpose"]] = landing["credential"]

    return found


def declared_purposes(schema: dict[str, Any], device: str) -> set[str]:
    """Every `pgp` purpose this schema declares a `generate-on-card` landing for on
    `device`, regardless of which credential -- what `undeclared-on-card-key` (ADR-0076)
    checks an occupied slot against, so a purpose with its own declared landing is left to
    that landing's own `pgp-landing-*` findings rather than reported twice."""
    found = set()

    for landing in schema.get("landings", {}).values():
        if (
            landing["type"] != "pgp"
            or landing["device"] != device
            or landing["recipe"] != GENERATE_ON_CARD
        ):
            continue

        credential = schema.get("credentials", {}).get(landing["credential"])

        if credential is not None and credential["purpose"] in PURPOSE_SLOT:
            found.add(credential["purpose"])

    return found


def generate_command(
    identifier: str,
    output: Path,
    userids: list[str],
    algorithm: str,
    include_dec: bool,
    include_aut: bool,
) -> list[str]:
    """The `oct admin generate` argv. Built rather than run, so `plan` prints exactly what
    `apply` runs (ADR-0031). PIN placeholders match `tool.run_fd_paths`'s tokens -- `oct`
    takes the Admin PIN on `admin` itself and the User PIN on `generate`, two flags in two
    different places, confirmed against a live invocation rather than `--help`'s
    genuinely-ambiguous placement of them. `algorithm` is `generate`'s own trailing
    positional, not a `--algo` flag -- there is no such flag; confirmed against `oct admin
    generate --help` and by running the built argv against the hardware double, where
    `--algo` is rejected outright as an unknown argument."""
    argv = [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "generate",
        "--output",
        str(output),
        "--user-pin",
        "{user}",
    ]

    if not include_dec:
        argv.append("--no-dec")

    if not include_aut:
        argv.append("--no-aut")

    for userid in userids:
        argv += ["--userid", userid]

    argv.append(OCT_ALGORITHMS[algorithm])

    return argv


def import_command(
    identifier: str, keyfile: Path, purpose: str, fingerprint: str
) -> list[str]:
    """The `oct admin import` argv for `copy-to-card`. `--admin-pin` is `oct admin`'s own
    flag, same placement as `generate_command`'s; there is no `--user-pin` for import at
    all -- confirmed against `openpgp-card-tools`' own `commands/admin.rs`
    (`import_command` calls `util::verify_to_admin` and nothing else, no
    `ENTER_USER_PIN` on this path). Naming `fingerprint` on `PURPOSE_IMPORT_FLAG`'s flag
    for this landing's own purpose is what keeps a subkey's `key.pgp` -- which carries its
    `certifiedBy` primary's secret material too (`sq key subkey add`'s `--output` is the
    whole updated keyring) -- from importing more of the file than this one role."""
    return [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "import",
        PURPOSE_IMPORT_FLAG[purpose],
        fingerprint,
        str(keyfile),
    ]


def pubkey_command(identifier: str, userid: str) -> list[str]:
    """`oct pubkey`'s argv -- the live source `proof`'s binding check reads, in place of a
    persisted certificate this plugin has nowhere honest to keep one (a `hardware`-
    exposure credential wears no vault artifact of its own, this module's own docstring).
    Confirmed against the hardware double (task 03's own note): reconstructs the keyset's
    certificate live, from whatever key material the card currently holds, with a fresh,
    individually valid self-signature over the primary UID and every subkey binding each
    time it's called -- the User PIN alone authorizes it, no Admin session, and nothing on
    the card is touched (`oct pubkey` is a sibling of `admin`, not a subcommand of it).
    `--userid` is written into the reconstructed primary UID packet; only the credential's
    first declared userid has been exercised, not every one of them."""
    return [
        "oct",
        "pubkey",
        "--card",
        identifier,
        "--user-pin",
        "{user}",
        "--userid",
        userid,
    ]


def sign_command(identifier: str, data: Path) -> list[str]:
    """`oct sign detached`'s argv -- `proof`'s SIG functional check, over throwaway
    material (`constants.PROOF_SAMPLE`), verified against the live-reconstructed
    certificate via `sq verify`."""
    return [
        "oct",
        "sign",
        "--card",
        identifier,
        "--user-pin",
        "{user}",
        "detached",
        str(data),
    ]


def decrypt_command(identifier: str, data: Path) -> list[str]:
    """`oct decrypt`'s argv -- `proof`'s DEC functional check, round-tripping throwaway
    material `sq encrypt` sealed to the live-reconstructed certificate."""
    return ["oct", "decrypt", "--card", identifier, "--user-pin", "{user}", str(data)]


def touch_command(identifier: str, slot: str, policy: str) -> list[str]:
    """`oct admin touch`, scoped to the one slot this landing owns -- a sibling purpose's
    slot is not this landing's business to set (ADR-0066: touch policy belongs to the
    landing, not the applet). `--admin-pin` is `oct admin`'s own flag, same placement as
    `generate_command`'s/`import_command`'s -- `oct admin touch` needs it too, confirmed
    against a live invocation against the hardware double, where its absence fails with no
    controlling TTY to fall back to prompting on."""
    return [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "touch",
        "--key",
        slot,
        "--policy",
        policy,
    ]


def _record(generation: generations.Generation | None) -> dict[str, Any] | None:
    if generation is None:
        return None

    path = generation.path / LANDING_RECORD

    if not path.is_file():
        return None

    return json.loads(path.read_text())


def _decide(request: dict[str, Any]) -> dict[str, Any]:
    """The read-only half `plan` and `apply` share: what is on the card, what is already
    recorded, and which of the three shapes above this landing is. Touches only `oct
    status`, so it stays PIN-less (task 03's own note)."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    identifier = resolve_identifier(scoped["serial"])
    observed = status(identifier)

    slot_key, skip_flag = PURPOSE_SLOT[scoped["purpose"]]
    slot = observed.get(slot_key) or {}
    fingerprint = slot.get("fingerprint")

    box = scope.public_artifact(home, target["name"])
    recorded_generation = generations.current(box)
    recorded = _record(recorded_generation)

    if (
        fingerprint is not None
        and recorded is not None
        and recorded.get("fingerprint") == fingerprint
    ):
        return {
            "shape": "noop",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "box": box,
            "current": recorded_generation,
        }

    if fingerprint is not None and recorded is None:
        return {
            "shape": "adopt",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "slot": slot,
            "box": box,
        }

    if fingerprint is not None and recorded is not None:
        # Drifted: the card no longer carries the key this landing's own record names.
        # Not this function's problem to fix -- `probe` reports it, `apply` refuses,
        # exactly the "stale landing" case schema.md already describes (a credential
        # rotated while one of several tokens was in a drawer).
        return {
            "shape": "drifted",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "recorded": recorded,
        }

    # The slot is empty. `copy-to-card` stages the credential's own vault-resident secret
    # rather than minting anything -- a single import, never joint with a sibling subkey
    # the way `generate-on-card`'s primary is (that joint shape is co-residency's own
    # mechanism, ADR-0075/ADR-0076; `copy-to-card` is the other residency this plugin
    # publishes, and each landing of it stands alone).
    if scoped["recipe"] == COPY_TO_CARD:
        secret = generations.current(scope.secret_artifact(home, scoped["credential"]))

        if secret is None or not (secret.path / KEY).is_file():
            raise Refused(
                f"'{target['name']}' names credential '{scoped['credential']}', which has "
                "no vault-resident secret key to copy yet -- apply the credential itself "
                "first"
            )

        public = generations.current(scope.public_artifact(home, scoped["credential"]))

        if public is None or not (public.path / CERT).is_file():
            raise Refused(
                f"'{target['name']}' names credential '{scoped['credential']}', which has "
                "no certificate to read a fingerprint from yet -- apply the credential "
                "itself first"
            )

        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            # The *landed key's* fingerprint, not the certificate's own --
            # `import_command` names it to `--dec-fp`/`--sig-fp`/`--aut-fp`, which is
            # `oct`'s way of saying which key out of the file to upload, and for a
            # subkey credential that is never the primary
            # (`scope.purpose_fingerprint`'s own note).
            fingerprint = scope.purpose_fingerprint(
                work, public.path / CERT, scoped["purpose"]
            )

        return {
            "shape": "import",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "box": box,
            "keyfile": secret.path / KEY,
            "fingerprint": fingerprint,
        }

    # The slot is empty. Only the keyset's primary (`certification` purpose) may mint --
    # a subkey's own landing never calls `generate` (this module's docstring, ADR-0076), so
    # for anything else there is nothing this landing can do but wait on its primary.
    if scoped["purpose"] != "certification":
        raise Refused(
            f"'{target['name']}' is not on {identifier} yet, and this landing never "
            "mints on-card material itself -- "
            + (
                f"land its certifiedBy primary '{scoped['certified_by']}' on "
                f"'{scoped['device']}' first"
                if scoped["certified_by"]
                else "land this device's certification primary first, or declare a "
                "certifiedBy naming it"
            )
        )

    members = keyset_members(schema, scoped["credential"], scoped["device"])
    include_dec = "encryption" in members
    include_aut = "authentication" in members

    occupied = []

    for purpose, present in (
        ("encryption", include_dec),
        ("authentication", include_aut),
    ):
        if not present:
            continue

        member_slot_key, _ = PURPOSE_SLOT[purpose]

        if (observed.get(member_slot_key) or {}).get("fingerprint") is not None:
            occupied.append(members[purpose])

    if occupied:
        return {
            "shape": "occupied",
            "scoped": scoped,
            "identifier": identifier,
            "occupied": occupied,
        }

    return {
        "shape": "generate",
        "scoped": scoped,
        "identifier": identifier,
        "observed": observed,
        "box": scope.public_artifact(home, target["name"]),
        "include_dec": include_dec,
        "include_aut": include_aut,
    }


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do, from the same read-only decision `apply` makes -- `oct
    status` is PIN-less, so unlike a lone credential's `plan`, this never has to guess at
    the generative case (docs/plugins.md#what-plan-may-say)."""
    decision = _decide(request)
    scoped = decision["scoped"]

    device = scoped["device"]
    proof_requires = ["vault-unlocked", {"pin": f"{device}.{APPLET}.user"}]

    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            # A standalone `cryptid proof` on an adopted landing still runs
            # `landing_proof` (ADR-0030) -- and, per ADR-0044, `run_proof`'s own PIN
            # delivery is driven by `plan`'s `requires`, not a step core schedules on
            # `proof`'s behalf, so this has to declare proof's touch even though nothing
            # here is generative. `landing_apply` gates on the same call before it commits
            # the adoption (below).
            "requires": proof_requires,
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"adopt the {scoped['purpose']} key already on "
                        f"{decision['identifier']}, minted outside this apply"
                    ),
                }
            ],
        }

    if decision["shape"] == "drifted":
        raise Refused(
            f"'{request['target']['name']}' recorded {decision['recorded']['fingerprint']} "
            f"but {decision['identifier']} now reports a different key; this needs "
            "investigation, not a plan"
        )

    if decision["shape"] == "occupied":
        raise Refused(
            f"{decision['identifier']} already carries unrecorded material in the slot(s) "
            f"generating this keyset would write ({', '.join(decision['occupied'])}); "
            "cryptid will not overwrite what it did not make -- reprovision the applet "
            "(a declared wipe, ADR-0056) first"
        )

    if decision["shape"] == "import":
        return {
            # The User PIN here is `landing_apply`'s own proof gate's, not `import`'s own
            # (`import_command` needs only the Admin PIN) -- ADR-0044's rule again.
            "requires": [
                "vault-unlocked",
                {"pin": f"{device}.{APPLET}.admin"},
                {"pin": f"{device}.{APPLET}.user"},
            ],
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"copy the vault-resident {scoped['purpose']} key from "
                        f"'{scoped['credential']}' onto {device}"
                    ),
                }
            ],
        }

    summary = f"generate a {scoped['algorithm']} certification primary on {device}"

    extra = [
        purpose
        for purpose, want in (
            ("encryption", decision["include_dec"]),
            ("authentication", decision["include_aut"]),
        )
        if want
    ]
    if extra:
        summary += f", jointly with {', '.join(extra)}"

    action: dict[str, Any] = {"kind": "generative", "summary": summary}

    return {
        "requires": [
            "vault-unlocked",
            {"pin": f"{device}.{APPLET}.admin"},
            {"pin": f"{device}.{APPLET}.user"},
        ],
        "actions": [action],
    }


def _pin(request: dict[str, Any], device: str, role: str) -> str:
    key = f"pin:{device}.{APPLET}.{role}"
    delivered = request.get("secrets", {})

    if key not in delivered:
        raise Refused(f"{key} was not delivered; apply cannot authenticate to the card")

    with os.fdopen(delivered[key], "rb") as stream:
        return stream.read().decode()


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Land the subkey, or adopt/no-op per `_decide` -- never generative and destructive
    at once without `destructive` said out loud (ADR-0062)."""
    decision = _decide(request)
    scoped = decision["scoped"]
    target = request["target"]

    if decision["shape"] == "noop":
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already landed as {decision['current'].name}",
        }

    if decision["shape"] == "drifted":
        raise Refused(
            f"'{target['name']}' recorded {decision['recorded']['fingerprint']} but "
            f"{decision['identifier']} now reports a different key; this needs "
            "investigation, not an apply"
        )

    if decision["shape"] == "occupied":
        raise Refused(
            f"{decision['identifier']} already carries unrecorded material in the slot(s) "
            f"generating this keyset would write ({', '.join(decision['occupied'])}); "
            "cryptid will not overwrite what it did not make -- reprovision the applet "
            "(a declared wipe, ADR-0056) first"
        )

    if decision["shape"] == "adopt":
        slot = decision["slot"]
        written = generations.now()
        with generations.stage(decision["box"], written=written) as staged:
            # ADR-0044's gate, extended to adoption: material this landing did not mint
            # itself is still material this landing is about to start vouching for, and
            # ADR-0030 exists precisely to catch a subkey that looks fine but is bound to
            # the wrong primary -- adopting it unproved would record trust cryptid never
            # checked. `landing_proof` re-derives everything it needs itself; nothing from
            # `decision` is passed in.
            proved = landing_proof(request)

            if proved["result"] != "proved":
                raise Refused(
                    f"'{target['name']}' is on {decision['identifier']} but failed proof, "
                    f"so it was not adopted: {proved['reason']}"
                )

            (staged.path / LANDING_RECORD).write_text(
                json.dumps(
                    {
                        "fingerprint": slot.get("fingerprint"),
                        "algorithm": slot.get("algorithm"),
                        "touch_policy": slot.get("touch_policy"),
                    }
                )
            )
            committed = staged.commit()

        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"adopted the {scoped['purpose']} key already on "
                        f"{decision['identifier']} as {committed.name}"
                    ),
                }
            ],
        }

    if decision["shape"] == "import":
        device = scoped["device"]
        admin_pin = _pin(request, device, "admin")
        slot_key, _ = PURPOSE_SLOT[scoped["purpose"]]

        with generations.stage(decision["box"]) as staged:
            argv = import_command(
                decision["identifier"],
                decision["keyfile"],
                scoped["purpose"],
                decision["fingerprint"],
            )
            tool.run_fd_paths(argv, {"{admin}": admin_pin})

            observed_after = status(decision["identifier"])
            slot = observed_after.get(slot_key) or {}

            if slot.get("fingerprint") is None:
                raise Refused(
                    f"oct admin import ran, but {decision['identifier']} still reports "
                    f"no {scoped['purpose']} key; nothing was recorded. The slot's key "
                    "material was already imported onto the device -- this cannot be "
                    "undone by cryptid, only by re-provisioning the slot"
                )

            # ADR-0011/ADR-0044's "generate, prove, then commit" gate: proved before
            # `staged.commit()`, inside the same stage the import itself ran in, so a
            # failure discards this landing's own record (the import to the card cannot
            # be undone, and ADR-0044 does not ask it to be -- only the record of trust
            # this plugin is about to make is still reversible at this point).
            proved = landing_proof(request)

            if proved["result"] != "proved":
                raise Refused(
                    f"'{target['name']}' was imported onto {decision['identifier']} but "
                    f"failed proof, so nothing was recorded: {proved['reason']}. The "
                    "slot's key material was already imported onto the device -- this "
                    "cannot be undone by cryptid, only by re-provisioning the slot"
                )

            (staged.path / LANDING_RECORD).write_text(
                json.dumps(
                    {
                        "fingerprint": slot.get("fingerprint"),
                        "algorithm": slot.get("algorithm"),
                        "touch_policy": slot.get("touch_policy"),
                    }
                )
            )

            tool.run_fd_paths(
                touch_command(
                    decision["identifier"],
                    PURPOSE_TOUCH_SLOT[scoped["purpose"]],
                    scoped["touch_policy"],
                ),
                {"{admin}": admin_pin},
            )

            committed = staged.commit()

        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"copied {slot.get('fingerprint')} onto "
                        f"{decision['identifier']} as {committed.name}"
                    ),
                }
            ],
            "observed": {"fingerprint": slot.get("fingerprint")},
        }

    # decision["shape"] == "generate"
    device = scoped["device"]
    admin_pin = _pin(request, device, "admin")
    user_pin = _pin(request, device, "user")

    slot_key, _ = PURPOSE_SLOT[scoped["purpose"]]

    with generations.stage(decision["box"]) as staged:
        output = staged.path / "generate.pgp"
        argv = generate_command(
            decision["identifier"],
            output,
            scoped["userids"],
            scoped["algorithm"],
            decision["include_dec"],
            decision["include_aut"],
        )
        tool.run_fd_paths(argv, {"{admin}": admin_pin, "{user}": user_pin})

        observed_after = status(decision["identifier"])
        slot = observed_after.get(slot_key) or {}

        if slot.get("fingerprint") is None:
            raise Refused(
                f"oct admin generate ran, but {decision['identifier']} still reports no "
                f"{scoped['purpose']} key; nothing was recorded. The slot's key material "
                "was already generated on the device -- this cannot be undone by "
                "cryptid, only by re-provisioning the slot"
            )

        # `export` (ADR-0049's ceiling, `describe`'s own docstring: "touchless") has no
        # PIN to spend reconstructing a certificate live the way `landing_proof`'s own
        # `oct pubkey` readback does below -- so this landing's box needs its own
        # persisted `cert.pgp`, the same artifact a lone credential's `mint` already
        # leaves behind, or `verbs.export` has nothing to read for as long as this
        # landing exists (age's own `landing_apply` had the identical gap for
        # `recipient.txt`, fixed the same way: `8ba0930`). `output` is exactly that
        # certificate -- `oct admin generate --output`'s own armored, self-certified
        # `cert.save(true, ...)`, confirmed against `openpgp-card-tools`' `commands/
        # admin.rs::generate_command` -- so it is renamed into place rather than
        # discarded.
        output.rename(staged.path / CERT)

        # Same gate as the `import` shape above -- proved before this landing's own
        # record commits, reusing `landing_proof`'s live `oct pubkey` readback rather
        # than the persisted `cert.pgp` just written above (a fresh card readback catches
        # drift a stale file could not, see `pubkey_command`'s own docstring). `user_pin`
        # was already read above for `oct admin generate` itself -- its fd is one-shot,
        # so it's handed through rather than asked for again.
        proved = landing_proof(request, user_pin=user_pin)

        if proved["result"] != "proved":
            raise Refused(
                f"'{target['name']}' was generated on {decision['identifier']} but failed "
                f"proof, so nothing was recorded: {proved['reason']}. The slot's key "
                "material was already generated on the device -- this cannot be undone "
                "by cryptid, only by re-provisioning the slot"
            )

        (staged.path / LANDING_RECORD).write_text(
            json.dumps(
                {
                    "fingerprint": slot.get("fingerprint"),
                    "algorithm": slot.get("algorithm"),
                    "touch_policy": slot.get("touch_policy"),
                }
            )
        )

        tool.run_fd_paths(
            touch_command(
                decision["identifier"],
                PURPOSE_TOUCH_SLOT[scoped["purpose"]],
                scoped["touch_policy"],
            ),
            {"{admin}": admin_pin},
        )

        committed = staged.commit()

    summary = f"generated {slot.get('fingerprint')} on {decision['identifier']} as {committed.name}"
    action: dict[str, Any] = {"kind": "generative", "summary": summary}

    return {
        "requires": [],
        "actions": [action],
        "observed": {"fingerprint": slot.get("fingerprint")},
    }


def landing_proof(
    request: dict[str, Any], *, user_pin: str | None = None
) -> dict[str, Any]:
    """Prove a landing per ADR-0030: certification binding, plus a per-purpose function
    check that spends one touch (`oct sign`/`oct decrypt`). AUT gets binding only, per
    ADR-0077 -- `constants.AUT_PROOF_UNSUPPORTED` names the skipped functional half
    explicitly rather than a silent pass or a crash.

    Binding is checked two different ways, chosen by `recipe` rather than `purpose`,
    because that is what determines whether the certification primary is co-resident
    (ADR-0075/ADR-0076):

    - `generate-on-card`: the primary's secret is on the same card (jointly minted, or
      the primary's own landing), so the card can always reconstruct a fresh, live,
      individually-valid certificate itself -- read via `oct pubkey` (this module's own
      note on why nothing is persisted for this instead).
    - `copy-to-card`: the primary is `offline` (ADR-0075's residency vocabulary) --
      never on this card, sometimes on no card at all -- so `oct pubkey` cannot
      reconstruct a self-signature there is no primary secret present to make. Nothing
      is lost by that: the binding this landing vouches for was already made for real,
      once, by `mint_subkey` (`sq key subkey add`, run with the primary's actual secret
      key) or by `mint` for a copied primary, and persists as the credential's own
      vault-resident certificate for as long as the credential does -- so this reads
      *that* certificate instead of asking the card to reconstruct one, and treats a
      match between its subkey packet and the card's own reported fingerprint as the
      binding proof.

    Called both from `verbs.proof` directly, and from `landing_apply`'s own generative/
    import shapes before they commit (ADR-0011/ADR-0044's "generate, prove, then commit"
    gate) -- so this never itself commits or stages anything, only reads and spends PIN
    touches, the same shape core expects any `proof` verb to have.

    `user_pin` lets a caller that already read the User PIN's own delivered fd (the
    `generate` shape reads it once for `oct admin generate` itself) hand the value
    through instead of asking `_pin` to read the same one-shot fd a second time -- each
    `pin:` secret is a pipe, readable exactly once (`plugins.deliver`'s own docstring).
    """
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    identifier = resolve_identifier(scoped["serial"])

    slot_key, _ = PURPOSE_SLOT[scoped["purpose"]]
    slot = (status(identifier).get(slot_key)) or {}
    fingerprint = slot.get("fingerprint")

    if fingerprint is None:
        return {
            "result": "failed",
            "reason": f"'{target['name']}' is not on {identifier} yet; there is nothing to prove",
        }

    live_reconstruction = scoped["recipe"] == GENERATE_ON_CARD
    vault_pubkey_path: Path | None = None

    if live_reconstruction:
        # `oct pubkey --userid` writes into the *primary's* UID packet, regardless of
        # which slot is being proved -- a subkey's own credential legitimately declares
        # no userids of its own (only a `certification`-purpose credential is required
        # to, per `scope.check_scope`), so a subkey landing's proof has to borrow its
        # certifying primary's userids instead of its own.
        if scoped["purpose"] == "certification":
            userids = scoped["userids"]
        else:
            primary = schema.get("credentials", {}).get(scoped["certified_by"] or "")
            userids = (primary or {}).get("config", {}).get("userids")

        if not userids:
            return {
                "result": "failed",
                "reason": (
                    f"'{target['name']}' has no certification primary's userids to "
                    "reconstruct a certificate under"
                ),
            }
    else:
        home = Home(Path(request["home"]["root"]))
        public = generations.current(scope.public_artifact(home, scoped["credential"]))

        if public is None or not (public.path / CERT).is_file():
            return {
                "result": "failed",
                "reason": (
                    f"'{target['name']}' names credential '{scoped['credential']}', "
                    "which has no vault-resident certificate to prove this card's key "
                    "against yet"
                ),
            }

        vault_pubkey_path = public.path / CERT

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        scratch_path = Path(scratch)
        work = scratch_path / "sq-home"
        work.mkdir()

        if live_reconstruction:
            if user_pin is None:
                user_pin = _pin(request, scoped["device"], "user")

            pubkey_path = scratch_path / "pubkey.pgp"

            try:
                pubkey_path.write_text(
                    tool.run_fd_paths(
                        pubkey_command(identifier, userids[0]), {"{user}": user_pin}
                    )
                )
            except Refused as failure:
                return {
                    "result": "failed",
                    "reason": f"could not read {identifier}'s certificate back: {failure}",
                }
        else:
            assert vault_pubkey_path is not None
            pubkey_path = vault_pubkey_path

        prose = tool.sq(work, "inspect", str(pubkey_path))

        if fingerprint.lower() not in prose.lower():
            return {
                "result": "failed",
                "reason": (
                    f"{identifier}'s reconstructed certificate carries no key matching "
                    f"{fingerprint}; the readback and the slot disagree"
                ),
            }

        bad = BAD_SIGNATURES.search(prose)
        if bad and int(bad.group(1)) > 0:
            return {
                "result": "failed",
                "reason": (
                    f"{identifier}'s reconstructed certificate carries {bad.group(1)} "
                    "invalid binding signature(s); certification does not actually bind"
                ),
            }

        binding = f"{fingerprint} is bound by a valid certification on {identifier}"

        if scoped["purpose"] == "authentication":
            return {"result": "proved", "reason": f"{binding}; {AUT_PROOF_UNSUPPORTED}"}

        sample = scratch_path / "sample"
        sample.write_bytes(PROOF_SAMPLE)

        if user_pin is None:
            user_pin = _pin(request, scoped["device"], "user")

        if scoped["purpose"] in ("certification", "signing"):
            signature = scratch_path / "sample.sig"

            try:
                signature.write_text(
                    tool.run_fd_paths(
                        sign_command(identifier, sample), {"{user}": user_pin}
                    )
                )
                tool.sq(
                    work,
                    "verify",
                    "--signer-file",
                    str(pubkey_path),
                    "--signature-file",
                    str(signature),
                    str(sample),
                )
            except Refused as failure:
                return {
                    "result": "failed",
                    "reason": f"{identifier}'s SIG key failed to sign or verify: {failure}",
                }

            return {
                "result": "proved",
                "reason": f"{binding}; a real signature verified",
            }

        # scoped["purpose"] == "encryption"
        encrypted = scratch_path / "sample.enc"

        gnupg = scratch_path / "gnupg"
        gnupg.mkdir(mode=0o700)

        try:
            # `gpg`, not `sq`, and only here: `sq encrypt` emits a v6 PKESK to any
            # `sq`-generated certificate, which `oct decrypt` cannot read at all --
            # `tool.gpg_invocation`'s own docstring has the whole finding. Armored
            # output (`--armor`) so this stays the text `run` hands back.
            encrypted.write_text(
                tool.gpg(
                    gnupg,
                    "--armor",
                    "--recipient-file",
                    str(pubkey_path),
                    "--encrypt",
                    "--output",
                    "-",
                    str(sample),
                )
            )
            decrypted = tool.run_fd_paths(
                decrypt_command(identifier, encrypted), {"{user}": user_pin}
            )
        except Refused as failure:
            return {
                "result": "failed",
                "reason": f"{identifier}'s DEC key failed to decrypt: {failure}",
            }

        if decrypted.encode() != PROOF_SAMPLE:
            return {
                "result": "failed",
                "reason": (
                    f"{identifier} decrypted something other than what was encrypted to it"
                ),
            }

        return {"result": "proved", "reason": f"{binding}; a real round trip decrypted"}


def landing_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to reach a landed slot with cryptid gone: what `oct` (and, for AUT, `gpg`) do
    with no PIN plumbing behind them (ADR-0032/task 06). Unlike a lone credential's
    `recover`, a landing wears **no stub of its own** -- `hardware` exposure means the
    OpenPGP applet's slot is the only copy there ever was, so this reads `oct status`'s
    fingerprint back live rather than naming a vault artifact.

    A signing-purpose credential is never landed here (`check_landing_scope` refuses it),
    so this never has to answer for that; what it does answer for is the certification
    primary itself. If it names no `meta.recovery` pair, losing the card loses it for
    real -- `protocol.md`'s backup rule (a lost signing key is replaced, not restored)
    applies to a certification primary the same way, and this says so as a positive
    instruction (task 06's own `[!IMPORTANT]`) rather than staying silent.
    """
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    credential = schema.get("credentials", {}).get(scoped["credential"], {})

    identifier = resolve_identifier(scoped["serial"])
    observed_status = status(identifier)
    slot_key, _ = PURPOSE_SLOT[scoped["purpose"]]
    slot = observed_status.get(slot_key) or {}
    fingerprint = slot.get("fingerprint")

    if fingerprint is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been landed yet",
                    body=(
                        "This landing is declared but its slot is empty, so there is "
                        "nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"This credential wears no vault artifact of its own -- {identifier}'s "
            f"{scoped['purpose']} slot is the only copy. `oct status` reads its "
            "fingerprint, algorithm, and touch policy without a PIN."
        ),
        commands=(Command(("oct", "status", "--card", identifier)),),
    )

    if scoped["purpose"] == "certification":
        userids = scoped["userids"]
    else:
        primary = schema.get("credentials", {}).get(scoped["certified_by"] or "", {})
        userids = primary.get("config", {}).get("userids") or []

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "`oct pubkey` reconstructs a fresh, individually valid certificate live "
            f"from whatever {identifier} currently holds -- the User PIN authorizes it, "
            f"nothing else -- and it carries the fingerprint {fingerprint}."
        ),
        commands=(
            Command(
                ("oct", "pubkey", "--card", identifier, "--userid", userids[0])
                if userids
                else ("oct", "pubkey", "--card", identifier),
                "prompts for the User PIN",
            ),
        ),
    )

    if scoped["purpose"] == "certification":
        use = Step(
            title=f"{name}: use it",
            body=(
                "`oct sign detached` signs directly off the card's SIG slot -- the User "
                "PIN authorizes it, and touch policy applies as declared."
            ),
            commands=(
                Command(
                    ("oct", "sign", "--card", identifier, "detached", "FILE"),
                    "prompts for the User PIN",
                ),
            ),
        )
    elif scoped["purpose"] == "encryption":
        use = Step(
            title=f"{name}: use it",
            body=(
                "`oct decrypt` reads directly off the card's DEC slot -- the User PIN "
                "authorizes it, and touch policy applies as declared."
            ),
            commands=(
                Command(
                    ("oct", "decrypt", "--card", identifier, "FILE"),
                    "prompts for the User PIN",
                ),
            ),
        )
    else:
        # scoped["purpose"] == "authentication"
        use = Step(
            title=f"{name}: use it",
            body=(
                "`oct` has no direct AUT invocation; the OpenPGP card's AUT slot is used "
                "through `gpg-agent`'s own ssh support once the card is registered with "
                "`gpg --card-status`."
            ),
            commands=(Command(("gpg", "--card-status")),),
        )

    steps = [where, read, use]

    recovery_name = credential.get("meta", {}).get("recovery")

    if recovery_name:
        steps.append(
            Step(
                title=f"{name}: if {identifier} is gone",
                body=(
                    f"'{recovery_name}' is declared as this credential's break-glass "
                    "pair; use its own recovery instructions instead of trying to "
                    "reconstruct this one."
                ),
            )
        )
    elif scoped["purpose"] == "certification":
        steps.append(
            Step(
                title=f"{name}: if {identifier} is gone",
                body=(
                    "Not recoverable -- by design. A lost certification primary is "
                    "replaced, not restored: mint a new keyset and have every "
                    "correspondent who certified this one certify the new one instead "
                    "of trying to reconstruct the lost secret."
                ),
            )
        )

    return {"steps": [step.emit() for step in steps]}


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of one landing: what `oct status` reports for this slot, against
    what was last recorded here. PIN-less, like the credential plugin's own `probe`."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    identifier = resolve_identifier(scoped["serial"])
    observed_status = status(identifier)
    slot_key, _ = PURPOSE_SLOT[scoped["purpose"]]
    slot = observed_status.get(slot_key) or {}

    box = scope.public_artifact(home, target["name"])
    current = generations.current(box)
    recorded = _record(current)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "fingerprint": slot.get("fingerprint"),
        "algorithm": slot.get("algorithm"),
        "touch_policy": slot.get("touch_policy"),
    }

    findings: list[dict[str, str]] = []

    if recorded is None and slot.get("fingerprint") is not None:
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"{identifier} carries a {scoped['purpose']} key this plugin has no "
                    "record of; apply will adopt it"
                ),
                "name": "pgp-landing-unrecorded",
            }
        )
    elif recorded is not None and recorded.get("fingerprint") != slot.get(
        "fingerprint"
    ):
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"recorded {recorded.get('fingerprint')} but {identifier} reports "
                    f"{slot.get('fingerprint')}; this needs investigation, not an apply"
                ),
                "name": "pgp-landing-mismatch",
            }
        )
    elif recorded is not None:
        findings.append(
            {
                "level": "ok",
                "message": f"matches the key recorded in {current.name}",
                "name": "pgp-landing-matches",
            }
        )

        if scoped["touch_policy"] != slot.get("touch_policy"):
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"declares touch policy '{scoped['touch_policy']}' but "
                        f"{identifier} reports '{slot.get('touch_policy')}'"
                    ),
                    "name": "pgp-touch-policy-drift",
                }
            )

    if scoped["purpose"] == "certification":
        findings += undeclared_on_card_keys(
            schema, scoped["device"], identifier, observed_status
        )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": slot.get("fingerprint") is not None},
        "findings": findings,
    }


def undeclared_on_card_keys(
    schema: dict[str, Any],
    device: str,
    identifier: str,
    observed_status: dict[str, Any],
) -> list[dict[str, str]]:
    """DEC/AUT slots this device's `oct status` reports material in, that no landing on
    `device` declares (ADR-0076) -- checked once, from the keyset primary's own `probe`,
    so a purpose that *does* have a declared landing is left entirely to that landing's own
    `pgp-landing-*` findings instead of being reported twice."""
    declared = declared_purposes(schema, device)
    findings = []

    for purpose in ("encryption", "authentication"):
        if purpose in declared:
            continue

        slot_key, _ = PURPOSE_SLOT[purpose]
        slot = observed_status.get(slot_key) or {}
        fingerprint = slot.get("fingerprint")

        if fingerprint is None:
            continue

        findings.append(
            {
                "level": "info",
                "message": (
                    f"{identifier} carries a {purpose} key ({fingerprint}) no landing on "
                    f"'{device}' declares; cryptid did not put it there and will not "
                    "touch it"
                ),
                "name": "undeclared-on-card-key",
            }
        )

    return findings
