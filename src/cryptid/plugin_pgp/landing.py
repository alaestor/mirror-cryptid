"""Landing an on-card keyset (SIG/DEC/AUT) on the OpenPGP applet: `plan`/`apply`/`probe`."""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manual import Command, Step
from . import scope, tool
from .constants import (
    APPLET,
    AUT_PROOF_UNSUPPORTED,
    BAD_SIGNATURES,
    CERT,
    COPY_TO_CARD,
    FIELDS,
    GENERATE_ON_CARD,
    KEY,
    LANDING_RECORD,
    OCT_ALGORITHMS,
    PROOF_SAMPLE,
    PURPOSE_IMPORT_FLAG,
    PURPOSE_KEY_FLAG,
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
    YubiKey reports the same decimal digits as its USB serial, with leading zeroes in
    the application ID. This was checked against two attached cards.

    `--output-format` is a flag on `oct` itself, before the subcommand.
    """
    listing = json.loads(tool.oct("--output-format", "json", "list", "--idents-only"))

    for ident in listing.get("idents", []):
        info = json.loads(tool.oct("--output-format", "json", "info", "--card", ident))
        groups = str(info.get("application_id", "")).split()

        if (
            len(groups) >= 2
            and groups[-2].isdigit()
            and str(int(groups[-2])) == str(serial)
        ):
            return ident

    raise Refused(f"no oct card found with serial '{serial}'")


def status(identifier: str) -> dict[str, Any]:
    """`oct status` for one card -- read without a PIN, so `probe` and the read-only half
    of `plan`/`apply` stay touchless."""
    observed = json.loads(
        tool.oct("--output-format", "json", "status", "--card", identifier)
    )
    # oct prints lowercase hex; use the same canonical form as sq for comparisons
    # and records. This does not change which key a fingerprint identifies.
    for key in {slot for slot, _ in PURPOSE_SLOT.values()}:
        slot = observed.get(key)
        if slot is not None and (fingerprint := slot.get("fingerprint")) is not None:
            slot["fingerprint"] = fingerprint.upper()
    return observed


def check_landing_scope(
    target: dict[str, Any], schema: dict[str, Any]
) -> dict[str, Any]:
    """Refuse what this module does not implement, and fold the landing's own attributes."""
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

    if recipe == GENERATE_ON_CARD:
        certified_by = credential["config"].get("certifiedBy")
        primary = (
            artifact.credential_name(certified_by)
            if certified_by
            else attributes["credential"]
        )
        if primary not in schema["credentials"]:
            raise Refused(f"'{target['name']}' names an undeclared primary '{primary}'")
        keyset = [
            primary,
            *keyset_members(schema, primary, attributes["device"]).values(),
        ]
        primary_config = schema["credentials"][primary]["config"]
        for member in keyset:
            config = schema["credentials"][member]["config"]
            if config.get("expiry") not in (None, "never"):
                raise Refused(
                    f"'{member}' declares expiry, but generate-on-card cannot enforce expiry; "
                    "use copy-to-card or omit expiry"
                )
            if config["algorithm"] != primary_config["algorithm"]:
                raise Refused(
                    f"'{member}' declares a different algorithm from '{primary}'; "
                    "generate-on-card requires one algorithm family for the keyset"
                )

    if purpose == "signing" and recipe == GENERATE_ON_CARD:
        raise Refused(
            f"'{target['name']}' lands a signing credential with `generate-on-card`; "
            "the OpenPGP applet's SIG slot holds the keyset's certification primary "
            "when generated, not a signing-purpose subkey -- `sq` cannot author the "
            "embedded backsig a resident signing subkey needs without both secrets in "
            "one place at the moment of minting -- land "
            "a certification-purpose credential instead, or use `copy-to-card` under "
            "an offline primary, which mints the backsig in the vault first"
        )

    if purpose not in PURPOSE_SLOT:
        raise Refused(
            f"'{target['name']}' lands a '{purpose}' credential; this plugin lands only "
            f"{', '.join(PURPOSE_SLOT)}"
        )

    if credential["policy"]["maxExposure"] == "offline":
        raise Refused(
            f"'{target['name']}' selects '{recipe}', but credential policy permits only "
            "offline private material"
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
        "certified_by": artifact.credential_name(
            credential["config"].get("certifiedBy") or ""
        )
        or None,
        "touch_policy": _touch_policy(target["name"], attributes["config"]),
    }


def _touch_policy(name: str, config: dict[str, Any]) -> str:
    policy = config["touchPolicy"]
    if policy == "Fixed" and config.get("allowIrreversible") is not True:
        raise Refused(
            f"'{name}' requires config.allowIrreversible = true for Fixed touch policy; "
            "relaxing this policy requires deleting the private key"
        )
    return policy


def keyset_members(schema: dict[str, Any], primary: str, device: str) -> dict[str, str]:
    """The `encryption`/`authentication` subkey credentials this keyset's `primary` mints."""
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

        if (
            artifact.credential_name(credential["config"].get("certifiedBy") or "")
            or None
        ) != primary:
            continue

        found[credential["purpose"]] = landing["credential"]

    return found


def keyset_touch_policies(
    schema: dict[str, Any], primary: str, device: str
) -> dict[str, str]:
    """Touch policy for every landing minted by the primary's keyset action."""
    policies = {}
    credentials = schema.get("credentials", {})
    for name, landing in schema.get("landings", {}).items():
        if (
            landing["type"] != "pgp"
            or landing["device"] != device
            or landing["recipe"] != GENERATE_ON_CARD
        ):
            continue

        credential = credentials.get(landing["credential"])
        if credential is None:
            continue
        if (
            landing["credential"] != primary
            and (
                artifact.credential_name(credential["config"].get("certifiedBy") or "")
                or None
            )
            != primary
        ):
            continue

        policies[credential["purpose"]] = _touch_policy(name, landing["config"])

    return policies


def mints_on(schema: dict[str, Any], primary: str, device: str) -> bool:
    """Whether `primary` has a `generate-on-card` landing on `device` -- the only landing
    that mints, and so the only one a subkey's slot can be filled by."""
    return any(
        landing["type"] == "pgp"
        and landing["device"] == device
        and landing["recipe"] == GENERATE_ON_CARD
        and landing["credential"] == primary
        for landing in schema.get("landings", {}).values()
    )


def declared_purposes(schema: dict[str, Any], device: str) -> set[str]:
    """Every `pgp` purpose this schema declares a `generate-on-card` landing for on."""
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
    """The `oct admin generate` argv. Built rather than run, so `plan` prints exactly what."""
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
        argv.append(f"--userid={userid}")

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
    Confirmed against the hardware double: it reconstructs the keyset's certificate
    live, from whatever key material the card currently holds, with a fresh,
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
        f"--userid={userid}",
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
    """`oct admin touch`, scoped to the one slot this landing owns -- a sibling purpose's."""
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
    status`, so it stays PIN-less."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    identifier = resolve_identifier(scoped["serial"])
    observed = status(identifier)
    reset_authorized = f"{scoped['device']}.{APPLET}" in request.get(
        "prior_destructive", []
    )
    if reset_authorized and request.get("verb") == "plan":
        observed = {}

    slot_key, skip_flag = PURPOSE_SLOT[scoped["purpose"]]
    slot = observed.get(slot_key) or {}
    fingerprint = slot.get("fingerprint")

    box = scope.public_artifact(home, target["name"])
    recorded_generation = generations.current(box)
    recorded = _record(recorded_generation)

    if fingerprint is not None and (
        recorded is None or recorded.get("fingerprint") == fingerprint
    ):
        if slot.get("touch_policy") != scoped["touch_policy"]:
            raise Refused(
                f"'{target['name']}' on {identifier} reports touch policy "
                f"{slot.get('touch_policy')!r}, not declared {scoped['touch_policy']!r}; "
                "inspect oct status and explicitly change the policy with "
                f"oct admin --card {identifier} touch --help. Fixed policies may "
                "require key replacement; no replacement was authorized."
            )
        if scoped["recipe"] == COPY_TO_CARD:
            public = generations.current(
                scope.public_artifact(home, scoped["credential"])
            )
            if public is None or not (public.path / CERT).is_file():
                raise Refused(
                    f"'{target['name']}' cannot compare the occupied slot to the current "
                    "source certificate; restore that public artifact before applying"
                )
            with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
                desired = scope.purpose_fingerprint(
                    Path(scratch), public.path / CERT, scoped["purpose"]
                )
            if desired != fingerprint:
                raise Refused(
                    f"'{target['name']}' source now requests {desired}, but {identifier} "
                    f"holds {fingerprint}; replacing this slot requires explicit native "
                    "oct admin import authorization. Preserve the old public certificate "
                    "and vault generation; no replacement was performed."
                )

    if fingerprint is None and recorded is not None and not reset_authorized:
        raise Refused(
            f"'{target['name']}' has a recorded key but its slot is empty; "
            "this needs investigation, not regeneration"
        )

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
        return {
            "shape": "drifted",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "recorded": recorded,
        }

    # The slot is empty. `copy-to-card` stages the credential's own vault-resident secret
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
        "touch_policies": keyset_touch_policies(
            schema, scoped["credential"], scoped["device"]
        )
        | {scoped["purpose"]: scoped["touch_policy"]},
    }


def _proof_requirements(
    scoped: dict[str, Any], observed: dict[str, Any], *, admin: bool = False
) -> list[Any]:
    """Disclose authentication and possible physical presence for native operations."""
    device, purpose = scoped["device"], scoped["purpose"]
    needs: list[Any] = ["vault-unlocked", {"card-present": device}]
    if admin:
        needs.append({"pin": f"{device}.{APPLET}.admin"})

    uses = []
    if purpose != "authentication":
        uses.append(PURPOSE_SLOT[purpose][0])
    if scoped["recipe"] == GENERATE_ON_CARD:
        # Reconstructing the live certificate also makes the primary sign.
        uses.append("signature_key")
    if uses:
        needs.append({"pin": f"{device}.{APPLET}.user"})
        # One allowance per native operation; an unknown policy may ask for
        # touch, and a cached policy may satisfy more than one operation.
        touches = sum(
            (observed.get(slot) or {}).get("touch_policy") != "Off" for slot in uses
        )
        if touches:
            needs.append({"touch": touches})
    return needs


def landing_proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check_landing_scope(request["target"], request["schema"])
    observed = status(resolve_identifier(scoped["serial"]))
    slot, _ = PURPOSE_SLOT[scoped["purpose"]]
    if not (observed.get(slot) or {}).get("fingerprint"):
        return {"requires": []}
    return {"requires": _proof_requirements(scoped, observed)}


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do, from the same read-only decision `apply` makes -- `oct."""
    scoped = check_landing_scope(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    if not home.vault_is_open:
        return {"requires": ["vault-unlocked"], "actions": []}

    credential = scoped["credential"]

    # `_decide` refuses a `copy-to-card` whose credential has no vault-resident secret,
    # which is right for `apply` and wrong for a plan whose own batch is about to mint it.
    if (
        scoped["recipe"] == COPY_TO_CARD
        and credential in request.get("promised", [])
        and generations.current(scope.secret_artifact(home, credential)) is None
    ):
        return {
            "requires": _proof_requirements(scoped, {}, admin=True),
            "actions": [
                {
                    "kind": "generative",
                    "destructive": True,
                    "summary": (
                        f"copy '{credential}' to the {scoped['purpose']} slot on "
                        f"{scoped['device']}, once it has been minted"
                    ),
                }
            ],
        }

    # The same correction for the other recipe: `oct admin generate` mints the whole
    # keyset in one invocation, so a subkey's own `generate-on-card` landing
    # never calls it. `_decide` is right to refuse that on an empty slot, and wrong when
    # the primary's landing is in this very batch and about to fill it.
    if (
        scoped["recipe"] == GENERATE_ON_CARD
        and scoped["purpose"] != "certification"
        and (
            scoped["certified_by"] in request.get("promised", [])
            or f"{scoped['certified_by']}.public" in request.get("promised", [])
        )
        and mints_on(request["schema"], scoped["certified_by"], scoped["device"])
    ):
        return {
            "requires": _proof_requirements(scoped, {}),
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"land the {scoped['purpose']} slot on {scoped['device']}, minted "
                        f"jointly with '{scoped['certified_by']}'"
                    ),
                }
            ],
        }

    decision = _decide(request)
    scoped = decision["scoped"]

    device = scoped["device"]
    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            "requires": _proof_requirements(scoped, decision["observed"]),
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
            "(a declared wipe) first"
        )

    if decision["shape"] == "import":
        return {
            "requires": _proof_requirements(scoped, decision["observed"], admin=True),
            "actions": [
                {
                    "kind": "derived",
                    "destructive": True,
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

    action = {"kind": "generative", "destructive": True, "summary": summary}

    return {
        "requires": _proof_requirements(scoped, decision["observed"], admin=True),
        "actions": [action],
    }


def _pin(request: dict[str, Any], device: str, role: str) -> str:
    key = f"pin:{device}.{APPLET}.{role}"
    delivered = request.get("secrets", {})

    if key not in delivered:
        raise Refused(f"{key} was not delivered; apply cannot authenticate to the card")

    with os.fdopen(delivered[key], "rb") as stream:
        return stream.read().decode()


def _set_touch_policies(
    identifier: str,
    policies: dict[str, str],
    fingerprints: dict[str, str],
    admin_pin: str,
) -> dict[str, Any]:
    """Set declared policies and verify every affected slot before publishing."""
    try:
        for purpose, policy in policies.items():
            tool.run_fd_paths(
                touch_command(identifier, PURPOSE_TOUCH_SLOT[purpose], policy),
                {"{admin}": admin_pin},
            )
        observed = status(identifier)
        for purpose, policy in policies.items():
            slot = observed.get(PURPOSE_SLOT[purpose][0]) or {}
            if slot.get("fingerprint") != fingerprints[purpose]:
                raise Refused(f"unexpected {purpose} fingerprint on readback")
            if slot.get("touch_policy") != policy:
                raise Refused(
                    f"{purpose} touch policy is {slot.get('touch_policy')!r}, "
                    f"expected {policy!r}"
                )
    except Refused as error:
        raise Refused(
            f"could not set and verify touch policies on {identifier}: {error}. "
            "Key material on the device has already changed; nothing was recorded"
        ) from error
    return observed


def _binding_problem(prose: str, fingerprint: str, purpose: str) -> str | None:
    bad = BAD_SIGNATURES.search(prose)
    if bad and int(bad.group(1)) > 0:
        return f"certificate carries {bad.group(1)} invalid binding signature(s)"

    label = "Fingerprint" if purpose == "certification" else "Subkey"
    flags_for_purpose = (
        {"transport encryption", "data-at-rest encryption"}
        if purpose == "encryption"
        else {PURPOSE_KEY_FLAG.get(purpose, "certification")}
    )
    for block in re.split(r"\n[ \t]*\n", prose):
        first, _, fields = block.strip().partition("\n")
        if first.casefold().split() != [f"{label.lower()}:", fingerprint.casefold()]:
            continue
        if any(
            line.lstrip().startswith(("Invalid:", "Revoked", "Expired"))
            for line in fields.splitlines()
        ):
            return f"certificate marks {fingerprint} invalid, revoked, or expired"
        flags = FIELDS["flags"].search(fields)
        if not flags or not flags_for_purpose.intersection(
            value.strip() for value in flags.group(1).split(",")
        ):
            return f"certificate has no valid {purpose} binding for {fingerprint}"
        return None

    return f"certificate carries no {purpose} key matching {fingerprint}"


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Land the key, or adopt/no-op per `_decide`; card writes are destructive."""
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
            "(a declared wipe) first"
        )

    if decision["shape"] == "adopt":
        slot = decision["slot"]
        written = generations.now()
        with generations.stage(decision["box"], written=written) as staged:
            proved = landing_proof(request, certificate_output=staged.path / CERT)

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

            if slot.get("fingerprint") != decision["fingerprint"]:
                raise Refused(
                    f"oct admin import ran, but {decision['identifier']} did not report "
                    f"the expected {scoped['purpose']} key {decision['fingerprint']} "
                    f"(read back {slot.get('fingerprint') or 'no fingerprint'}); "
                    "nothing was recorded. The slot's key "
                    "material was already imported onto the device -- this cannot be "
                    "undone by cryptid, only by re-provisioning the slot"
                )

            # Prove the new key before imposing a potentially irreversible policy.
            proved = landing_proof(request)

            if proved["result"] != "proved":
                raise Refused(
                    f"'{target['name']}' was imported onto {decision['identifier']} but "
                    f"failed proof, so nothing was recorded: {proved['reason']}. The "
                    "slot's key material was already imported onto the device -- this "
                    "cannot be undone by cryptid, only by re-provisioning the slot"
                )

            observed = _set_touch_policies(
                decision["identifier"],
                {scoped["purpose"]: scoped["touch_policy"]},
                {scoped["purpose"]: decision["fingerprint"]},
                admin_pin,
            )
            slot = observed[slot_key]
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
                    "destructive": True,
                    "summary": (
                        f"copied {slot.get('fingerprint')} onto "
                        f"{decision['identifier']} as {committed.name}"
                    ),
                }
            ],
            "observed": {"fingerprint": slot.get("fingerprint")},
        }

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
        policies = decision["touch_policies"]
        fingerprints = {}
        for purpose in policies:
            slot = observed_after.get(PURPOSE_SLOT[purpose][0]) or {}
            fingerprint = slot.get("fingerprint")
            if not fingerprint:
                raise Refused(
                    f"oct admin generate ran, but {decision['identifier']} still reports "
                    f"no {purpose} key; nothing was recorded. Key material on the "
                    "device may already have changed and cannot be undone by cryptid"
                )
            fingerprints[purpose] = fingerprint

        # PIN to spend reconstructing a certificate live the way `landing_proof`'s own
        # `oct pubkey` readback does below -- so this landing's box needs its own
        output.rename(staged.path / CERT)

        # Same gate as the `import` shape above -- proved before this landing's own
        proved = landing_proof(request, user_pin=user_pin)

        if proved["result"] != "proved":
            raise Refused(
                f"'{target['name']}' was generated on {decision['identifier']} but failed "
                f"proof, so nothing was recorded: {proved['reason']}. The slot's key "
                "material was already generated on the device -- this cannot be undone "
                "by cryptid, only by re-provisioning the slot"
            )

        observed = _set_touch_policies(
            decision["identifier"], policies, fingerprints, admin_pin
        )
        slot = observed[slot_key]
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

    summary = f"generated {slot.get('fingerprint')} on {decision['identifier']} as {committed.name}"
    action = {"kind": "generative", "destructive": True, "summary": summary}

    return {
        "requires": [],
        "actions": [action],
        "observed": {"fingerprint": slot.get("fingerprint")},
    }


def landing_proof(
    request: dict[str, Any],
    *,
    user_pin: str | None = None,
    certificate_output: Path | None = None,
) -> dict[str, Any]:
    """Prove a landing per : certification binding, plus a per-purpose function."""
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

        if certificate_output is not None:
            # The caller stages this copy with the record and publishes neither unless
            # the binding and private-use checks below succeed.
            certificate_output.write_bytes(pubkey_path.read_bytes())

        if problem := _binding_problem(prose, fingerprint, scoped["purpose"]):
            return {
                "result": "failed",
                "reason": f"{identifier}: {problem}",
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

        encrypted = scratch_path / "sample.enc"

        gnupg = scratch_path / "gnupg"
        gnupg.mkdir(mode=0o700)

        try:
            # `gpg`, not `sq`, and only here: `sq encrypt` emits a v6 PKESK to any
            # `sq`-generated certificate, which `oct decrypt` cannot read at all --
            # `tool.gpg_invocation`'s own docstring has the whole finding. Armored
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
    """How to reach a landed slot with cryptid gone: what `oct` (and, for AUT, `gpg`) do."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    credential = schema.get("credentials", {}).get(scoped["credential"], {})
    home = Home(Path(request["home"]["root"]))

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

    source = (
        f" The vault source is under {home.prospective('secret', 'pgp', scoped['credential'])}."
        if scoped["recipe"] == COPY_TO_CARD
        else ""
    )
    location = (
        f"{identifier}'s {scoped['purpose']} slot holds a copy."
        if scoped["recipe"] == COPY_TO_CARD
        else f"{identifier}'s {scoped['purpose']} slot is the only copy."
    )
    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"{location}{source} `oct status` reads its "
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
                ("oct", "pubkey", "--card", identifier, f"--userid={userids[0]}")
                if userids
                else ("oct", "pubkey", "--card", identifier),
                "prompts for the User PIN",
            ),
        ),
    )

    if scoped["purpose"] in ("certification", "signing"):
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

    if scoped["recipe"] == COPY_TO_CARD:
        fallback = (
            f" If the vault source is also lost, '{recovery_name}' is the declared "
            "break-glass pair; follow its recovery instructions."
            if recovery_name
            else ""
        )
        steps.append(
            Step(
                title=f"{name}: if {identifier} is gone",
                body=(
                    f"The vault source '{scoped['credential']}' still holds this key. "
                    "Follow its recovery instructions and copy it to a replacement card."
                    f"{fallback}"
                ),
            )
        )
    elif recovery_name:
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
    """DEC/AUT slots this device's `oct status` reports material in, that no landing on."""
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
