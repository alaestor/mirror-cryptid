"""Landing an on-card keyset (SIG/DEC/AUT) on the OpenPGP applet: `plan`/`apply`/`probe`
for a `landings`-kind target, and the `generate-on-card` recipe those answer for
(ADR-0064, ADR-0065). `copy-to-card` is declared in the schema module but not implemented
here yet.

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
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from . import scope, tool
from .constants import (
    APPLET,
    COPY_TO_CARD,
    GENERATE_ON_CARD,
    LANDING_RECORD,
    OCT_ALGORITHMS,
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

    if attributes["recipe"] == COPY_TO_CARD:
        raise Refused(
            f"'{target['name']}' selects '{COPY_TO_CARD}', which this plugin's landing "
            "apply does not implement yet -- only 'generate-on-card' does"
        )

    if attributes["recipe"] != GENERATE_ON_CARD:
        raise Refused(
            f"'{target['name']}' selects an unknown recipe '{attributes['recipe']}'"
        )

    credential = schema.get("credentials", {}).get(attributes["credential"])

    if credential is None:
        raise Refused(
            f"'{target['name']}' names an undeclared credential '{attributes['credential']}'"
        )

    purpose = credential["purpose"]

    if purpose == "signing":
        raise Refused(
            f"'{target['name']}' lands a signing credential; the OpenPGP applet's SIG "
            "slot holds the keyset's certification primary, not a signing-purpose "
            "subkey, so `oct admin generate` cannot author one under this recipe "
            "(ADR-0070, ADR-0076) -- land a certification-purpose credential instead, "
            "or use `copy-to-card` under an offline primary"
        )

    if purpose not in PURPOSE_SLOT:
        raise Refused(
            f"'{target['name']}' lands a '{purpose}' credential; this plugin lands only "
            f"{', '.join(PURPOSE_SLOT)}"
        )

    if credential["exposure"] != "hardware":
        raise Refused(
            f"'{target['name']}' names a credential of exposure '{credential['exposure']}'; "
            "a landing only ever applies to a hardware-exposure credential"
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


def touch_command(identifier: str, slot: str, policy: str) -> list[str]:
    """`oct admin touch`, scoped to the one slot this landing owns -- a sibling purpose's
    slot is not this landing's business to set (ADR-0066: touch policy belongs to the
    landing, not the applet)."""
    return [
        "oct",
        "admin",
        "--card",
        identifier,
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

    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            "requires": [],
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

    device = scoped["device"]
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
                f"{scoped['purpose']} key; nothing was recorded"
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
        output.unlink(missing_ok=True)

        tool.run(
            touch_command(
                decision["identifier"],
                PURPOSE_TOUCH_SLOT[scoped["purpose"]],
                scoped["touch_policy"],
            )
        )

        committed = staged.commit()

    summary = f"generated {slot.get('fingerprint')} on {decision['identifier']} as {committed.name}"
    action: dict[str, Any] = {"kind": "generative", "summary": summary}

    return {
        "requires": [],
        "actions": [action],
        "observed": {"fingerprint": slot.get("fingerprint")},
    }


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
