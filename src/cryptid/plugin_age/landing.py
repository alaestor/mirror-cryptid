"""Landing an age identity on the PIV applet: `plan`/`apply`/`probe` for a `landings`-kind
target, and the `generate-on-card` recipe that is the only one this plugin's schema module
publishes (PIV cannot import). `plan/09-hardware-credentials/04-age-on-the-piv-applet.md`
carries the decision this module implements in full -- read it first; this docstring is
the summary a reader of code needs, not a replacement for it.

**`apply` never calls `age-plugin-yubikey --generate`.** It provisions the slot with
`ykman` (`piv keys generate`, then `piv certificates generate`, a cryptid-owned subject so
the certificate is *foreign* to the plugin's own "is this ours" check -- the task file's
own `[!CAUTION]`) and derives the identity stub from the public key `ykman` returns,
cross-checked against `age-plugin-yubikey --identity --serial S --slot N`. `bech32.py` and
`p256.py` carry the two pieces of real derivation work (Bech32 encoding, SEC-1 point
compression); this module is what sequences them against the tools.

**Not yet validated end-to-end against the hardware double.** `hardware-double/responder/
piv.py`'s GENERATE returns an empty `7F 49 00` with no PUT DATA (the gap
`plan/07-hardware-simulation/06`'s own entry names), so `apply`'s generative path has no
double to run against yet -- only real hardware. The PIN-then-management-key -- no,
management-key-then-PIN -- prompt order `keys_command`/`certificates_command` rely on was
confirmed empirically against the double regardless (feeding a malformed value on each
line in turn and reading which error `ykman` reports first), which is independent of
GENERATE actually working; see this module's own test file. `probe`'s read path needs no
generation at all and is unit-tested with mocked `tool.ykman`/`tool.age_plugin_yubikey`
calls.
"""

import json
import os
import re
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from ..manual import Command, Step
from . import p256, tool
from .constants import (
    APPLET,
    GENERATE_ON_CARD,
    LANDING_RECORD,
    PURPOSE,
    RECIPIENT,
    STUB,
)
from .errors import Refused

# `age-plugin-yubikey`'s own printed metadata block (`yubikey-metadata`/`yubikey-identity`
# in `i18n/en-US/age_plugin_yubikey.ftl`) -- confirmed against that source, not `--help`,
# which prints nothing about the shape of `--identity`'s own output.
_RECIPIENT = re.compile(r"^\s*#\s*Recipient:\s*(\S+)\s*$", re.MULTILINE)
_PIN_POLICY = re.compile(r"^\s*#\s*PIN policy:\s*(\S+)", re.MULTILINE)
_TOUCH_POLICY = re.compile(r"^\s*#\s*Touch policy:\s*(\S+)", re.MULTILINE)
_IDENTITY = re.compile(r"^AGE-PLUGIN-YUBIKEY-1\S+$", re.MULTILINE)


def slot_ui(slot: str) -> str:
    """PIV's own slot byte (`"82"`..`"95"`, this plugin's schema vocabulary) to
    `age-plugin-yubikey --slot`'s 1-20 index into the same range (`util.rs::slot_to_ui`)
    -- a different vocabulary from `ykman`'s own positional slot argument, which takes the
    PIV byte directly."""
    return str(int(slot, 16) - 0x82 + 1)


def check_landing_scope(
    target: dict[str, Any], schema: dict[str, Any]
) -> dict[str, Any]:
    """Refuse what this module does not implement, and fold the landing's own attributes
    together with the credential's, the way `plugin_pgp.landing.check_landing_scope`
    does. No `algorithm` check: PIV always produces a P-256 key (`age-plugin-yubikey`'s
    own choice, not this landing's), so the credential's `algorithm` field -- x25519 or
    mlkem768x25519, this plugin's software vocabulary -- has nothing to say about it."""
    attributes = target["attributes"]

    if attributes["recipe"] != GENERATE_ON_CARD:
        raise Refused(
            f"'{target['name']}' selects an unknown recipe '{attributes['recipe']}'"
        )

    credential = schema.get("credentials", {}).get(attributes["credential"])

    if credential is None:
        raise Refused(
            f"'{target['name']}' names an undeclared credential '{attributes['credential']}'"
        )

    if credential["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' lands a '{credential['purpose']}' credential; this "
            f"plugin lands only {PURPOSE}"
        )

    if credential["exposure"] != "hardware":
        raise Refused(
            f"'{target['name']}' names a credential of exposure '{credential['exposure']}'; "
            "a landing only ever applies to a hardware-exposure credential"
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
        "slot": attributes["config"]["slot"],
        "pin_policy": attributes["config"]["pinPolicy"],
        "touch_policy": attributes["config"]["touchPolicy"],
    }


def keys_command(
    identifier: str, slot: str, pin_policy: str, touch_policy: str
) -> list[str]:
    """The `ykman piv keys generate` argv. Built rather than run, so `plan` prints exactly
    what `apply` runs (ADR-0031). `-` prints the generated public key to stdout rather
    than a file, which `tool.run_stdin` already hands back. No `-m`/`-P`: the management
    key and PIN travel on stdin instead (docs/tooling.md), management key first --
    confirmed empirically against the hardware double (this module's own docstring), not
    assumed from flag order in `--help`."""
    return tool.ykman_invocation(
        "--device",
        identifier,
        "piv",
        "keys",
        "generate",
        "-a",
        "eccp256",
        "--pin-policy",
        pin_policy,
        "--touch-policy",
        touch_policy,
        slot,
        "-",
    )


def certificates_command(
    identifier: str, slot: str, subject: str, public_key: Path
) -> list[str]:
    """The `ykman piv certificates generate` argv -- a plain file path for the public key
    rather than `-`, so its bytes never contend with the management-key/PIN lines on the
    same stdin `tool.run_stdin` also has to feed this invocation."""
    return tool.ykman_invocation(
        "--device",
        identifier,
        "piv",
        "certificates",
        "generate",
        "-s",
        subject,
        slot,
        str(public_key),
    )


def identity_command(serial: str, slot: str) -> list[str]:
    """`age-plugin-yubikey --identity`, scoped to one slot -- the path that reads
    attestation-backed policies (`Metadata::extract`'s `all = true`, task 04's own
    `[!CAUTION]`), touchless: nothing here supplies a PIN."""
    return tool.age_plugin_yubikey_invocation(
        "--identity", "--serial", serial, "--slot", slot_ui(slot)
    )


def subject_for(name: str) -> str:
    """A cryptid-owned certificate subject -- never `O=age-plugin-yubikey`
    (`util.rs::extract_name` would then read policies only from an extension `ykman`
    cannot write; task 04's own `[!CAUTION]`)."""
    return f"O=cryptid,CN={name}"


def _record(public_box: Path) -> dict[str, Any] | None:
    """The plugin's own bookkeeping about this landing, read back from the box itself
    (ADR-0081) -- not from a generation. `recipient.txt` is what `path` resolves the
    `.public` side to (`Manifest.resolve`'s own `class` lookup requires the box hold
    exactly one file per generation), so this record cannot live alongside it there; it is
    written once per apply, beside the generations rather than inside one."""
    path = public_box / LANDING_RECORD

    if not path.is_file():
        return None

    return json.loads(path.read_text())


def observe(serial: str, slot: str) -> dict[str, Any] | None:
    """What `age-plugin-yubikey --identity` reports for this slot, or `None` if the slot
    carries nothing it recognises (`Error::SlotHasNoIdentity`, a non-zero exit `tool.run`
    turns into `Refused`)."""
    try:
        printed = tool.age_plugin_yubikey(*identity_command(serial, slot)[1:]).decode()
    except Refused:
        return None

    identity = _IDENTITY.search(printed)
    recipient = _RECIPIENT.search(printed)
    pin_policy = _PIN_POLICY.search(printed)
    touch_policy = _TOUCH_POLICY.search(printed)

    if identity is None or recipient is None:
        return None

    return {
        "identity": identity.group(0),
        "recipient": recipient.group(1),
        "pin_policy": pin_policy.group(1) if pin_policy else None,
        "touch_policy": touch_policy.group(1) if touch_policy else None,
    }


def _decide(request: dict[str, Any]) -> dict[str, Any]:
    """The read-only half `plan` and `apply` share. Touches only `age-plugin-yubikey
    --identity`, so it stays PIN-less like `plugin_pgp.landing`'s own version -- unlike
    that plugin's `oct status`, unverified against a live token that this read path truly
    asks for none (this module's own module docstring)."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    observed = observe(scoped["serial"], scoped["slot"])

    # `prospective`, not `artifact`: `plan` and `probe` share this path and must stay
    # answerable with the vault shut (docs/plugins.md#what-plan-may-say). Only `apply`'s
    # generate/adopt paths actually write the secret box, and re-derive the path through
    # `artifact` right before doing so, which is where the vault-open refusal belongs.
    secret_box = home.prospective("secret", "age", target["name"])
    public_box = home.artifact("public", "age", target["name"])
    recorded_generation = generations.current(public_box)
    recorded = _record(public_box)

    if (
        observed is not None
        and recorded is not None
        and recorded.get("identity") == observed["identity"]
    ):
        return {
            "shape": "noop",
            "scoped": scoped,
            "observed": observed,
            "secret_box": secret_box,
            "public_box": public_box,
            "current": recorded_generation,
        }

    if observed is not None and recorded is None:
        return {
            "shape": "adopt",
            "scoped": scoped,
            "observed": observed,
            "secret_box": secret_box,
            "public_box": public_box,
        }

    if observed is not None and recorded is not None:
        return {
            "shape": "drifted",
            "scoped": scoped,
            "observed": observed,
            "recorded": recorded,
        }

    return {
        "shape": "generate",
        "scoped": scoped,
        "observed": observed,
        "secret_box": secret_box,
        "public_box": public_box,
    }


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do, from the same read-only decision `apply` makes -- like
    `plugin_pgp.landing`'s own version, this never has to guess at the generative case
    (docs/plugins.md#what-plan-may-say)."""
    decision = _decide(request)
    scoped = decision["scoped"]

    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            # Unlike pgp's own "adopt" (a wholly public landing record), this one still
            # writes a secret-class stub, so it needs the vault open too.
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"adopt the identity already in slot {scoped['slot']} of serial "
                        f"{scoped['serial']}, minted outside this apply"
                    ),
                }
            ],
        }

    if decision["shape"] == "drifted":
        raise Refused(
            f"'{request['target']['name']}' recorded {decision['recorded']['identity']} "
            f"but slot {scoped['slot']} of serial {scoped['serial']} now reports a "
            "different identity; this needs investigation, not a plan"
        )

    device = scoped["device"]
    return {
        "requires": [
            "vault-unlocked",
            {"pin": f"{device}.{APPLET}.management-key"},
            {"pin": f"{device}.{APPLET}.pin"},
        ],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generate a P-256 identity in slot {scoped['slot']} of "
                    f"{device} (serial {scoped['serial']})"
                ),
                # `_decide` only reaches this shape when `observed is None` -- the slot is
                # empty, so there is nothing here to destroy (unlike `plugin_pgp.landing`'s
                # own "occupied" refusal, this recipe has no path that would generate over
                # populated material); ADR-0062 makes overstating destruction a conformance
                # violation, not a free caution, so this carries no `destructive` key, same
                # as `plugin_pgp.landing.landing_plan`'s own empty-slot "generate" action.
            }
        ],
    }


def _secret(request: dict[str, Any], device: str, role: str) -> str:
    key = f"pin:{device}.{APPLET}.{role}"
    delivered = request.get("secrets", {})

    if key not in delivered:
        raise Refused(f"{key} was not delivered; apply cannot authenticate to the card")

    with os.fdopen(delivered[key], "rb") as stream:
        return stream.read().decode()


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Land the identity, or adopt/no-op per `_decide`. Every write is `destructive`
    (ADR-0062): a landing always owns and overwrites one whole retired slot, with no
    narrower unit to reason about."""
    decision = _decide(request)
    scoped = decision["scoped"]
    target = request["target"]

    if decision["shape"] in ("adopt", "generate"):
        # `_decide` only derives `secret_box`'s path (`prospective`, vault-agnostic).
        # Escalate to `artifact` here, right before writing, where the vault-open
        # refusal belongs -- `apply`'s own `requires` already demands `vault-unlocked`
        # for the "generate" shape; "adopt" writes too, so it needs the same check.
        home = Home(Path(request["home"]["root"]))
        decision["secret_box"] = home.artifact("secret", "age", target["name"])

    if decision["shape"] == "noop":
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already landed as {decision['current'].name}",
        }

    if decision["shape"] == "drifted":
        raise Refused(
            f"'{target['name']}' recorded {decision['recorded']['identity']} but slot "
            f"{scoped['slot']} of serial {scoped['serial']} now reports a different "
            "identity; this needs investigation, not an apply"
        )

    if decision["shape"] == "adopt":
        observed = decision["observed"]
        written = generations.now()
        with (
            generations.stage(decision["secret_box"], written=written) as staged_secret,
            generations.stage(decision["public_box"], written=written) as staged_public,
        ):
            (staged_secret.path / STUB).write_text(observed["identity"] + "\n")
            (staged_public.path / RECIPIENT).write_text(observed["recipient"] + "\n")
            staged_secret.commit()
            committed = staged_public.commit()

        # Beside the generations, not inside one (ADR-0081, this module's own `_record`
        # docstring) -- `recipient.txt` is what `path` resolves the `.public` side to, and
        # a box holding two files there would refuse it.
        (decision["public_box"] / LANDING_RECORD).write_text(
            json.dumps(
                {
                    "identity": observed["identity"],
                    "recipient": observed["recipient"],
                    "pin_policy": observed["pin_policy"],
                    "touch_policy": observed["touch_policy"],
                }
            )
        )

        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": (
                        f"adopted the identity already in slot {scoped['slot']} as "
                        f"{committed.name}"
                    ),
                }
            ],
        }

    # decision["shape"] == "generate"
    device = scoped["device"]
    management_key = _secret(request, device, "management-key")
    pin = _secret(request, device, "pin")

    with generations.stage(decision["secret_box"]) as staged_secret:
        pubkey_path = staged_secret.path / "pubkey.pem"
        pem = tool.run_stdin(
            keys_command(
                scoped["serial"],
                scoped["slot"],
                scoped["pin_policy"],
                scoped["touch_policy"],
            ),
            [management_key, pin],
        )
        pubkey_path.write_bytes(pem)

        point = p256.uncompressed_point(pem)
        compressed = p256.compress(point)
        stub = p256.stub(int(scoped["serial"]), int(scoped["slot"], 16), compressed)
        recipient = p256.recipient(compressed)

        tool.run_stdin(
            certificates_command(
                scoped["serial"],
                scoped["slot"],
                subject_for(target["name"]),
                pubkey_path,
            ),
            [management_key, pin],
        )

        observed = observe(scoped["serial"], scoped["slot"])
        pubkey_path.unlink(missing_ok=True)

        if observed is None:
            raise Refused(
                f"ykman ran, but slot {scoped['slot']} of {scoped['serial']} still "
                "reports no identity; nothing was recorded. The slot's key and "
                "certificate were already regenerated on the device -- this cannot be "
                "undone by cryptid, only by re-provisioning the slot"
            )

        if observed["identity"] != stub:
            raise Refused(
                f"derived stub {stub} does not match what age-plugin-yubikey reports "
                f"({observed['identity']}); refusing to record a mismatch. The slot's "
                "key and certificate were already regenerated on the device -- this "
                "cannot be undone by cryptid, only by re-provisioning the slot"
            )

        if observed["recipient"] != recipient:
            raise Refused(
                f"derived recipient {recipient} does not match what age-plugin-yubikey "
                f"reports ({observed['recipient']}); refusing to record a mismatch. The "
                "slot's key and certificate were already regenerated on the device -- "
                "this cannot be undone by cryptid, only by re-provisioning the slot"
            )

        (staged_secret.path / STUB).write_text(stub + "\n")
        minted = staged_secret.commit()

    with generations.stage(decision["public_box"]) as staged_public:
        (staged_public.path / RECIPIENT).write_text(observed["recipient"] + "\n")
        published = staged_public.commit()

    # Beside the generations, not inside one -- see the "adopt" shape's own comment above.
    (decision["public_box"] / LANDING_RECORD).write_text(
        json.dumps(
            {
                "identity": observed["identity"],
                "recipient": observed["recipient"],
                "pin_policy": observed["pin_policy"],
                "touch_policy": observed["touch_policy"],
            }
        )
    )

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generated {stub} in slot {scoped['slot']} of {scoped['serial']} "
                    f"as {minted.name}, recorded as {published.name}"
                ),
                "destructive": True,
            }
        ],
        "observed": {"identity": stub, "recipient": recipient},
    }


def landing_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to reach a landed identity with cryptid gone (ADR-0032/task 06).

    Unlike `plugin_pgp.landing`'s primary, this credential's own recorded stub *is*
    derivable in place of a persisted secret -- `age-plugin-yubikey --identity` scans the
    retired slots and reconstructs the same `AGE-PLUGIN-YUBIKEY-1...` line straight off
    the PIV certificate, without a PIN. So the recorded generation's copy of the stub is
    a convenience, not the only path: this reads it back live instead, exactly the way
    task 06's own checklist calls for.
    """
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    credential = schema.get("credentials", {}).get(scoped["credential"], {})

    observed_identity = observe(scoped["serial"], scoped["slot"])

    if observed_identity is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been landed yet",
                    body=(
                        "This landing is declared but its slot carries no identity "
                        "`age-plugin-yubikey` recognises, so there is nothing here to "
                        "recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"This identity has no vault artifact that is the only copy of it -- serial "
            f"{scoped['serial']}'s PIV slot {scoped['slot']} is the actual secret. "
            "`age-plugin-yubikey --identity` re-derives the stub by scanning that slot, "
            "with no PIN, so a lost record of it is only an inconvenience."
        ),
        commands=(
            Command(
                identity_command(scoped["serial"], scoped["slot"]),
                "reprints the stub and its policies",
            ),
        ),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "`age -d -i` takes the printed `AGE-PLUGIN-YUBIKEY-1...` stub directly, the "
            "same as any other identity file; the plugin itself talks to the token for "
            "the private operation and asks for the PIV PIN and touch as this slot's own "
            "policy requires."
        ),
        commands=(
            Command(
                ("age", "-d", "-i", "STUB", "-o", "PLAINTEXT", "CIPHERTEXT"),
                "decrypt CIPHERTEXT with this identity",
            ),
        ),
    )

    steps = [where, use]

    recovery_name = credential.get("meta", {}).get("recovery")

    if recovery_name:
        steps.append(
            Step(
                title=f"{name}: if the token is gone",
                body=(
                    f"'{recovery_name}' is declared as this credential's break-glass "
                    "pair; use its own recovery instructions instead."
                ),
            )
        )

    return {"steps": [step.emit() for step in steps]}


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of one landing: what `age-plugin-yubikey --identity` reports for
    this slot, against what was last recorded here. PIN-less, like `_decide`."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    observed_identity = observe(scoped["serial"], scoped["slot"])

    public_box = home.artifact("public", "age", target["name"])
    current = generations.current(public_box)
    recorded = _record(public_box)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "identity": observed_identity["identity"] if observed_identity else None,
        "recipient": observed_identity["recipient"] if observed_identity else None,
        "pin_policy": observed_identity["pin_policy"] if observed_identity else None,
        "touch_policy": observed_identity["touch_policy"]
        if observed_identity
        else None,
    }

    findings: list[dict[str, str]] = []

    if recorded is None and observed_identity is not None:
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"slot {scoped['slot']} of {scoped['serial']} carries an identity "
                    "this plugin has no record of; apply will adopt it"
                ),
                "name": "age-landing-unrecorded",
            }
        )
    elif recorded is not None and observed_identity is None:
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"recorded {recorded.get('identity')} but slot {scoped['slot']} of "
                    f"{scoped['serial']} now reports nothing; this needs investigation, "
                    "not an apply"
                ),
                "name": "age-landing-vanished",
            }
        )
    elif recorded is not None and recorded.get("identity") != observed["identity"]:
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"recorded {recorded.get('identity')} but slot {scoped['slot']} of "
                    f"{scoped['serial']} reports {observed['identity']}; this needs "
                    "investigation, not an apply"
                ),
                "name": "age-landing-mismatch",
            }
        )
    elif recorded is not None:
        findings.append(
            {
                "level": "ok",
                "message": f"matches the identity recorded in {current.name}",
                "name": "age-landing-matches",
            }
        )

        if observed["pin_policy"] is None or observed["touch_policy"] is None:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        "attestation-backed policies are unavailable, so policy drift "
                        "here is unobservable, not absent (task 04's own note)"
                    ),
                    "name": "age-attestation-unavailable",
                }
            )
        else:
            if scoped["pin_policy"] != observed["pin_policy"].lower():
                findings.append(
                    {
                        "level": "warning",
                        "message": (
                            f"declares PIN policy '{scoped['pin_policy']}' but "
                            f"attestation reports '{observed['pin_policy']}'"
                        ),
                        "name": "age-pin-policy-drift",
                    }
                )

            if scoped["touch_policy"] != observed["touch_policy"].lower():
                findings.append(
                    {
                        "level": "warning",
                        "message": (
                            f"declares touch policy '{scoped['touch_policy']}' but "
                            f"attestation reports '{observed['touch_policy']}'"
                        ),
                        "name": "age-touch-policy-drift",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": observed_identity is not None},
        "findings": findings,
    }
