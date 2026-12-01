"""Landing an age identity on the PIV applet: `plan`/`apply`/`probe` for a `landings`-kind."""

import json
import os
import re
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from ..manual import Command, Step
from . import p256, roundtrip, tool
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

    if credential["policy"]["maxExposure"] == "offline":
        raise Refused(
            f"'{target['name']}' names a credential of exposure '{credential['policy']['maxExposure']}'; "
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
    """The `ykman piv keys generate` argv. Built rather than run, so `plan` prints exactly."""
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
    """`age-plugin-yubikey --identity`, scoped to one slot -- the only path that reads
    PIN and touch policies back, via `Metadata::extract`'s `all = true`. Touchless:
    nothing here supplies a PIN."""
    return tool.age_plugin_yubikey_invocation(
        "--identity", "--serial", serial, "--slot", slot_ui(slot)
    )


def subject_for(name: str) -> str:
    """A cryptid-owned certificate subject -- never `O=age-plugin-yubikey`, which makes
    `util.rs::extract_name` read policies only from an extension `ykman` cannot write."""
    return f"O=cryptid,CN={name}"


def _record(public_box: Path) -> dict[str, Any] | None:
    """The plugin's own bookkeeping about this landing, read back from the box itself."""
    path = public_box / LANDING_RECORD

    if not path.is_file():
        return None

    return json.loads(path.read_text())


def observe(serial: str, slot: str) -> dict[str, Any] | None:
    """Return None only when native key metadata establishes an empty slot.

    A missing certificate is not evidence that its private key is absent. Unsupported
    metadata, transport failures, and occupied but unreadable slots all stop apply.
    """
    try:
        tool.ykman("--device", serial, "piv", "keys", "info", slot)
    except Refused as error:
        # This is the pinned ykman CLI's REFERENCE_DATA_NOT_FOUND answer. Compare
        # the complete terminal error, never a loose substring from a transport error.
        empty = f"No key stored in slot {slot.upper()} (RETIRED{slot_ui(slot)})."
        if str(error).splitlines()[-1].removeprefix(
            f"ykman --device {serial} piv keys info {slot} failed: "
        ) in (f"ERROR: {empty}", f"Error: {empty}"):
            return None
        raise Refused(
            f"cannot establish whether PIV slot {slot} of serial {serial} is empty; "
            "no generation is authorized. Inspect it with ykman piv keys info "
            f"and preserve any existing key. Native detail: {error}"
        ) from error

    try:
        printed = tool.age_plugin_yubikey(*identity_command(serial, slot)[1:]).decode()
    except (Refused, UnicodeError) as error:
        raise Refused(
            f"PIV slot {slot} of serial {serial} is occupied but its age identity "
            f"cannot be read; refusing replacement. Native detail: {error}"
        ) from error

    identity = _IDENTITY.search(printed)
    recipient = _RECIPIENT.search(printed)
    pin_policy = _PIN_POLICY.search(printed)
    touch_policy = _TOUCH_POLICY.search(printed)

    if identity is None or recipient is None:
        raise Refused(
            f"PIV slot {slot} of serial {serial} is occupied but has no recognizable "
            "age identity; refusing replacement"
        )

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

    reset_authorized = f"{scoped['device']}.{APPLET}" in request.get(
        "prior_destructive", []
    )
    reset_planned = request.get("verb") == "plan" and reset_authorized
    observed = None if reset_planned else observe(scoped["serial"], scoped["slot"])

    # `prospective`, not `artifact`: `plan` and `probe` share this path and must stay
    secret_box = home.prospective("secret", "age", target["name"])
    public_box = home.artifact("public", "age", target["name"])
    recorded_generation = generations.current(public_box)
    recorded = _record(public_box)

    if observed is None and recorded is not None and not reset_authorized:
        raise Refused(
            f"'{target['name']}' has a recorded identity but its slot is now empty; "
            "this needs investigation, not regeneration"
        )

    if observed is not None:
        for policy in ("pin_policy", "touch_policy"):
            actual = observed.get(policy)
            if actual is None or actual.lower() != scoped[policy]:
                raise Refused(
                    f"'{target['name']}' slot {scoped['slot']} of serial {scoped['serial']} "
                    f"reports {policy} {actual!r}, not declared {scoped[policy]!r}. "
                    "Inspect ykman piv keys info; changing these policies requires "
                    "explicit native key replacement. Preserve the existing identity first."
                )

    if (
        observed is not None
        and recorded is not None
        and recorded.get("identity") == observed["identity"]
    ):
        secret_generation = generations.current(secret_box)
        complete = (
            recorded_generation is not None
            and secret_generation is not None
            and (recorded_generation.path / RECIPIENT).is_file()
            and (secret_generation.path / STUB).is_file()
            and (recorded_generation.path / RECIPIENT).read_text().strip()
            == observed["recipient"]
            and (secret_generation.path / STUB).read_text().strip()
            == observed["identity"]
        )
        return {
            "shape": "noop" if complete else "adopt",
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
    """Plan a landing only when the vault is available for reconciliation."""
    if not Home(Path(request["home"]["root"])).vault_is_open:
        check_landing_scope(request["target"], request["schema"])
        return {"requires": ["vault-unlocked"], "actions": []}

    decision = _decide(request)
    scoped = decision["scoped"]
    if f"{scoped['device']}.{APPLET}" in request.get("prior_destructive", []):
        # The earlier device-secret action resets this applet. Its current slot
        # cannot be adopted or treated as a no-op after that reset.
        decision["shape"] = "generate"

    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            # Unlike pgp's own "adopt" (a wholly public landing record), this one still
            "requires": proof_requirements(scoped),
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
            *proof_requirements(scoped),
            {"pin": f"{device}.{APPLET}.management-key"},
            {"pin": f"{device}.{APPLET}.pin"},
        ],
        "actions": [
            {
                "kind": "generative",
                "destructive": True,
                "summary": (
                    f"generate a P-256 identity in slot {scoped['slot']} of "
                    f"{device} (serial {scoped['serial']})"
                ),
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


def proof_requirements(scoped: dict[str, Any]) -> list[Any]:
    needs: list[Any] = ["vault-unlocked", {"card-present": scoped["device"]}]
    if scoped["pin_policy"] != "never":
        needs.append({"pin": f"{scoped['device']}.{APPLET}.pin"})
    if scoped["touch_policy"] != "never":
        needs.append({"touch": 1})
    return needs


def _prove(
    request: dict[str, Any],
    scoped: dict[str, Any],
    identity: Path,
    recipient: str,
    pin: str | None = None,
) -> None:
    if scoped["pin_policy"] != "never" and pin is None:
        pin = _secret(request, scoped["device"], "pin")
    proved, reason = roundtrip.round_trip(
        identity, recipient, pin=pin, serial=scoped["serial"]
    )
    if not proved:
        raise Refused(
            f"PIV identity failed proof before publication: {reason}. The slot may already have changed; preserve it and investigate, do not regenerate automatically."
        )


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Land the identity, or adopt/no-op per `_decide`. Every write is `destructive`."""
    decision = _decide(request)
    scoped = decision["scoped"]
    target = request["target"]

    if decision["shape"] in ("adopt", "generate"):
        # `_decide` only derives `secret_box`'s path (`prospective`, vault-agnostic).
        # Escalate to `artifact` here, right before writing, where the vault-open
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
            generations.stage(
                decision["secret_box"],
                written=written,
                operation=generations.operation_id(),
            ) as staged_secret,
            generations.stage(
                decision["public_box"],
                written=written,
                operation=staged_secret.metadata.operation,
            ) as staged_public,
        ):
            (staged_secret.path / STUB).write_text(observed["identity"] + "\n")
            (staged_public.path / RECIPIENT).write_text(observed["recipient"] + "\n")
            _prove(request, scoped, staged_secret.path / STUB, observed["recipient"])
            staged_secret.commit()
            committed = staged_public.commit()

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

    device = scoped["device"]
    management_key = _secret(request, device, "management-key")
    pin = _secret(request, device, "pin")

    with generations.stage(
        decision["secret_box"], operation=generations.operation_id()
    ) as staged_secret:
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

        if (observed.get("touch_policy") or "").lower() != scoped["touch_policy"]:
            raise Refused(
                f"slot {scoped['slot']} of {scoped['serial']} reports touch policy "
                f"'{observed['touch_policy']}', not requested "
                f"'{scoped['touch_policy']}'; refusing to record a degraded landing. "
                "The slot's key and certificate were already regenerated on device -- this "
                "cannot be undone by cryptid, only by re-provisioning slot"
            )

        if (observed.get("pin_policy") or "").lower() != scoped["pin_policy"]:
            raise Refused(
                f"slot {scoped['slot']} reports PIN policy {observed.get('pin_policy')!r}, "
                f"not requested {scoped['pin_policy']!r}; hardware was already changed, "
                "but no local landing was published"
            )

        (staged_secret.path / STUB).write_text(stub + "\n")
        _prove(request, scoped, staged_secret.path / STUB, recipient, pin)
        minted = staged_secret.commit()

    with generations.stage(
        decision["public_box"], operation=minted.metadata().operation
    ) as staged_public:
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
    """How to reach a landed identity with cryptid gone."""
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

    if recorded is not None and current is None:
        findings.append(
            {
                "level": "problem",
                "message": "the PIV landing record exists without a public generation; inspect it before applying",
                "name": "age-landing-orphaned",
            }
        )
    elif recorded is None and observed_identity is not None:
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
    elif recorded is not None and current is not None:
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
                        "here is unobservable, not absent"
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
