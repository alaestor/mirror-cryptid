"""Landing an age identity on the PIV applet: `plan`/`apply`/`probe` for a `landings`-kind."""

import re
from pathlib import Path
from typing import Any

from .. import _plugin_io, cards, generations, interaction
from ..home import Home
from ..manual import Command, Step
from . import p256, piv_hybrid, roundtrip, tool
from .constants import (
    APPLET,
    GENERATE_ON_CARD,
    IDENTITY,
    IDENTITY_TYPES,
    LANDING_RECORD,
    LEGACY_RECIPIENT_PREFIX,
    PURPOSE,
    RECIPIENT,
    TAG_RECIPIENT_PREFIX,
)
from .errors import Refused, SlotError, Unobservable

# `age-plugin-yubikey`'s own printed metadata block (`yubikey-metadata`/`yubikey-identity`).
_RECIPIENT = re.compile(r"^\s*#\s*Recipient:\s*(\S+)\s*$", re.MULTILINE)
_PIN_POLICY = re.compile(r"^\s*#\s*PIN policy:\s*(\S+)", re.MULTILINE)
_TOUCH_POLICY = re.compile(r"^\s*#\s*Touch policy:\s*(\S+)", re.MULTILINE)
_IDENTITY = re.compile(r"^AGE-PLUGIN-YUBIKEY-1\S+$", re.MULTILINE)

VALID_SLOTS = frozenset(f"{value:02x}" for value in range(0x82, 0x96))
_UNSAFE_DN_CHARS = frozenset(',+"\\<>;=\0\r\n')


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
    does. No `algorithm` check: PIV landings declare their hardware identity format via
    `config.type` (`tag` for P-256 or `tagpq` for ML-KEM-768 + P-256), while the
    credential's `algorithm` field (`x25519` or `mlkem768x25519`) is this plugin's
    software vocabulary."""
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

    serial = attributes.get("serial")
    if not serial:
        raise Refused(
            f"'{target['name']}' lands on '{attributes['device']}', which declares no "
            "serial to scope this operation to a single physical token"
        )
    normalized_serial = (
        cards.decimal_serial(serial) if isinstance(serial, str) else None
    )
    if normalized_serial is None or not 0 <= int(normalized_serial, 10) < 2**32:
        raise Refused(
            f"'{target['name']}' declares invalid 32-bit PIV serial {serial!r}"
        )
    serial = normalized_serial

    slot = attributes["config"]["slot"]
    if slot not in VALID_SLOTS:
        raise Refused(
            f"'{target['name']}' declares invalid PIV slot {slot!r}; expected 82-95"
        )

    identity_type = attributes["config"].get("type")
    if identity_type not in IDENTITY_TYPES:
        known = ", ".join(IDENTITY_TYPES)
        raise Refused(
            f"'{target['name']}' declares invalid PIV identity type {identity_type!r}; "
            f"expected one of {known}"
        )

    subject_for(target["name"])

    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": serial,
        "slot": slot,
        "identity_type": identity_type,
        "pin_policy": attributes["config"]["pinPolicy"],
        "touch_policy": attributes["config"]["touchPolicy"],
    }


def keys_command(
    identifier: str, slot: str, pin_policy: str, touch_policy: str
) -> list[str]:
    """Build the `ykman piv keys generate` argv so `plan` prints what `apply` runs."""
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
        "-d",
        "36500",
        "-s",
        subject,
        slot,
        str(public_key),
    )


def _identity_args(serial: str, slot: str) -> tuple[str, ...]:
    return ("--identity", "--serial", serial, "--slot", slot_ui(slot))


def identity_command(serial: str, slot: str) -> list[str]:
    """`age-plugin-yubikey --identity`, scoped to one slot -- the only path that reads
    PIN and touch policies back, via `Metadata::extract`'s `all = true`. Touchless:
    nothing here supplies a PIN."""
    return tool.age_plugin_yubikey_invocation(*_identity_args(serial, slot))


def subject_for(name: str) -> str:
    """A cryptid-owned certificate subject -- never `O=age-plugin-yubikey`, which makes
    `util.rs::extract_name` read policies only from an extension `ykman` cannot write."""
    if (
        not name
        or len(name) > 64
        or name != name.strip()
        or name.startswith("#")
        or any(ord(c) < 32 or ord(c) == 127 or c in _UNSAFE_DN_CHARS for c in name)
    ):
        raise Refused(
            f"landing name {name!r} cannot form a safe X.509 Common Name "
            "(max 64 characters, no DN delimiters or control characters)"
        )
    return f"O=cryptid,CN={name}"


def _record(public_box: Path) -> dict[str, Any] | None:
    """The plugin's own bookkeeping about this landing, read back from the box itself."""
    return _plugin_io.read_json_record(
        public_box / LANDING_RECORD, Refused, label=LANDING_RECORD
    )


def _write_landing_record(public_box: Path, observed: dict[str, Any]) -> None:
    _plugin_io.write_json_record(
        public_box / LANDING_RECORD,
        {
            "identity": observed["identity"],
            "recipient": observed["recipient"],
            "type": observed["type"],
            "pin_policy": observed["pin_policy"],
            "touch_policy": observed["touch_policy"],
        },
        mode=0o644,
    )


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
        raise Unobservable(
            f"cannot establish whether PIV slot {slot} of serial {serial} is empty; "
            "no generation is authorized. Inspect it with ykman piv keys info "
            f"and preserve any existing key. Native detail: {error}"
        ) from error

    try:
        printed = tool.age_plugin_yubikey(*_identity_args(serial, slot)).decode()
    except (Refused, UnicodeError) as error:
        raise SlotError(
            f"PIV slot {slot} of serial {serial} is occupied but its age identity "
            f"cannot be read; refusing replacement. Native detail: {error}"
        ) from error

    identity = _IDENTITY.search(printed)
    recipient = _RECIPIENT.search(printed)
    pin_policy = _PIN_POLICY.search(printed)
    touch_policy = _TOUCH_POLICY.search(printed)

    if identity is None or recipient is None:
        raise SlotError(
            f"PIV slot {slot} of serial {serial} is occupied but has no recognizable "
            "age identity; refusing replacement"
        )

    recipient_value = recipient.group(1)
    identity_type = p256.recipient_type(recipient_value)
    if identity_type is None:
        raise SlotError(
            f"PIV slot {slot} of serial {serial} reports unrecognized age recipient "
            f"{recipient_value!r}; refusing replacement"
        )

    return {
        "identity": identity.group(0),
        "recipient": recipient_value,
        "type": identity_type,
        "pin_policy": pin_policy.group(1) if pin_policy else None,
        "touch_policy": touch_policy.group(1) if touch_policy else None,
    }


def _decide(request: dict[str, Any]) -> dict[str, Any]:
    """The read-only half `plan` and `apply` share.

    Queries only `ykman piv keys info` and `age-plugin-yubikey --identity`, so it stays
    PIN-less like `plugin_pgp.landing`'s own check.
    """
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
    # vault-agnostic; `landing_apply` escalates to `home.artifact` before writing.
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
        if observed.get("type") != scoped["identity_type"]:
            raise Refused(
                f"'{target['name']}' slot {scoped['slot']} of serial {scoped['serial']} "
                f"reports identity type {observed.get('type')!r}, not declared "
                f"{scoped['identity_type']!r}. Inspect age-plugin-yubikey --identity; "
                "changing identity type requires explicit native key replacement. "
                "Preserve the existing identity first."
            )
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
            and (secret_generation.path / IDENTITY).is_file()
            and (recorded_generation.path / RECIPIENT).read_text().strip()
            == observed["recipient"]
            and (secret_generation.path / IDENTITY).read_text().strip()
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


def _needs_pin_for_apply(scoped: dict[str, Any]) -> bool:
    """`tag` self-signs a PIV certificate via `ykman` (requiring the PIN); `tagpq` uses
    an unsigned RFC 9925 certificate and needs the PIN only to seal/proof when
    `pin_policy != "never"`."""
    return scoped["identity_type"] == "tag" or scoped["pin_policy"] != "never"


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """Plan a landing only when the vault is available for reconciliation."""
    if not Home(Path(request["home"]["root"])).vault_is_open:
        check_landing_scope(request["target"], request["schema"])
        return {"requires": ["vault-unlocked"], "actions": []}

    decision = _decide(request)
    scoped = decision["scoped"]

    if decision["shape"] == "noop":
        return {"requires": [], "actions": []}

    if decision["shape"] == "adopt":
        return {
            # Unlike pgp's wholly public landing record, age still proves decryption
            # before publishing the stub and recipient halves.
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
    requires: list[Any] = [
        "vault-unlocked",
        {"card-present": device},
        {"pin": f"{device}.{APPLET}.management-key"},
    ]
    if _needs_pin_for_apply(scoped):
        requires.append({"pin": f"{device}.{APPLET}.pin"})
    if scoped["touch_policy"] != "never":
        # The tagpq certificate is unsigned. Cached presence can expire before proof.
        if scoped["identity_type"] == "tag":
            requires.append(_certificate_wait(scoped).requirement())
        requires.append(_proof_wait(scoped).requirement())
    kind_label = (
        "ML-KEM-768 + P-256 (tagpq)"
        if scoped["identity_type"] == "tagpq"
        else "P-256 (tag)"
    )
    return {
        "requires": requires,
        "actions": [
            {
                "kind": "generative",
                "destructive": True,
                "summary": (
                    f"generate a {kind_label} identity in slot {scoped['slot']} of "
                    f"{device} (serial {scoped['serial']})"
                ),
            }
        ],
    }


def read_secret(request: dict[str, Any], device: str, role: str) -> str:
    """Read one delivered PIV secret from the request's secret-fd table."""
    return _plugin_io.read_request_secret(
        request, f"pin:{device}.{APPLET}.{role}", Refused
    )


def _certificate_wait(scoped: dict[str, Any]) -> interaction.Wait:
    return interaction.Wait(
        scoped["device"],
        f"generating PIV self-signed certificate (slot {scoped['slot']})",
        scoped["touch_policy"],
        "declared",
        operation="age.piv.self-sign",
    )


def _proof_wait(scoped: dict[str, Any], member: str | None = None) -> interaction.Wait:
    return interaction.Wait(
        scoped["device"],
        f"PIV decryption proof (slot {scoped['slot']})",
        scoped["touch_policy"],
        "declared",
        member,
        operation="age.piv.decrypt",
    )


def proof_requirements(
    scoped: dict[str, Any], *, include_vault: bool = True, member: str | None = None
) -> list[Any]:
    needs: list[Any] = ["vault-unlocked"] if include_vault else []
    needs.append({"card-present": scoped["device"]})
    if scoped["pin_policy"] != "never":
        needs.append({"pin": f"{scoped['device']}.{APPLET}.pin"})
    if scoped["touch_policy"] != "never":
        needs.append(_proof_wait(scoped, member).requirement())
    return needs


def pin_domain_for(scoped: dict[str, Any]) -> str:
    return (
        "PIV PIN (supplied, not FIDO)"
        if scoped["pin_policy"] != "never"
        else "none (pinPolicy=never)"
    )


def proof_notice(
    request: dict[str, Any],
    scoped: dict[str, Any],
    *,
    member: str | None = None,
    confirmed: bool = False,
) -> None:
    wait = _proof_wait(scoped, member)
    interaction.touch(
        request,
        phase=f"token waiting for touch (slot {scoped['slot']})"
        if confirmed
        else wait.phase,
        serial=scoped["serial"],
        applet=APPLET,
        pin_domain=pin_domain_for(scoped),
        policy=wait.policy,
        certainty="confirmed" if confirmed else None,
        member=member,
    )


def announce_proof_touch(request: dict[str, Any], scoped: dict[str, Any]) -> Any:
    """The terminal callback confirms the same wait, not another operation."""
    proof_notice(request, scoped)
    return lambda: proof_notice(request, scoped, confirmed=True)


def _prove(
    request: dict[str, Any],
    scoped: dict[str, Any],
    identity: Path,
    recipient: str,
    pin: str | None = None,
) -> None:
    if scoped["pin_policy"] == "never":
        pin = None
    elif pin is None:
        pin = read_secret(request, scoped["device"], "pin")
    on_touch = announce_proof_touch(request, scoped)
    proved, reason = roundtrip.round_trip(
        identity, recipient, pin=pin, serial=scoped["serial"], on_touch=on_touch
    )
    if not proved:
        raise Refused(
            f"PIV identity failed proof before publication: {reason}. The slot may already have changed; preserve it and investigate, do not regenerate automatically."
        )


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Land the identity, or adopt/no-op per `_decide`. Generation is `destructive`."""
    decision = _decide(request)
    scoped = decision["scoped"]
    target = request["target"]

    if decision["shape"] in ("adopt", "generate"):
        # `_decide` derives `secret_box` via `prospective` (vault-agnostic).
        # Escalate to `artifact` here right before writing so an open vault is enforced.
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
            (staged_secret.path / IDENTITY).write_text(observed["identity"] + "\n")
            (staged_public.path / RECIPIENT).write_text(observed["recipient"] + "\n")
            _prove(
                request, scoped, staged_secret.path / IDENTITY, observed["recipient"]
            )
            staged_secret.commit()
            committed = staged_public.commit()

        _write_landing_record(decision["public_box"], observed)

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
    management_key = read_secret(request, device, "management-key")
    pin = read_secret(request, device, "pin") if _needs_pin_for_apply(scoped) else None

    with generations.stage(
        decision["secret_box"], operation=generations.operation_id()
    ) as staged_secret:
        serial_int = int(scoped["serial"])
        slot_int = int(scoped["slot"], 16)
        pubkey_path: Path | None = None

        if scoped["identity_type"] == "tagpq":
            uncompressed, ek_pq = piv_hybrid.generate_on_card(
                scoped["serial"],
                slot_int,
                pin,
                management_key,
                scoped["pin_policy"],
                scoped["touch_policy"],
                target["name"],
            )
            stub = p256.tagpq_stub(serial_int, slot_int, ek_pq, uncompressed)
            recipient = p256.tagpq_recipient(ek_pq, uncompressed)
        else:
            assert pin is not None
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
            stub = p256.stub(serial_int, slot_int, compressed)
            recipient = p256.recipient(compressed)

            if scoped["touch_policy"] != "never":
                # Freshly generated slot key has not been touched yet, so even `cached`
                # requires a real touch to self-sign the PIV certificate.
                interaction.touch(
                    request,
                    phase=_certificate_wait(scoped).phase,
                    serial=scoped["serial"],
                    applet=APPLET,
                    pin_domain="PIV PIN and management key (supplied, not FIDO)",
                    certainty="required",
                )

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
        if pubkey_path is not None:
            pubkey_path.unlink(missing_ok=True)

        if observed is None:
            raise Refused(
                f"generation ran, but slot {scoped['slot']} of {scoped['serial']} still "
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

        (staged_secret.path / IDENTITY).write_text(stub + "\n")
        _prove(
            request,
            scoped,
            staged_secret.path / IDENTITY,
            recipient,
            pin if scoped["pin_policy"] != "never" else None,
        )
        minted = staged_secret.commit()

    with generations.stage(
        decision["public_box"],
        written=minted.written,
        operation=minted.metadata().operation,
    ) as staged_public:
        (staged_public.path / RECIPIENT).write_text(observed["recipient"] + "\n")
        published = staged_public.commit()

    # Beside the generations, not inside one, matching the adopt path above.
    _write_landing_record(decision["public_box"], observed)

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
    """How to reach a landed identity with cryptid gone without requiring a live token."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    credential = schema.get("credentials", {}).get(scoped["credential"], {})
    home = Home(Path(request["home"]["root"]))
    public_box = home.artifact("public", "age", name)
    current = generations.current(public_box)
    recorded = _record(public_box)

    if current is None and recorded is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been landed yet",
                    body=(
                        "This landing is declared but has not been recorded here yet, "
                        "so there is nothing here to recover."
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

    version_note = (
        " Requires `age-plugin-yubikey >= 0.6.0` and `age >= 1.3.0` for `tagpq` slots."
        if scoped["identity_type"] == "tagpq"
        else ""
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "`age -d -i` takes the printed `AGE-PLUGIN-YUBIKEY-1...` stub directly, the "
            "same as any other identity file; the plugin itself talks to the token for "
            "the private operation and asks for the PIV PIN and touch as this slot's own "
            f"policy requires.{version_note}"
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

    public_box = home.artifact("public", "age", target["name"])
    current = generations.current(public_box)
    recorded = _record(public_box)

    slot_error: str | None = None
    try:
        observed_identity = observe(scoped["serial"], scoped["slot"])
        observable = True
    except SlotError as error:
        observed_identity = None
        observable = False
        slot_error = str(error)
    except Unobservable:
        observed_identity = None
        observable = False
    except Refused:
        observed_identity = None
        observable = False

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "identity": observed_identity["identity"] if observed_identity else None,
        "recipient": observed_identity["recipient"] if observed_identity else None,
        "type": observed_identity["type"] if observed_identity else None,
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

    if slot_error is not None:
        findings.append(
            {
                "level": "problem",
                "message": slot_error,
                "name": "age-slot-unreadable",
            }
        )
        return {
            "requires": [],
            "actions": [],
            "observed": observed,
            "facts": {"exists": True},
            "findings": findings,
        }

    if not observable:
        if (
            recorded is not None
            and recorded.get("type") is not None
            and recorded.get("type") != scoped["identity_type"]
        ):
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"declares identity type '{scoped['identity_type']}' but "
                        f"recorded landing has '{recorded['type']}'"
                    ),
                    "name": "age-type-drift",
                }
            )
        return {
            "requires": [],
            "actions": [],
            "observed": observed,
            "facts": {"exists": None},
            "findings": findings,
        }

    if recorded is None and observed_identity is not None:
        compatible = observed_identity.get("type") == scoped["identity_type"] and all(
            (observed_identity.get(policy) or "").lower() == scoped[policy]
            for policy in ("pin_policy", "touch_policy")
        )
        if compatible:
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
        else:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"slot {scoped['slot']} of {scoped['serial']} carries an identity "
                        "this plugin has no record of, and its type or policies do not match "
                        "declared configuration; apply will refuse rather than adopt"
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
        legacy_hint = (
            " (the recorded age1yubikey1… recipient is from age-plugin-yubikey 0.5.x; "
            "0.6.0 emits age1tag1… and v1 stubs for the same classic P-256 slot)"
            if isinstance(recorded.get("recipient"), str)
            and recorded["recipient"].startswith(f"{LEGACY_RECIPIENT_PREFIX}1")
            and isinstance(observed.get("recipient"), str)
            and observed["recipient"].startswith(f"{TAG_RECIPIENT_PREFIX}1")
            else ""
        )
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"recorded {recorded.get('identity')} but slot {scoped['slot']} of "
                    f"{scoped['serial']} reports {observed['identity']}{legacy_hint}; "
                    "this needs investigation, not an apply"
                ),
                "name": "age-landing-mismatch",
            }
        )
    elif recorded is not None:
        if current is not None:
            recipient_file = current.path / RECIPIENT
            if (
                not recipient_file.is_file()
                or recipient_file.read_text().strip() != observed["recipient"]
            ):
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{current.name}/{RECIPIENT} does not match slot "
                            f"{scoped['slot']} of {scoped['serial']}; this needs "
                            "investigation or repair"
                        ),
                        "name": "age-landing-mismatch",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": f"matches the identity recorded in {current.name}",
                        "name": "age-landing-matches",
                    }
                )

        if observed["type"] is not None and scoped["identity_type"] != observed["type"]:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"declares identity type '{scoped['identity_type']}' but "
                        f"slot reports '{observed['type']}'"
                    ),
                    "name": "age-type-drift",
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
