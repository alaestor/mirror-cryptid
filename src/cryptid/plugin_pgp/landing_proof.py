"""Proving OpenPGP card landings: binding checks, certification proofs, and per-slot
functional checks."""

import re
from pathlib import Path
from typing import Any

from .. import generations, interaction
from . import card, outputs, scope, tool
from .constants import (
    APPLET,
    AUT_PROOF_UNSUPPORTED,
    BAD_SIGNATURES,
    CERT,
    FIELDS,
    GENERATE_ON_CARD,
    PROOF_SAMPLE,
    PURPOSES,
)
from .errors import Refused


def proof_requirements(
    scoped: dict[str, Any],
    observed: dict[str, Any],
    *,
    admin: bool = False,
    prove_dec: bool = False,
) -> list[Any]:
    """Disclose authentication and possible physical presence for native operations."""
    device, purpose = scoped["device"], scoped["purpose"]
    uses: list[str] = []

    if scoped["recipe"] == GENERATE_ON_CARD:
        # Standalone proof/adopt reconstructs the live certificate via `oct pubkey` (SIG).
        # During `generate` (`admin=True`), `oct admin generate` writes the cert directly.
        if not admin:
            uses.append("signature_key")
        if purpose != "authentication":
            uses.append(PURPOSES[purpose].slot_key)
    else:
        if purpose == "certification":
            # Every landed certification primary is proved via `oct pubkey` (SIG),
            # plus `oct sign detached` (SIG) when `canSign = true`.
            uses.append("signature_key")
            if scoped["can_sign"]:
                uses.append("signature_key")
        elif purpose != "authentication":
            uses.append(PURPOSES[purpose].slot_key)

    if prove_dec:
        uses.append(PURPOSES["encryption"].slot_key)

    needs: list[Any] = []
    if admin or uses:
        needs.append("vault-unlocked")
    needs.append({"card-present": device})
    if admin:
        needs.append({"pin": f"{device}.{APPLET}.admin"})
    if uses or (admin and scoped["recipe"] == GENERATE_ON_CARD):
        needs.append({"pin": f"{device}.{APPLET}.user"})
    if uses:
        # One allowance per native operation; an unknown policy may ask for touch,
        # and a cached policy may satisfy more than one operation.
        touches = sum(
            (observed.get(slot) or {}).get("touch_policy") != "Off" for slot in uses
        )
        if touches:
            needs.append({"touch": touches})
    return needs


def binding_problem(prose: str, fingerprint: str, purpose: str) -> str | None:
    bad = BAD_SIGNATURES.search(prose)
    if bad and int(bad.group(1)) > 0:
        return f"certificate carries {bad.group(1)} invalid binding signature(s)"

    label = "Fingerprint" if purpose == "certification" else "Subkey"
    flags_for_purpose = (
        {"transport encryption", "data-at-rest encryption"}
        if purpose == "encryption"
        else {purpose}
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


def _primary_userids(
    scoped: dict[str, Any], schema: dict[str, Any]
) -> list[str] | None:
    if scoped["purpose"] == "certification":
        return scoped["userids"] or None
    primary = schema.get("credentials", {}).get(scoped["certified_by"] or "")
    return (primary or {}).get("config", {}).get("userids") or None


def _announce_touch(
    request: dict[str, Any],
    serial: str,
    phase: str,
    policy: str | None,
) -> None:
    interaction.touch(
        request,
        phase=phase,
        serial=serial,
        applet=APPLET,
        pin_domain="OpenPGP user PIN (supplied)",
        policy=policy,
    )


def _pubkey_phase(label: str, policy: str | None) -> str:
    if policy in ("On", "Fixed"):
        return f"{label} (non-cached policy may request multiple touches)"
    return label


def _prove_live_certification(
    request: dict[str, Any],
    serial: str,
    identifier: str,
    userids: list[str],
    user_pin: str,
    fingerprint: str,
    scratch_path: Path,
    work: Path,
    touch_policy: str | None,
) -> tuple[Path | None, str | None]:
    """Reconstruct a certificate via `oct pubkey` and verify its live self-certification."""
    pubkey_path = scratch_path / "live-pubkey.pgp"
    _announce_touch(
        request,
        serial,
        _pubkey_phase("OpenPGP certification proof (SIG)", touch_policy),
        touch_policy,
    )
    try:
        pubkey_path.write_text(
            tool.run_fd_paths(
                card.pubkey_command(identifier, userids), {"{user}": user_pin}
            )
        )
        live_prose = tool.sq(work, "inspect", str(pubkey_path))
    except Refused as failure:
        return None, f"could not read {identifier}'s certificate back: {failure}"

    if problem := binding_problem(live_prose, fingerprint, "certification"):
        return None, f"{identifier}: {problem}"

    return pubkey_path, None


def _prove_signature(
    request: dict[str, Any],
    serial: str,
    identifier: str,
    pubkey_path: Path,
    sample: Path,
    user_pin: str,
    scratch_path: Path,
    work: Path,
    touch_policy: str | None,
) -> str | None:
    signature = scratch_path / "sample.sig"
    _announce_touch(request, serial, "OpenPGP signing proof (SIG)", touch_policy)
    try:
        signature.write_text(
            tool.run_fd_paths(
                card.sign_command(identifier, sample), {"{user}": user_pin}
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
        return f"{identifier}'s SIG key failed to sign or verify: {failure}"
    return None


def _prove_decryption(
    request: dict[str, Any],
    serial: str,
    identifier: str,
    pubkey_path: Path,
    sample: Path,
    user_pin: str,
    scratch_path: Path,
    touch_policy: str | None,
) -> str | None:
    encrypted = scratch_path / "sample.enc"
    gnupg = scratch_path / "gnupg"
    gnupg.mkdir(mode=0o700)
    try:
        # GnuPG emits the packet format oct decrypt can read; sq uses v6 PKESK.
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
        _announce_touch(request, serial, "OpenPGP decryption proof (DEC)", touch_policy)
        decrypted = tool.run_fd_paths(
            card.decrypt_command(identifier, encrypted), {"{user}": user_pin}
        )
    except Refused as failure:
        return f"{identifier}'s DEC key failed to decrypt: {failure}"

    if decrypted.encode() != PROOF_SAMPLE:
        return f"{identifier} decrypted something other than what was encrypted to it"
    return None


def prove_generated_dec(
    request: dict[str, Any],
    *,
    serial: str,
    identifier: str,
    fingerprint: str,
    certificate_input: Path,
    user_pin: str,
    touch_policy: str | None,
) -> dict[str, Any]:
    """Prove a jointly generated DEC slot before locking an irreversible touch policy."""
    with tool.sq_home() as (scratch_path, work):
        try:
            prose = tool.sq(work, "inspect", str(certificate_input))
        except Refused as failure:
            return {
                "result": "failed",
                "reason": f"could not inspect generated certificate: {failure}",
            }
        if problem := binding_problem(prose, fingerprint, "encryption"):
            return {"result": "failed", "reason": f"{identifier}: {problem}"}

        sample = scratch_path / "sample"
        sample.write_bytes(PROOF_SAMPLE)
        if dec_error := _prove_decryption(
            request,
            serial,
            identifier,
            certificate_input,
            sample,
            user_pin,
            scratch_path,
            touch_policy,
        ):
            return {"result": "failed", "reason": dec_error}

    return {
        "result": "proved",
        "reason": f"{fingerprint} is bound and decrypted a round-trip sample",
    }


def landing_proof_plan(request: dict[str, Any], check_scope_fn) -> dict[str, Any]:
    scoped = check_scope_fn(request["target"], request["schema"])
    observed = card.status(card.resolve_identifier(scoped["serial"]))
    slot = PURPOSES[scoped["purpose"]].slot_key
    if not (observed.get(slot) or {}).get("fingerprint"):
        return {"requires": []}
    return {"requires": proof_requirements(scoped, observed)}


def landing_proof(
    request: dict[str, Any],
    check_scope_fn,
    *,
    user_pin: str | None = None,
    certificate_input: Path | None = None,
    certificate_output: Path | None = None,
) -> dict[str, Any]:
    """Prove a landing: certification binding plus the per-purpose live card proof."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_scope_fn(target, schema)
    identifier = card.resolve_identifier(scoped["serial"])

    slot_key = PURPOSES[scoped["purpose"]].slot_key
    observed = card.status(identifier)
    slot = observed.get(slot_key) or {}
    fingerprint = slot.get("fingerprint")
    sig_policy = (observed.get("signature_key") or {}).get("touch_policy")
    dec_policy = (observed.get("decryption_key") or {}).get("touch_policy")

    if fingerprint is None:
        return {
            "result": "failed",
            "reason": f"'{target['name']}' is not on {identifier} yet; there is nothing to prove",
        }

    live_reconstruction = scoped["recipe"] == GENERATE_ON_CARD
    vault_pubkey_path: Path | None = None
    userids = _primary_userids(scoped, schema)

    if live_reconstruction:
        if not userids and certificate_input is None:
            return {
                "result": "failed",
                "reason": (
                    f"'{target['name']}' has no certification primary's userids to "
                    "reconstruct a certificate under"
                ),
            }
    else:
        home = outputs.home_of(request)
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

    with tool.sq_home() as (scratch_path, work):
        if live_reconstruction:
            if certificate_input is not None:
                pubkey_path = certificate_input
            else:
                assert userids is not None
                if user_pin is None:
                    user_pin = card.read_pin(request, scoped["device"], "user")
                pubkey_path = scratch_path / "pubkey.pgp"
                _announce_touch(
                    request,
                    scoped["serial"],
                    _pubkey_phase("OpenPGP public key readback (SIG)", sig_policy),
                    sig_policy,
                )
                try:
                    pubkey_path.write_text(
                        tool.run_fd_paths(
                            card.pubkey_command(identifier, userids),
                            {"{user}": user_pin},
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

        try:
            prose = tool.sq(work, "inspect", str(pubkey_path))
        except Refused as failure:
            return {
                "result": "failed",
                "reason": f"could not inspect {identifier}'s certificate: {failure}",
            }

        if problem := binding_problem(prose, fingerprint, scoped["purpose"]):
            return {
                "result": "failed",
                "reason": f"{identifier}: {problem}",
            }

        def _publish_cert() -> None:
            if certificate_output is not None and live_reconstruction:
                certificate_output.write_bytes(pubkey_path.read_bytes())

        binding = f"{fingerprint} is bound by a valid certification on {identifier}"

        if scoped["purpose"] == "authentication":
            _publish_cert()
            return {"result": "proved", "reason": f"{binding}; {AUT_PROOF_UNSUPPORTED}"}

        sample = scratch_path / "sample"
        sample.write_bytes(PROOF_SAMPLE)

        if user_pin is None:
            user_pin = card.read_pin(request, scoped["device"], "user")

        if scoped["purpose"] == "certification":
            if not live_reconstruction:
                if not userids:
                    return {
                        "result": "failed",
                        "reason": (
                            f"'{target['name']}' declares no userids to prove "
                            "live card certification under"
                        ),
                    }
                _, live_error = _prove_live_certification(
                    request,
                    scoped["serial"],
                    identifier,
                    userids,
                    user_pin,
                    fingerprint,
                    scratch_path,
                    work,
                    sig_policy,
                )
                if live_error is not None:
                    return {"result": "failed", "reason": live_error}

                if not scoped["can_sign"]:
                    _publish_cert()
                    return {
                        "result": "proved",
                        "reason": f"{binding}; a live certification signature verified",
                    }

            if sign_error := _prove_signature(
                request,
                scoped["serial"],
                identifier,
                pubkey_path,
                sample,
                user_pin,
                scratch_path,
                work,
                sig_policy,
            ):
                return {"result": "failed", "reason": sign_error}

            _publish_cert()
            return {
                "result": "proved",
                "reason": f"{binding}; a real signature verified",
            }

        if scoped["purpose"] == "signing":
            if sign_error := _prove_signature(
                request,
                scoped["serial"],
                identifier,
                pubkey_path,
                sample,
                user_pin,
                scratch_path,
                work,
                sig_policy,
            ):
                return {"result": "failed", "reason": sign_error}

            _publish_cert()
            return {
                "result": "proved",
                "reason": f"{binding}; a real signature verified",
            }

        if dec_error := _prove_decryption(
            request,
            scoped["serial"],
            identifier,
            pubkey_path,
            sample,
            user_pin,
            scratch_path,
            dec_policy,
        ):
            return {"result": "failed", "reason": dec_error}

        _publish_cert()
        return {"result": "proved", "reason": f"{binding}; a real round trip decrypted"}
