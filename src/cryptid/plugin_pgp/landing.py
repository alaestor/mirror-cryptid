"""Landing OpenPGP keys (SIG/DEC/AUT) on the OpenPGP applet: `plan`, `apply`, `probe`,
and `recover`."""

from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..manual import Command, Step
from . import card, landing_proof as _landing_proof_mod, outputs, scope, tool
from .card import (
    declared_purposes,
    decrypt_command,
    generate_command,
    import_command,
    keyset_members,
    keyset_touch_policies,
    mints_on,
    pubkey_command,
    resolve_identifier,
    sign_command,
    status,
    touch_command,
)
from .constants import (
    APPLET,
    CERT,
    COPY_TO_CARD,
    GENERATE_ON_CARD,
    KEY,
    LANDING_RECORD,
    OCT_ALGORITHMS,
    PROOF_SAMPLE,
    PURPOSES,
)
from .errors import Refused

__all__ = [
    "LANDING_RECORD",
    "PROOF_SAMPLE",
    "check_landing_scope",
    "declared_purposes",
    "decrypt_command",
    "generate_command",
    "import_command",
    "keyset_members",
    "keyset_touch_policies",
    "landing_apply",
    "landing_plan",
    "landing_probe",
    "landing_proof",
    "landing_proof_plan",
    "landing_recover",
    "mints_on",
    "pubkey_command",
    "resolve_identifier",
    "sign_command",
    "status",
    "touch_command",
    "undeclared_on_card_keys",
]


def check_landing_scope(
    target: dict[str, Any], schema: dict[str, Any]
) -> dict[str, Any]:
    """Refuse unsupported landing shapes and fold the landing's attributes with its credential."""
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
    can_sign = bool(credential["config"].get("canSign", False))

    if purpose != "certification" and can_sign:
        raise Refused(
            f"'{target['name']}' lands a {purpose} subkey with canSign = true; "
            "only certification primaries opt into signing capability"
        )

    if recipe == GENERATE_ON_CARD and purpose == "certification" and not can_sign:
        raise Refused(
            f"'{target['name']}' lands a generate-on-card certification primary without "
            "config.canSign = true; OpenPGP cards always mint the SIG slot with both "
            "Certify and Sign capabilities"
        )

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
        if not primary_config.get("userids"):
            raise Refused(
                f"'{target['name']}' lands a generate-on-card keyset whose primary "
                f"'{primary}' declares no userids"
            )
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

    if purpose not in PURPOSES:
        raise Refused(
            f"'{target['name']}' lands a '{purpose}' credential; this plugin lands only "
            f"{', '.join(PURPOSES)}"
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
        "can_sign": can_sign,
        "algorithm": credential["config"]["algorithm"],
        "userids": credential["config"]["userids"],
        "certified_by": artifact.credential_name(
            credential["config"].get("certifiedBy") or ""
        )
        or None,
        "touch_policy": card.touch_policy(target["name"], attributes["config"]),
    }


def _copy_source_fingerprint(home, scoped: dict[str, Any]) -> str | None:
    public = generations.current(scope.public_artifact(home, scoped["credential"]))
    if public is None or not (public.path / CERT).is_file():
        return None
    with tool.sq_home() as (_, work):
        return scope.purpose_fingerprint(work, public.path / CERT, scoped["purpose"])


def _decide(request: dict[str, Any]) -> dict[str, Any]:
    """Read-only decision shared by `plan` and `apply`. Touches only `oct status`."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = outputs.home_of(request)

    identifier = resolve_identifier(scoped["serial"])
    observed = status(identifier)
    prior_destructive = request.get("prior_destructive", [])
    reset_authorized = f"{scoped['device']}.{APPLET}" in prior_destructive
    sibling_reprovisioned = (
        scoped["recipe"] == GENERATE_ON_CARD
        and scoped["purpose"] != "certification"
        and (
            reset_authorized
            or (
                scoped["certified_by"] is not None
                and f"{scoped['certified_by']}/{scoped['device']}" in prior_destructive
            )
        )
    )
    if reset_authorized and request.get("verb") == "plan":
        observed = {}

    slot_key = PURPOSES[scoped["purpose"]].slot_key
    slot = observed.get(slot_key) or {}
    fingerprint = slot.get("fingerprint")

    box = scope.public_artifact(home, target["name"])
    recorded_generation = generations.current(box)
    recorded = card.read_record(recorded_generation)

    if fingerprint is not None and (
        recorded is None
        or recorded.get("fingerprint") == fingerprint
        or sibling_reprovisioned
    ):
        if not card.slot_algorithm_matches(scoped["algorithm"], slot.get("algorithm")):
            raise Refused(
                f"'{target['name']}' on {identifier} reports algorithm "
                f"{slot.get('algorithm')!r}, not declared {scoped['algorithm']!r}; "
                "reprovision the applet or declare the matching algorithm before applying"
            )
        if slot.get("touch_policy") != scoped["touch_policy"]:
            raise Refused(
                f"'{target['name']}' on {identifier} reports touch policy "
                f"{slot.get('touch_policy')!r}, not declared {scoped['touch_policy']!r}; "
                "inspect oct status and explicitly change the policy with "
                f"oct admin --card {identifier} touch --help. Fixed policies may "
                "require key replacement; no replacement was authorized."
            )
        if scoped["recipe"] == COPY_TO_CARD:
            desired = _copy_source_fingerprint(home, scoped)
            if desired is None:
                raise Refused(
                    f"'{target['name']}' cannot compare the occupied slot to the current "
                    "source certificate; restore that public artifact before applying"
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

    if fingerprint is not None and (recorded is None or sibling_reprovisioned):
        return {
            "shape": "adopt",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "slot": slot,
            "box": box,
        }

    if fingerprint is not None and recorded is not None:
        # Drifted: the card no longer carries the key this landing's record names.
        # `probe` reports it and `plan`/`apply` refuse rather than overwriting.
        return {
            "shape": "drifted",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "recorded": recorded,
        }

    # The slot is empty. `copy-to-card` reads the credential's vault-resident secret key.
    if scoped["recipe"] == COPY_TO_CARD:
        secret = generations.current(scope.secret_artifact(home, scoped["credential"]))

        if secret is None or not (secret.path / KEY).is_file():
            raise Refused(
                f"'{target['name']}' names credential '{scoped['credential']}', which has "
                "no vault-resident secret key to copy yet -- apply the credential itself "
                "first"
            )

        desired = _copy_source_fingerprint(home, scoped)
        if desired is None:
            raise Refused(
                f"'{target['name']}' names credential '{scoped['credential']}', which has "
                "no certificate to read a fingerprint from yet -- apply the credential "
                "itself first"
            )

        return {
            "shape": "import",
            "scoped": scoped,
            "identifier": identifier,
            "observed": observed,
            "box": box,
            "keyfile": secret.path / KEY,
            "fingerprint": desired,
        }

    # The slot is empty. Only the keyset's primary (`certification` purpose) may mint.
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

        member_slot_key = PURPOSES[purpose].slot_key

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


def landing_proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    return _landing_proof_mod.landing_proof_plan(request, check_landing_scope)


def landing_proof(
    request: dict[str, Any],
    *,
    user_pin: str | None = None,
    certificate_input: Path | None = None,
    certificate_output: Path | None = None,
) -> dict[str, Any]:
    return _landing_proof_mod.landing_proof(
        request,
        check_landing_scope,
        user_pin=user_pin,
        certificate_input=certificate_input,
        certificate_output=certificate_output,
    )


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do, from the same read-only decision `apply` makes."""
    scoped = check_landing_scope(request["target"], request["schema"])
    home = outputs.home_of(request)
    if not home.vault_is_open:
        needs_admin = (
            scoped["recipe"] == COPY_TO_CARD or scoped["purpose"] == "certification"
        )
        summary = (
            f"copy '{scoped['credential']}' to the {scoped['purpose']} slot on "
            f"{scoped['device']}, once the vault is open"
            if scoped["recipe"] == COPY_TO_CARD
            else f"land the {scoped['purpose']} key on {scoped['device']}, once the vault is open"
        )
        return {
            "requires": _landing_proof_mod.proof_requirements(
                scoped, {}, admin=needs_admin
            ),
            "actions": [
                {
                    "kind": (
                        "generative"
                        if scoped["recipe"] == GENERATE_ON_CARD
                        and scoped["purpose"] == "certification"
                        else "derived"
                    ),
                    **({"destructive": True} if needs_admin else {}),
                    "summary": summary,
                }
            ],
        }

    credential = scoped["credential"]
    promised = request.get("promised", [])

    # `_decide` refuses a `copy-to-card` whose credential has no vault-resident secret,
    # which is right for `apply` and wrong for a plan whose own batch is about to mint it.
    if (
        scoped["recipe"] == COPY_TO_CARD
        and artifact.promised_side(promised, credential, "private")
        and generations.current(scope.secret_artifact(home, credential)) is None
    ):
        return {
            "requires": _landing_proof_mod.proof_requirements(scoped, {}, admin=True),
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

    # `oct admin generate` mints the whole keyset in one invocation, so a subkey's own
    # `generate-on-card` landing defers to its primary when both are in the same batch.
    if (
        scoped["recipe"] == GENERATE_ON_CARD
        and scoped["purpose"] != "certification"
        and scoped["certified_by"] is not None
        and artifact.promised_side(promised, scoped["certified_by"], "public")
        and mints_on(request["schema"], scoped["certified_by"], scoped["device"])
    ):
        return {
            "requires": _landing_proof_mod.proof_requirements(scoped, {}),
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
            "requires": _landing_proof_mod.proof_requirements(
                scoped, decision["observed"]
            ),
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
            "requires": _landing_proof_mod.proof_requirements(
                scoped, decision["observed"], admin=True
            ),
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
        "requires": _landing_proof_mod.proof_requirements(
            scoped, decision["observed"], admin=True
        ),
        "actions": [action],
    }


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
            cert_dest = (
                staged.path / CERT if scoped["recipe"] == GENERATE_ON_CARD else None
            )
            proved = landing_proof(request, certificate_output=cert_dest)

            if proved["result"] != "proved":
                raise Refused(
                    f"'{target['name']}' is on {decision['identifier']} but failed proof, "
                    f"so it was not adopted: {proved['reason']}"
                )

            card.write_record(staged.path, slot)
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
        admin_pin = card.read_pin(request, device, "admin")
        slot_key = PURPOSES[scoped["purpose"]].slot_key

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
                    "cannot be undone by cryptid; inspect `oct status` and check whether "
                    "a wrong User PIN or missed touch caused the failure before retrying "
                    "or re-provisioning the slot"
                )

            observed = card.set_touch_policies(
                decision["identifier"],
                {scoped["purpose"]: scoped["touch_policy"]},
                {scoped["purpose"]: decision["fingerprint"]},
                admin_pin,
            )
            slot = observed[slot_key]
            card.write_record(staged.path, slot)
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
    admin_pin = card.read_pin(request, device, "admin")
    user_pin = card.read_pin(request, device, "user")

    slot_key = PURPOSES[scoped["purpose"]].slot_key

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
        try:
            tool.run_fd_paths(argv, {"{admin}": admin_pin, "{user}": user_pin})
        except Refused as error:
            raise Refused(
                f"oct admin generate failed on {decision['identifier']}: {error}. "
                "Key material on the device may already have changed and cannot be "
                "undone by cryptid; inspect `oct status` before retrying or reprovisioning"
            ) from error

        observed_after = status(decision["identifier"])
        policies = decision["touch_policies"]
        fingerprints = {}
        for purpose in policies:
            slot = observed_after.get(PURPOSES[purpose].slot_key) or {}
            fingerprint = slot.get("fingerprint")
            if not fingerprint:
                raise Refused(
                    f"oct admin generate ran, but {decision['identifier']} still reports "
                    f"no {purpose} key; nothing was recorded. Key material on the "
                    "device may already have changed and cannot be undone by cryptid"
                )
            fingerprints[purpose] = fingerprint

        # Publish the certificate generated alongside the on-card keyset so downstream
        # consumers and `probe` can inspect it without spending a User PIN on `oct pubkey`.
        cert_path = staged.path / CERT
        output.rename(cert_path)

        # Prove the staged certificate and live card key before setting touch policies.
        proved = landing_proof(request, user_pin=user_pin, certificate_input=cert_path)

        if proved["result"] != "proved":
            raise Refused(
                f"'{target['name']}' was generated on {decision['identifier']} but failed "
                f"proof, so nothing was recorded: {proved['reason']}. The slot's key "
                "material was already generated on the device -- this cannot be undone "
                "by cryptid; inspect `oct status` and check whether a wrong User PIN or "
                "missed touch caused the failure before retrying or re-provisioning the slot"
            )

        if (
            decision["include_dec"]
            and policies.get("encryption") in card.IRREVERSIBLE_TOUCH_POLICIES
        ):
            dec_proved = _landing_proof_mod.prove_generated_dec(
                request,
                serial=scoped["serial"],
                identifier=decision["identifier"],
                fingerprint=fingerprints["encryption"],
                certificate_input=cert_path,
                user_pin=user_pin,
                touch_policy=(observed_after.get("decryption_key") or {}).get(
                    "touch_policy"
                ),
            )
            if dec_proved["result"] != "proved":
                raise Refused(
                    f"'{target['name']}' generated a DEC subkey on {decision['identifier']} "
                    f"that failed proof before locking touch policy "
                    f"{policies['encryption']!r}, so nothing was locked or recorded: "
                    f"{dec_proved['reason']}. Inspect `oct status` before retrying or "
                    "re-provisioning the slot"
                )

        observed = card.set_touch_policies(
            decision["identifier"], policies, fingerprints, admin_pin
        )
        slot = observed[slot_key]
        card.write_record(staged.path, slot)
        committed = staged.commit()

    summary = f"generated {slot.get('fingerprint')} on {decision['identifier']} as {committed.name}"
    action = {"kind": "generative", "destructive": True, "summary": summary}

    return {
        "requires": [],
        "actions": [action],
        "observed": {"fingerprint": slot.get("fingerprint")},
    }


def landing_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to reach a landed slot with cryptid gone, even when the token is absent."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    credential = schema.get("credentials", {}).get(scoped["credential"], {})
    home = outputs.home_of(request)

    box = scope.public_artifact(home, name)
    recorded = card.read_record(generations.current(box))

    identifier: str
    fingerprint: str | None
    try:
        identifier = resolve_identifier(scoped["serial"])
        observed_status = status(identifier)
        slot_key = PURPOSES[scoped["purpose"]].slot_key
        slot = observed_status.get(slot_key) or {}
        fingerprint = slot.get("fingerprint")
    except Refused:
        identifier = f"CARD-ID (serial {scoped['serial']})"
        fingerprint = recorded.get("fingerprint") if recorded else None

    if fingerprint is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been landed yet",
                    body=(
                        "This landing is declared but has no recorded or observed key in "
                        "its slot, so there is nothing here to recover."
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

    if scoped["recipe"] == COPY_TO_CARD:
        public_box = scope.public_artifact(home, scoped["credential"])
        current_public = generations.current(public_box)
        cert_path = (
            current_public.path / CERT
            if current_public is not None
            else public_box / "CURRENT" / CERT
        )
        read = Step(
            title=f"{name}: read what it is",
            body=(
                "The public certificate lives on disk in the credential's public "
                f"generation and carries fingerprint {fingerprint}. Inspect it without "
                "touching the card or opening the vault."
            ),
            commands=(Command(("sq", "inspect", str(cert_path))),),
        )
    else:
        if scoped["purpose"] == "certification":
            userids = scoped["userids"]
        else:
            primary = schema.get("credentials", {}).get(
                scoped["certified_by"] or "", {}
            )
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
                    (
                        "oct",
                        "pubkey",
                        "--card",
                        identifier,
                        *(f"--userid={uid}" for uid in userids),
                    )
                    if userids
                    else ("oct", "pubkey", "--card", identifier),
                    "prompts for the User PIN",
                ),
            ),
        )

    if scoped["purpose"] == "certification" and not scoped["can_sign"]:
        use = Step(
            title=f"{name}: use it",
            body=(
                "This certification primary is certify-only (`canSign = false`), loaded "
                "in the card's SIG slot. Use `oct pubkey` or GnuPG (`gpg --card-status`) "
                "to issue certifications; the User PIN authorizes it and touch policy "
                "applies as declared."
            ),
            commands=(Command(("gpg", "--card-status")),),
        )
    elif scoped["purpose"] in ("certification", "signing"):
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
    """Observed reality of one landing: what `oct status` reports for this slot against
    what was last recorded. PIN-less, and returns `exists: None` when the card is absent."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = outputs.home_of(request)

    box = scope.public_artifact(home, target["name"])
    current = generations.current(box)
    recorded = card.read_record(current)

    try:
        identifier = resolve_identifier(scoped["serial"])
        observed_status = status(identifier)
    except Refused:
        return {
            "requires": [],
            "actions": [],
            "observed": {
                "generation": current.name if current else None,
                "fingerprint": None,
                "algorithm": None,
                "touch_policy": None,
            },
            "facts": {"exists": None},
            "findings": [],
        }

    slot_key = PURPOSES[scoped["purpose"]].slot_key
    slot = observed_status.get(slot_key) or {}
    slot_fpr = slot.get("fingerprint")

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "fingerprint": slot_fpr,
        "algorithm": slot.get("algorithm"),
        "touch_policy": slot.get("touch_policy"),
    }

    findings: list[dict[str, str]] = []

    if recorded is None and slot_fpr is not None:
        algo_ok = card.slot_algorithm_matches(
            scoped["algorithm"], slot.get("algorithm")
        )
        policy_ok = scoped["touch_policy"] == slot.get("touch_policy")
        adoptable = algo_ok and policy_ok
        if scoped["recipe"] == COPY_TO_CARD:
            desired = _copy_source_fingerprint(home, scoped)
            if desired is None or desired != slot_fpr:
                adoptable = False
        remediation = (
            "apply will adopt it"
            if adoptable
            else "declared settings do not match the slot; apply will refuse to adopt it"
        )
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"{identifier} carries a {scoped['purpose']} key this plugin has no "
                    f"record of; {remediation}"
                ),
                "name": "pgp-landing-unrecorded",
            }
        )
        if not algo_ok:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"declares algorithm '{scoped['algorithm']}' but {identifier} "
                        f"reports '{slot.get('algorithm')}'"
                    ),
                    "name": "pgp-algorithm-agrees",
                }
            )
        if not policy_ok:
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
    elif recorded is not None and recorded.get("fingerprint") != slot_fpr:
        reported = slot_fpr if slot_fpr is not None else "an empty slot"
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"recorded {recorded.get('fingerprint')} but {identifier} reports "
                    f"{reported}; this needs investigation, not an apply"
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

        if not card.slot_algorithm_matches(scoped["algorithm"], slot.get("algorithm")):
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"declares algorithm '{scoped['algorithm']}' but {identifier} "
                        f"reports '{slot.get('algorithm')}'"
                    ),
                    "name": "pgp-algorithm-agrees",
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

        if scoped["recipe"] == COPY_TO_CARD:
            desired = _copy_source_fingerprint(home, scoped)
            if desired is None:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"source credential '{scoped['credential']}' has no public "
                            "certificate to compare against"
                        ),
                        "name": "pgp-source-cert-missing",
                    }
                )
            elif desired != slot_fpr:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"source credential '{scoped['credential']}' now has "
                            f"{desired} but {identifier} still holds {slot_fpr}; "
                            "re-importing requires explicit authorization"
                        ),
                        "name": "pgp-landing-mismatch",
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
        "facts": {"exists": slot_fpr is not None},
        "findings": findings,
    }


def undeclared_on_card_keys(
    schema: dict[str, Any],
    device: str,
    identifier: str,
    observed_status: dict[str, Any],
) -> list[dict[str, str]]:
    """DEC/AUT slots `oct status` reports material in that no landing on `device` declares."""
    declared = declared_purposes(schema, device)
    findings = []

    for purpose in ("encryption", "authentication"):
        if purpose in declared:
            continue

        slot_key = PURPOSES[purpose].slot_key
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
