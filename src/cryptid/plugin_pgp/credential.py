"""Credential lifecycle for OpenPGP primaries and subkeys: `plan`, `apply`, `probe`,
`export`, and `recover`."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manual import Command, Step, card_credential_recovery, generation_listing
from . import mint, outputs, scope, tool
from .constants import CERT, EXPIRES, KEY, PURPOSE, WARNING_WINDOW
from .errors import Refused


def _primary_label(attributes: dict[str, Any]) -> str:
    return "certification+signing" if attributes.get("canSign") else "certify-only"


def plan_credential(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    promised: list[str],
    schema: dict[str, Any],
) -> dict[str, Any]:
    """Plan minting an offline/vault-resident OpenPGP primary or subkey."""
    if artifact.generated_landing(schema, target["name"]) is not None:
        return {"requires": [], "actions": []}

    is_primary = attributes["purpose"] == PURPOSE

    if not home.vault_is_open:
        if is_primary:
            identities = attributes["userids"]
            return {
                "requires": ["vault-unlocked"],
                "actions": [
                    {
                        "kind": "generative",
                        "summary": (
                            f"mint a {_primary_label(attributes)} "
                            f"{attributes['algorithm']} primary for {', '.join(identities)}"
                        ),
                        "commands": mint.mint_commands(
                            home, target["name"], attributes, identities
                        ),
                    }
                ],
            }
        certified_by = artifact.credential_name(attributes["certifiedBy"])
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['purpose']} subkey under '{certified_by}', "
                        "once the vault is open to read it"
                    ),
                }
            ],
        }

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])
    if generations.orphaned(secret, public) is not None:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "derived",
                    "summary": "extract the missing certificate from the existing key",
                }
            ],
        }

    if generations.current(secret) is not None:
        return {"requires": [], "actions": []}

    if is_primary:
        identities = attributes["userids"]
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {_primary_label(attributes)} "
                        f"{attributes['algorithm']} primary for {', '.join(identities)}"
                    ),
                    "commands": mint.mint_commands(
                        home, target["name"], attributes, identities
                    ),
                }
            ],
        }

    certified_by = artifact.credential_name(attributes["certifiedBy"])
    if artifact.promised_side(promised, certified_by, "private") and (
        generations.current(scope.secret_artifact(home, certified_by)) is None
    ):
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['algorithm']} {attributes['purpose']} subkey "
                        f"under '{certified_by}', once it has been minted"
                    ),
                }
            ],
        }

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"mint a {attributes['algorithm']} {attributes['purpose']} subkey "
                    f"under '{certified_by}'"
                ),
                "commands": mint.mint_subkey_commands(
                    home, target["name"], attributes, certified_by
                ),
            }
        ],
    }


def _stage_public_certificate(
    work: Path, candidate: Path, destination: Path, purpose: str
) -> dict[str, Any]:
    tool.run(mint.publish_public(work, candidate, destination))
    return scope.inspect(work, candidate, purpose)


def _recover_certificate(
    home: Home, orphan: generations.Generation, public: Path, purpose: str
) -> dict[str, Any]:
    """Repair an orphaned secret generation by re-extracting its public certificate
    without reminting."""
    key = orphan.path / KEY

    with tool.sq_home(parent=home.private) as (work, tool_home):
        scope.gate(work)
        with generations.stage(
            public, written=orphan.written, operation=orphan.metadata().operation
        ) as staged_public:
            certificate = tool_home / CERT
            tool.run(mint.strip_secret(tool_home, key, certificate))
            observed = _stage_public_certificate(
                tool_home, certificate, staged_public.path / CERT, purpose
            )
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"{orphan.name} was minted but its certificate never committed; "
                    f"extracted it now as {published.name}, without reminting"
                ),
            }
        ],
        "observed": observed,
    }


def apply_credential(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    schema: dict[str, Any],
) -> dict[str, Any]:
    """Mint a primary or subkey, committing secret before public so crashes leave an
    extractable orphan rather than an unbacked public certificate."""
    if artifact.generated_landing(schema, target["name"]) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is generated on card; its landing mints the key, "
                "not this apply"
            ),
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])
    purpose = attributes["purpose"]

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_certificate(home, orphan, public, purpose)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    is_primary = purpose == PURPOSE
    certified_by = (
        None if is_primary else artifact.credential_name(attributes["certifiedBy"])
    )
    primary_key = (
        None
        if is_primary
        else mint.primary_key(home, target["name"], certified_by or "")
    )

    with tool.sq_home(parent=home.private) as (work, tool_home):
        scope.gate(work)
        written = generations.now()

        with (
            generations.stage(
                secret, written=written, operation=generations.operation_id()
            ) as staged_secret,
            generations.stage(
                public, written=written, operation=staged_secret.metadata.operation
            ) as staged_public,
        ):
            key = staged_secret.path / KEY
            certificate = tool_home / CERT

            if is_primary:
                commands = mint.mint(
                    tool_home,
                    key,
                    certificate,
                    tool_home / "rev-cert.pgp",
                    attributes,
                    attributes["userids"],
                )
            else:
                assert primary_key is not None
                commands = mint.mint_subkey(
                    tool_home, primary_key, key, certificate, attributes
                )

            for argv in commands:
                tool.run(argv)

            observed = _stage_public_certificate(
                tool_home, certificate, staged_public.path / CERT, purpose
            )

            minted = staged_secret.commit()
            published = staged_public.commit()

    summary = (
        f"minted {observed['fingerprint']} as {minted.name}, with its "
        f"certificate as {published.name}"
        if is_primary
        else (
            f"minted a {purpose} subkey under '{certified_by}' as "
            f"{minted.name}, with its certificate as {published.name}"
        )
    )
    return {
        "requires": [],
        "actions": [{"kind": "generative", "summary": summary}],
        "observed": observed,
    }


def probe_credential(
    request: dict[str, Any], *, now_fn: Callable[[], datetime]
) -> dict[str, Any]:
    """Observed reality of one OpenPGP credential from disk and `sq inspect`."""
    target = request["target"]
    home = outputs.home_of(request)
    name = target["name"]
    producer = artifact.generated_landing(request.get("schema", {}), name)
    public = generations.current(scope.public_artifact(home, producer or name))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "certificate": None,
    }

    secret = None
    if producer is None and home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, name))
        observed["secret"] = secret.name if secret else None
        observed["key"] = bool(secret and (secret.path / KEY).is_file())
    else:
        # Vault is closed or material is card-resident; do not claim the key is absent.
        observed["key"] = None

    cert_purpose_fp: str | None = None
    key_purpose_fp: str | None = None
    key_inspect_error: str | None = None
    if public is not None and (public.path / CERT).is_file():
        purpose = target["attributes"]["purpose"]
        with tool.sq_home() as (_, work):
            observed["certificate"] = scope.inspect(work, public.path / CERT, purpose)
            if producer is None and home.vault_is_open and observed["key"]:
                assert secret is not None
                try:
                    cert_purpose_fp = scope.purpose_fingerprint(
                        work, public.path / CERT, purpose
                    )
                    key_purpose_fp = scope.purpose_fingerprint(
                        work, secret.path / KEY, purpose
                    )
                except Refused as error:
                    key_inspect_error = str(error)

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    known = facts(observed)

    findings = []

    if known["exists"]:
        certificate = observed["certificate"]
        findings += algorithm_agrees(declared.get("algorithm"), known["algorithm"])
        findings += expiry_is_not_imminent(known["expires"], now_fn=now_fn)
        if declared.get("purpose") != PURPOSE:
            primary_expiry = expires(certificate.get("primary_expires"))
            if primary_expiry is not None and primary_expiry != known["expires"]:
                findings += expiry_is_not_imminent(primary_expiry, now_fn=now_fn)
        if certificate.get("revoked"):
            findings.append(
                {
                    "level": "problem",
                    "message": "certificate or active subkey is revoked",
                    "name": "pgp-key-revoked",
                }
            )
        if declared.get("purpose") == PURPOSE:
            flags_text = certificate.get("flags") or ""
            observed_flags = {
                flag.strip() for flag in flags_text.split(",") if flag.strip()
            }
            if observed_flags:
                declared_sign = bool(declared.get("canSign", False))
                observed_sign = "signing" in observed_flags or bool(
                    certificate.get("has_signing_subkey", False)
                )
                if declared_sign != observed_sign:
                    findings.append(
                        {
                            "level": "problem",
                            "message": (
                                f"declares canSign={declared_sign} but certificate "
                                f"reports signing capability={observed_sign}"
                            ),
                            "name": "pgp-cansign-agrees",
                        }
                    )
            declared_uids = declared.get("userids") or []
            observed_uids = set(certificate.get("userids") or [])
            missing_uids = [uid for uid in declared_uids if uid not in observed_uids]
            if missing_uids:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            "certificate is missing declared user ID(s): "
                            + ", ".join(missing_uids)
                        ),
                        "name": "pgp-userids-agree",
                    }
                )

    if (
        producer is None
        and home.vault_is_open
        and known["exists"]
        and not observed["key"]
    ):
        # The public certificate exists while the open vault has no corresponding key.pgp.
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"the certificate exists but {KEY} does not; the secret key is "
                    "missing or was never produced here"
                ),
                "name": "pgp-secret-material-missing",
            }
        )
    elif key_inspect_error is not None:
        findings.append(
            {
                "level": "problem",
                "message": f"could not verify {KEY} against {CERT}: {key_inspect_error}",
                "name": "pgp-key-cert-mismatch",
            }
        )
    elif cert_purpose_fp is not None and key_purpose_fp != cert_purpose_fp:
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"{KEY} ({key_purpose_fp}) does not match {CERT} ({cert_purpose_fp})"
                ),
                "name": "pgp-key-cert-mismatch",
            }
        )

    findings += sole_certifier(target, request.get("schema", {}))

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": known["exists"]},
        "findings": findings,
    }


def sole_certifier(
    target: dict[str, Any], schema: dict[str, Any]
) -> list[dict[str, str]]:
    """Warn when a `generate-on-card` certification primary is landed on only one device."""
    attributes = target["attributes"]
    if attributes.get("purpose") != PURPOSE:
        return []

    name = target["name"]
    if artifact.generated_landing(schema, name) is None:
        return []

    landed_on = [
        entry
        for entry in schema.get("landings", {}).values()
        if entry.get("credential") == name
    ]

    if len(landed_on) > 1:
        return []

    return [
        {
            "level": "warning",
            "message": (
                "this hardware-exposure certification primary is landed on only one "
                "device; losing that token loses the only copy of the certifier"
            ),
            "name": "sole-certifier",
        }
    ]


def facts(observed: dict[str, Any]) -> dict[str, Any]:
    """Reduce observed `sq inspect` output to the fields needed for probe findings."""
    certificate = observed.get("certificate")

    if certificate is None:
        return {"exists": False, "algorithm": None, "expires": None}

    family, bits = certificate["algorithm"], certificate.get("bits")
    algorithm = None
    if family == "RSA" and bits is not None:
        algorithm = f"rsa{bits}"
    elif family == "EdDSA" and bits == "256":
        algorithm = "ed25519"
    elif family == "ECDH" and bits == "256":
        if certificate.get("curve") == "Curve25519":
            algorithm = "ed25519"
        else:
            algorithm = certificate.get("curve")

    return {
        "exists": True,
        "algorithm": algorithm,
        "expires": expires(certificate["expires"]),
        "fingerprint": certificate["fingerprint"],
    }


def algorithm_agrees(
    declared: str | None, observed: str | None
) -> list[dict[str, str]]:
    """Compare declared versus observed certificate algorithm."""
    if observed is None:
        return [
            {
                "level": "warning",
                "message": (
                    f"declares algorithm '{declared}', which observation could not confirm"
                ),
                "name": "pgp-algorithm-agrees",
            }
        ]

    if observed != declared:
        return [
            {
                "level": "problem",
                "message": (
                    f"declares algorithm '{declared}' but observation reports "
                    f"'{observed}'; this needs a plan and an apply, and verify will not "
                    "heal it"
                ),
                "name": "pgp-algorithm-agrees",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"algorithm is '{declared}', as declared",
            "name": "pgp-algorithm-agrees",
        }
    ]


def expiry_is_not_imminent(
    expiry_iso: str | None, *, now_fn: Callable[[], datetime] | None = None
) -> list[dict[str, str]]:
    """Report expired or imminently expiring OpenPGP keys."""
    if expiry_iso is None:
        return []

    current_time = now_fn() if now_fn is not None else datetime.now(UTC)
    remaining = datetime.fromisoformat(expiry_iso) - current_time

    if remaining <= timedelta(0):
        return [
            {
                "level": "problem",
                "message": f"expired on {expiry_iso}",
                "name": "pgp-expiry-imminent",
            }
        ]

    if remaining <= WARNING_WINDOW:
        horizon = (
            "less than a day" if remaining.days == 0 else f"{remaining.days} day(s)"
        )
        return [
            {
                "level": "warning",
                "message": f"expires on {expiry_iso}, in {horizon}",
                "name": "pgp-expiry-imminent",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"expires on {expiry_iso}",
            "name": "pgp-expiry-imminent",
        }
    ]


def expires(reported: str | None) -> str | None:
    """`sq`'s expiry prose as an ISO 8601 instant, or `None` for a key that never expires."""
    if reported is None or reported.strip() == "never":
        return None

    match = EXPIRES.match(reported)

    if match is None:
        raise Refused(f"`sq` reported an expiry this plugin cannot read: {reported!r}")

    return match.group(1).replace(" ", "T") + "Z"


def recover_credential(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this credential with cryptid gone."""
    target = request["target"]
    name = target["name"]
    home = outputs.home_of(request)

    if producer := artifact.generated_landing(request.get("schema", {}), name):
        box = scope.public_artifact(home, producer)
        return card_credential_recovery(name, producer, box, CERT)

    secret_box = home.prospective("secret", "pgp", name)
    public_box = home.prospective("public", "pgp", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

    if public is None and secret is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been made yet",
                    body=(
                        "This key is declared but has never been created, so there is "
                        "nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this key is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last. "
            f"The secret key is `{KEY}`, under {secret_box}, which only exists while the "
            f"container is open. The certificate `{CERT}` is under {public_box} and is "
            "never encrypted. A revocation certificate, if one has been declared for this "
            "credential, is a separate `pgp-revoke` output with its own recovery -- ask "
            "for that output's name instead of this credential's own."
        ),
        commands=(
            generation_listing(secret_box, "the versions of the secret key"),
            generation_listing(public_box, "and of the public material"),
        ),
    )

    steps = [where]

    if public is not None:
        certificate = public.path / CERT
        steps.append(
            Step(
                title=f"{name}: read what it is",
                body=(
                    "The certificate is the public half: fingerprint, algorithm, user IDs, and "
                    "expiry. It is a file, and `sq` reads it without importing anything anywhere."
                ),
                commands=(Command(("sq", "inspect", str(certificate))),),
            )
        )
    else:
        assert secret is not None
        steps.append(
            Step(
                title=f"{name}: public certificate missing",
                body=(
                    f"The secret key exists at {secret.path / KEY}, but its public "
                    f"certificate `{CERT}` is absent. Re-extract it with "
                    f"`sq key delete --cert-file={secret.path / KEY} --output={CERT}`."
                ),
            )
        )

    purpose = target["attributes"]["purpose"]
    can_sign = bool(target["attributes"].get("config", {}).get("canSign", False))
    use_description = {
        "certification": (
            "It certifies other keys and user IDs, and signs documents and messages."
            if can_sign
            else "It certifies other keys and user IDs, not documents."
        ),
        "signing": "It signs documents and messages.",
        "encryption": "It decrypts material encrypted to its public key.",
        "authentication": "It authenticates as this key.",
    }[purpose]
    steps.append(
        Step(
            title=f"{name}: use it",
            body=(
                "The secret key file is a transferable secret key in the standard OpenPGP "
                f"format, so any implementation takes it. {use_description}"
            ),
            commands=(
                (Command(("gpg", "--import", str(secret.path / KEY)), "into GnuPG"),)
                if secret is not None
                else ()
            ),
        )
    )

    return {"steps": [step.emit() for step in steps]}
