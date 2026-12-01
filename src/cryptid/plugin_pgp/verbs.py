"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import artifact, generations, plugins
from ..home import Home
from ..manual import Command, Step, card_credential_recovery, generation_listing
from . import group, landing, mechanism, mint, scope, tool
from .constants import (
    APPLET,
    CERT,
    CIPHER_SUITES,
    EXPIRES,
    EXPOSURE,
    KEY,
    OPERATIONS,
    PURPOSE,
    SUBKEY_PURPOSES,
    WARNING_WINDOW,
)
from .errors import Refused
from .recipe import recipe


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": [PURPOSE, *SUBKEY_PURPOSES],
        "exposures": [EXPOSURE, "hardware", "host-resident"],
        "contract": plugins.CONTRACT_VERSION,
        "algorithms": sorted(CIPHER_SUITES),
        "attributes": [
            "algorithm",
            "expiry",
            "purpose",
            "exposure",
            "userids",
            "certifiedBy",
        ],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [KEY],
            "public": [CERT],
        },
        "requires": {
            **{
                verb: [
                    "vault-unlocked",
                    {"pin": True},
                    {"card-present": True},
                    {"touch": True},
                ]
                for verb in ("plan", "apply", "proof-plan", "proof")
            },
            "probe": [{"card-present": True}],
        },
        "applet": APPLET,
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """A landing dispatches to `landing.landing_proof`, an `outputs` target to."""
    target = request["target"]

    if target["kind"] == "landings":
        return landing.landing_proof(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_proof(request)

    return {
        "result": "not-applicable",
        "reason": (
            "this plugin mints a certify-only primary with no subkey pairing to check, "
            "and a group is a merge of certificates rather than a joint operation; proof "
            "runs only for card subkeys landed on an applet"
        ),
    }


def proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    """A landed PGP key may authenticate to the card during proof."""
    target = request["target"]
    if target["kind"] == "landings":
        return landing.landing_proof_plan(request)
    return {"requires": ["vault-unlocked"]}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_plan(request)

    if target["kind"] == "landings":
        return landing.landing_plan(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_plan(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if attributes["purpose"] == PURPOSE:
        return _plan_primary(home, target, attributes, request.get("schema", {}))

    return _plan_subkey(
        home, target, attributes, request.get("promised", []), request.get("schema", {})
    )


def _plan_primary(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    schema: dict[str, Any],
) -> dict[str, Any]:
    if artifact.generated_landing(schema, target["name"]) is not None:
        return {"requires": [], "actions": []}

    identities = attributes["userids"]

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a certify-only {attributes['algorithm']} primary for "
                        f"{', '.join(identities)}"
                    ),
                    "commands": mint.mint_commands(
                        home, target["name"], attributes, identities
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

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"mint a certify-only {attributes['algorithm']} primary for "
                    f"{', '.join(identities)}"
                ),
                "commands": mint.mint_commands(
                    home, target["name"], attributes, identities
                ),
            }
        ],
    }


def _plan_subkey(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    promised: list[str],
    schema: dict[str, Any],
) -> dict[str, Any]:
    """The `offline` half of : minting a sign/encrypt/authenticate subkey under a."""
    if artifact.generated_landing(schema, target["name"]) is not None:
        return {"requires": [], "actions": []}

    certified_by = artifact.credential_name(attributes["certifiedBy"])

    if not home.vault_is_open:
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

    # The primary may not exist yet because this same batch is about to mint it. A summary
    # is all a plan can honestly offer then: `sq`'s argv names the primary's generation
    # directory, which does not exist to be named until that apply has run.
    if certified_by in promised and (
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


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the primary or subkey, or report that there is nothing to mint.

    The secret generation commits first and the public one second. Both are staged before
    either commits, so a failure leaves neither; and in the window between the two renames
    the app home holds a key with no published certificate, which is recoverable, rather
    than a published certificate with no key, which is a lie.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_apply(request)

    if target["kind"] == "landings":
        return landing.landing_apply(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_apply(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if attributes["purpose"] == PURPOSE:
        return _apply_primary(home, target, attributes, request.get("schema", {}))

    return _apply_subkey(home, target, attributes, request.get("schema", {}))


def _stage_public_certificate(
    work: Path, candidate: Path, destination: Path
) -> dict[str, Any]:
    # Do not let a bad export put secret packets in even an unpublished public
    # directory. Armor alone is a label, not evidence that the packets are public.
    data = candidate.read_bytes()
    if not data.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        raise Refused("the extracted certificate is not an armored public key")
    packets = tool.sq(work, "packet", "dump", str(candidate))
    if any(
        line.startswith(("Secret-Key Packet", "Secret-Subkey Packet"))
        for line in packets.splitlines()
    ):
        raise Refused("the extracted certificate still carries the secret key")
    observed = scope.inspect(work, candidate)
    destination.write_bytes(data)
    return observed


def _recover_certificate(
    home: Home, orphan: generations.Generation, public: Path
) -> dict[str, Any]:
    """`apply`'s repair path for both primary and subkey: `orphan` was minted and stripped
    to a certificate once already; only that certificate never committed. Rerun `key
    delete` against the key still on disk in `orphan` and commit only the certificate --
    never `key generate`/`key subkey add` again, which would mint a second key."""
    key = orphan.path / KEY

    with tempfile.TemporaryDirectory(
        dir=home.private, prefix="cryptid-pgp."
    ) as scratch:
        work = Path(scratch)
        scope.gate(work)

        tool_home = work / "sq-home"
        tool_home.mkdir()

        with generations.stage(
            public, written=orphan.written, operation=orphan.metadata().operation
        ) as staged_public:
            certificate = work / CERT
            tool.run(mint.strip_secret(tool_home, key, certificate))
            observed = _stage_public_certificate(
                tool_home, certificate, staged_public.path / CERT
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


def _apply_primary(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    schema: dict[str, Any],
) -> dict[str, Any]:
    if artifact.generated_landing(schema, target["name"]) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is generated on card; its landing mints the key, "
                "not this apply"
            ),
        }

    identities = attributes["userids"]

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_certificate(home, orphan, public)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(
        dir=home.private, prefix="cryptid-pgp."
    ) as scratch:
        work = Path(scratch)
        scope.gate(work)

        # An ephemeral home per invocation, inside a directory that is removed on the way
        tool_home = work / "sq-home"
        tool_home.mkdir()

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
            certificate = work / CERT

            for argv in mint.mint(
                tool_home,
                key,
                certificate,
                tool_home / "rev-cert.pgp",
                attributes,
                identities,
            ):
                tool.run(argv)

            observed = _stage_public_certificate(
                tool_home, certificate, staged_public.path / CERT
            )

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted {observed['fingerprint']} as {minted.name}, with its "
                    f"certificate as {published.name}"
                ),
            }
        ],
        "observed": observed,
    }


def _apply_subkey(
    home: Home,
    target: dict[str, Any],
    attributes: dict[str, Any],
    schema: dict[str, Any],
) -> dict[str, Any]:
    """Mint an `offline` sign/encrypt/authenticate subkey under `certifiedBy`'s current
    secret key. No revocation certificate — unlike a primary, a subkey is retired by
    revoking or expiring itself, never by the primary's own."""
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

    certified_by = artifact.credential_name(attributes["certifiedBy"])
    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_certificate(home, orphan, public)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    primary_key = mint.primary_key(home, target["name"], certified_by)

    with tempfile.TemporaryDirectory(
        dir=home.private, prefix="cryptid-pgp."
    ) as scratch:
        work = Path(scratch)
        scope.gate(work)

        tool_home = work / "sq-home"
        tool_home.mkdir()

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
            certificate = work / CERT

            for argv in mint.mint_subkey(
                tool_home, primary_key, key, certificate, attributes
            ):
                tool.run(argv)

            observed = _stage_public_certificate(
                tool_home, certificate, staged_public.path / CERT
            )

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted a {attributes['purpose']} subkey under '{certified_by}' as "
                    f"{minted.name}, with its certificate as {published.name}"
                ),
            }
        ],
        "observed": observed,
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality, off the filesystem and the certificate itself.

    This is what makes the record a cache rather than an authority, so it reports what is
    *there* and never what was declared. It reads the public certificate by preference, so
    that it stays touchless and answerable with the vault closed — `verify` has to be cheap
    enough to run freely, and a probe that demanded an unlock would not be.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_probe(request)

    if target["kind"] == "landings":
        return landing.landing_probe(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_probe(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]
    producer = artifact.generated_landing(request.get("schema", {}), name)
    public = generations.current(scope.public_artifact(home, producer or name))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "certificate": None,
    }

    if producer is None and home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, name))
        observed["secret"] = secret.name if secret else None
        observed["key"] = bool(secret and (secret.path / KEY).is_file())
    else:
        # Not "no key": the vault is shut and this verb declines to open it.
        observed["key"] = None

    if public is not None and (public.path / CERT).is_file():
        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            observed["certificate"] = scope.inspect(
                work, public.path / CERT, target["attributes"]["purpose"]
            )

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    known = facts(observed)

    findings = []

    if known["exists"]:
        findings += algorithm_agrees(declared.get("algorithm"), known["algorithm"])
        findings += expiry_is_not_imminent(known["expires"])

    if (
        producer is None
        and home.vault_is_open
        and known["exists"]
        and not observed["key"]
    ):
        # The certificate exists but the vault is open and `key.pgp` is not there. Whose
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
    """A `hardware`-exposure certification primary landed on one token only."""
    name = target["name"]
    if artifact.generated_landing(schema, name) is None:
        return []

    landed_on = [
        landing
        for landing in schema.get("landings", {}).values()
        if landing.get("credential") == name
    ]

    if len(landed_on) > 1:
        return []

    return [
        {
            "level": "warning",
            "message": (
                "this hardware-exposure certification primary is landed on "
                f"{'no device' if not landed_on else 'only one device'}; losing "
                "that token loses the only copy of the certifier"
            ),
            "name": "sole-certifier",
        }
    ]


def facts(observed: dict[str, Any]) -> dict[str, Any]:
    """This plugin's own detail, reduced to the fields it judges its own `Finding`s from."""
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
            algorithm = "ed25519"  # the encryption member of the cv25519 suite
        else:
            algorithm = certificate.get("curve")

    return {
        "exists": True,
        "algorithm": algorithm,
        "expires": expires(certificate["expires"]),
        "fingerprint": certificate["fingerprint"],
    }


def now() -> datetime:
    return datetime.now(UTC)


def algorithm_agrees(
    declared: str | None, observed: str | None
) -> list[dict[str, str]]:
    """Declared versus observed, which is the disagreement that is only ever reported."""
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


def expiry_is_not_imminent(expires: str | None) -> list[dict[str, str]]:
    """No expiry closer than its warning threshold."""
    if expires is None:
        return []

    remaining = datetime.fromisoformat(expires) - now()

    if remaining <= timedelta(0):
        return [
            {
                "level": "problem",
                "message": f"expired on {expires}",
                "name": "pgp-expiry-imminent",
            }
        ]

    if remaining <= WARNING_WINDOW:
        return [
            {
                "level": "warning",
                "message": f"expires on {expires}, in {remaining.days} day(s)",
                "name": "pgp-expiry-imminent",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"expires on {expires}",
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


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public certificate. Derived, touchless, and safe to hand anyone."""
    target = request["target"]

    if target["kind"] == "outputs":
        return mechanism.mechanism_export(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]
    if target["kind"] in ("credentials", "artifacts"):
        name = artifact.credential_artifact_name(
            request.get("schema", {}), name, "public"
        )
    public = generations.current(scope.public_artifact(home, name))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    certificate = public.path / CERT

    if not certificate.is_file():
        raise Refused(f"{public.name} holds no {CERT}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {CERT} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(certificate),
        "certificate": certificate.read_text(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `sq` and `gpg` do."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_recover(request)

    if target["kind"] == "landings":
        return landing.landing_recover(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_recover(request)

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    if producer := artifact.generated_landing(request.get("schema", {}), name):
        box = scope.public_artifact(home, producer)
        return card_credential_recovery(name, producer, box, CERT)

    secret_box = home.prospective("secret", "pgp", name)
    public_box = home.prospective("public", "pgp", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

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

    if public is None:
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

    certificate = public.path / CERT

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The certificate is the public half: fingerprint, algorithm, user IDs, and "
            "expiry. It is a file, and `sq` reads it without importing anything anywhere."
        ),
        commands=(Command(("sq", "inspect", str(certificate))),),
    )

    purpose = target["attributes"]["purpose"]
    use_description = {
        "certification": "It certifies other keys and user IDs, not documents.",
        "signing": "It signs documents and messages.",
        "encryption": "It decrypts material encrypted to its public key.",
        "authentication": "It authenticates as this key.",
    }[purpose]
    use = Step(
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

    return {"steps": [step.emit() for step in (where, read, use)]}


VERBS = {
    "recipe": recipe,
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "probe": probe,
    "export": export,
    "recover": recover,
    "proof": proof,
    "proof-plan": proof_plan,
}
