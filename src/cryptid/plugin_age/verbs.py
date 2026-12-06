"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations, plugins
from ..home import Home, payload_filename
from ..manual import Command, Step, card_credential_recovery, generation_listing
from . import group, landing, mechanism, mint, roundtrip, scope, tool
from .constants import (
    APPLET,
    EXPOSURE,
    IDENTITY,
    KEYGEN_FLAG,
    OPERATIONS,
    PURPOSE,
    RECIPIENT,
    RECIPIENT_PREFIX,
)
from .errors import Refused
from .recipe import recipe


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "contract": plugins.CONTRACT_VERSION,
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE, "hardware"],
        "algorithms": sorted(KEYGEN_FLAG),
        "attributes": ["algorithm", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [IDENTITY],
            "public": [RECIPIENT],
        },
        # See plugin_pgp.verbs.describe: one ceiling per verb across all target kinds.
        "requires": {
            "plan": [
                "vault-unlocked",
                {"pin": True},
                {"card-present": True},
                {"touch": True},
            ],
            "apply": [
                "vault-unlocked",
                {"pin": True},
                {"card-present": True},
                {"touch": True},
            ],
            "proof-plan": [
                "vault-unlocked",
                {"pin": True},
                {"card-present": True},
                {"touch": True},
            ],
            "proof": [
                "vault-unlocked",
                {"pin": True},
                {"card-present": True},
                {"touch": True},
            ],
            "probe": [{"card-present": True}],
            "export": ["vault-unlocked"],
        },
        "applet": APPLET,
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a lone credential by a self round trip; a group's joint proof is `group_proof`."""
    target = request["target"]

    match target["kind"]:
        case "groups":
            return group.group_proof(request)
        case "outputs":
            return mechanism.mechanism_proof(request)
        case "credentials" | "landings":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    # Nothing was minted here and nothing was meant to be: the landing holds the identity
    # and answers for it. Reading the absence as a failure is what a bare `proof` over a
    # provisioned schema would otherwise report.
    if (
        target["kind"] == "credentials"
        and artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {
            "result": "not-applicable",
            "reason": f"{name} is generated on card; its landing holds the identity and proves it",
        }

    secret = generations.current(scope.secret_artifact(home, name))
    public = generations.current(scope.public_artifact(home, name))

    if secret is None or public is None:
        return {
            "result": "failed",
            "reason": f"'{name}' has not been minted yet; there is nothing to prove",
        }

    identity = secret.path / IDENTITY
    recipient_file = public.path / RECIPIENT

    if not identity.is_file() or not recipient_file.is_file():
        return {
            "result": "failed",
            "reason": (
                f"{secret.name}/{IDENTITY} or {public.name}/{RECIPIENT} is missing; "
                "there is nothing to prove"
            ),
        }

    recipient = recipient_file.read_text().strip()
    options: dict[str, Any] = {}
    if target["kind"] == "landings":
        scoped = landing.check_landing_scope(target, request["schema"])
        options["serial"] = scoped["serial"]
        if scoped["pin_policy"] != "never":
            options["pin"] = landing.read_secret(request, scoped["device"], "pin")
    proved, reason = roundtrip.round_trip(identity, recipient, **options)

    return {"result": "proved" if proved else "failed", "reason": reason}


def proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    target = request["target"]
    match target["kind"]:
        case "landings":
            return {
                "requires": landing.proof_requirements(
                    landing.check_landing_scope(target, request["schema"])
                )
            }
        case "groups":
            return {"requires": group.group_requirements(request, proof=True)}
        case "outputs":
            return {"requires": mechanism.proof_requirements(request)}
        case "credentials":
            if (
                artifact.generated_landing(request.get("schema", {}), target["name"])
                is not None
            ):
                return {"requires": []}
            return {"requires": ["vault-unlocked"]}
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out."""
    target = request["target"]

    match target["kind"]:
        case "groups":
            return group.group_plan(request)
        case "landings":
            return landing.landing_plan(request)
        case "outputs":
            return mechanism.mechanism_plan(request)
        case "credentials":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    # A card-generated credential has nothing for this to mint in the vault.
    if (
        artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {"requires": [], "actions": []}

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))
    public = scope.public_artifact(home, target["name"])

    if not home.vault_is_open:
        if generations.current(public) is not None:
            return {"requires": ["vault-unlocked"], "actions": []}
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['algorithm']} identity and its recipient "
                        f"for '{target['name']}'"
                    ),
                    "commands": mint.mint_commands(home, target["name"], attributes),
                }
            ],
        }

    secret = scope.secret_artifact(home, target["name"])
    if generations.orphaned(secret, public) is not None:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "derived",
                    "summary": "derive the missing recipient from the existing identity",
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
                    f"mint a {attributes['algorithm']} identity and its recipient for "
                    f"'{target['name']}', proved by a round trip before it commits"
                ),
                "commands": mint.mint_commands(home, target["name"], attributes),
            }
        ],
    }


def _recover_recipient(
    orphan: generations.Generation, public: Path, attributes: dict[str, Any]
) -> dict[str, Any]:
    """`apply`'s repair path: `orphan` minted and proved once already; only its recipient
    never got committed. Re-derive that recipient from the still-vault-resident identity
    and re-prove the pair, but never run `age-keygen`'s own generate step again -- the
    identity this derives from is not new."""
    identity = orphan.path / IDENTITY

    with tempfile.TemporaryDirectory(prefix="cryptid-age.") as scratch:
        scope.gate(Path(scratch))

        with generations.stage(
            public, written=orphan.written, operation=orphan.metadata().operation
        ) as staged_public:
            recipient_file = staged_public.path / RECIPIENT
            tool.run(["age-keygen", "-y", "-o", str(recipient_file), str(identity)])

            recipient = recipient_file.read_text().strip()

            proved, reason = roundtrip.round_trip(identity, recipient)
            if not proved:
                raise Refused(f"recovered recipient failed its own proof: {reason}")

            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"{orphan.name} was minted but its recipient never committed; "
                    f"derived it now as {published.name}, without reminting"
                ),
            }
        ],
        "observed": {
            "recipient": recipient,
            "algorithm": scope.algorithm_of(recipient),
        },
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the keypair, prove it works, then commit — or report there is nothing to mint."""
    target = request["target"]

    match target["kind"]:
        case "groups":
            return group.group_apply(request)
        case "landings":
            return landing.landing_apply(request)
        case "outputs":
            return mechanism.mechanism_apply(request)
        case "credentials":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    if (
        artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is generated on card; its landing mints the "
                "identity, not this apply"
            ),
        }

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_recipient(orphan, public, attributes)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(prefix="cryptid-age.") as scratch:
        scope.gate(Path(scratch))

        written = generations.now()

        with (
            generations.stage(
                secret, written=written, operation=generations.operation_id()
            ) as staged_secret,
            generations.stage(
                public, written=written, operation=staged_secret.metadata.operation
            ) as staged_public,
        ):
            identity = staged_secret.path / IDENTITY
            recipient_file = staged_public.path / RECIPIENT

            for argv in mint.mint(identity, recipient_file, attributes["algorithm"]):
                tool.run(argv)

            recipient = recipient_file.read_text().strip()

            proved, reason = roundtrip.round_trip(identity, recipient)
            if not proved:
                raise Refused(f"minted material failed its own proof: {reason}")

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted a {attributes['algorithm']} identity as {minted.name}, "
                    f"proved by a round trip, with its recipient as {published.name}"
                ),
            }
        ],
        "observed": {"recipient": recipient, "algorithm": attributes["algorithm"]},
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality, off the filesystem and the recipient's own prefix.

    Reads only the public recipient by preference, so this stays touchless and answerable
    with the vault closed — `verify` has to be cheap enough to run freely.
    """
    target = request["target"]

    match target["kind"]:
        case "groups":
            return group.group_probe(request)
        case "landings":
            return landing.landing_probe(request)
        case "outputs":
            return mechanism.mechanism_probe(request)
        case "credentials" | "artifacts":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    home = Home(Path(request["home"]["root"]))
    name = target["name"]
    producer = artifact.generated_landing(request.get("schema", {}), name)
    public = generations.current(scope.public_artifact(home, producer or name))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "recipient": None,
        "algorithm": None,
    }

    if public is not None and (public.path / RECIPIENT).is_file():
        recipient = (public.path / RECIPIENT).read_text().strip()
        observed["recipient"] = recipient
        if producer is not None and recipient.startswith(f"{RECIPIENT_PREFIX}1"):
            observed["algorithm"] = "p256"
        else:
            observed["algorithm"] = scope.algorithm_of(recipient)

    if producer is None and home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, name))
        observed["secret"] = secret.name if secret else None
        observed["identity"] = bool(secret and (secret.path / IDENTITY).is_file())
    else:
        # Not "no identity": either the key lives on a token or the vault is closed.
        observed["identity"] = None

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    exists = observed["recipient"] is not None

    findings = []

    if exists:
        expected = "p256" if producer is not None else declared.get("algorithm")
        findings += algorithm_agrees(expected, observed["algorithm"])

    if producer is None and home.vault_is_open and exists and not observed["identity"]:
        # The recipient exists with the vault open, yet `identity.txt` is missing.
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"the recipient exists but {IDENTITY} does not; the secret key is "
                    "missing or was never produced here"
                ),
                "name": "age-secret-material-missing",
            }
        )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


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
                "name": "age-algorithm-agrees",
            }
        ]

    if observed != declared:
        return [
            {
                "level": "problem",
                "message": (
                    f"declares algorithm '{declared}' but the recipient's own prefix "
                    f"reads '{observed}'; plan and apply will not overwrite an existing "
                    "key, so reconcile the declaration or rotate manually, and verify "
                    "will not heal it"
                ),
                "name": "age-algorithm-agrees",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"algorithm is '{declared}', as declared",
            "name": "age-algorithm-agrees",
        }
    ]


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public recipient (or materialized group file). Derived and touchless."""
    target = request["target"]
    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    match target["kind"]:
        case "outputs":
            return mechanism.mechanism_export(request)
        case "groups":
            attributes = target["attributes"]
            output_name = payload_filename(attributes["output"])
            box = home.artifact(attributes["class"], "age", name)
            current = generations.current(box)
            if current is None:
                raise Refused(f"'{name}' has no generation to export")
            payload = current.path / output_name
            if not payload.is_file():
                raise Refused(f"{current.name} holds no {output_name}")
            return {
                "requires": [],
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"exported {output_name} from {current.name}",
                    }
                ],
                "generation": current.name,
                "path": str(payload),
                "recipient": payload.read_text(),
            }
        case "credentials" | "artifacts":
            name = _plugin_io.credential_artifact_name(
                request.get("schema", {}),
                artifact.credential_name(name),
                "public",
                Refused,
            )
        case "landings":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    public = generations.current(scope.public_artifact(home, name))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    recipient = public.path / RECIPIENT

    if not recipient.is_file():
        raise Refused(f"{public.name} holds no {RECIPIENT}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {RECIPIENT} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(recipient),
        "recipient": recipient.read_text(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `age` does."""
    target = request["target"]

    match target["kind"]:
        case "groups":
            return group.group_recover(request)
        case "landings":
            return landing.landing_recover(request)
        case "outputs":
            return mechanism.mechanism_recover(request)
        case "credentials":
            pass
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    if producer := artifact.generated_landing(request.get("schema", {}), name):
        box = scope.public_artifact(home, producer)
        return card_credential_recovery(name, producer, box, RECIPIENT)

    secret_box = home.prospective("secret", "age", name)
    public_box = home.prospective("public", "age", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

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

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this key is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last. "
            f"The identity is `{IDENTITY}`, under {secret_box}, which only exists while "
            f"the container is open. The recipient `{RECIPIENT}` is under {public_box} "
            "and is never encrypted; both are plain text (the identity file contains "
            "`age-keygen` comments plus the Bech32 secret key line, and the recipient "
            "is one Bech32 line)."
        ),
        commands=(
            generation_listing(secret_box, "the versions of the identity"),
            generation_listing(public_box, "and of the recipient"),
        ),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            f"`{RECIPIENT}` is the public half: a single Bech32 line, `age1…` for a "
            "conventional recipient or `age1pq1…` for a post-quantum hybrid one. `cat` "
            "reads it; nothing needs importing anywhere."
        ),
        commands=(Command(("cat", str(public.path / RECIPIENT))),),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            f"`{IDENTITY}` is the secret half `age` decrypts with directly: a Bech32 "
            "secret key line beginning `AGE-SECRET-KEY-1…` (or `AGE-SECRET-KEY-PQ-1…` "
            "for post-quantum hybrid keys). Anything encrypted to the matching "
            "recipient — including a group's merged recipients file this credential is "
            "a member of — decrypts with it."
        ),
        commands=(
            (
                Command(
                    (
                        "age",
                        "-d",
                        "-i",
                        str(secret.path / IDENTITY),
                        "-o",
                        "PLAINTEXT",
                        "CIPHERTEXT",
                    ),
                    "decrypt CIPHERTEXT with this identity",
                ),
            )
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
