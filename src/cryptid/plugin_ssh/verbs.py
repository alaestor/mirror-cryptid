"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations, plugins
from ..home import Home, payload_filename
from ..manual import Command, Step, card_credential_recovery, generation_listing
from . import group, landing, mint, piv, scope, sign, tool
from .constants import (
    APPLET,
    APPLETS_BY_RECIPE,
    EXPOSURE,
    HARDWARE,
    KEYGEN_FLAGS,
    LANDING_RECORD,
    OPERATIONS,
    PRIVATE,
    PUBLIC,
    PURPOSES,
)
from .errors import Refused
from .recipe import recipe


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": list(PURPOSES),
        "exposures": [EXPOSURE, HARDWARE],
        "contract": plugins.CONTRACT_VERSION,
        "algorithms": sorted(KEYGEN_FLAGS),
        "attributes": ["algorithm", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [PRIVATE],
            "public": [PUBLIC],
        },
        "requires": {
            verb: [
                "vault-unlocked",
                {"pin": True},
                {"touch": True},
                {"card-present": True},
            ]
            for verb in ("plan", "apply", "proof-plan", "proof")
        },
        "applet": APPLET,
        "appletsByRecipe": dict(APPLETS_BY_RECIPE),
    }


def public_line(home: Home, name: str) -> str | None:
    """The stored public key line, or `None` if there is not one yet."""
    public = generations.current(scope.public_artifact(home, name))

    if public is None or not (public.path / PUBLIC).is_file():
        return None

    return (public.path / PUBLIC).read_text().strip()


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a lone credential by signing a fresh challenge; a group's is `group_proof`."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_proof(request)

    if target["kind"] == "landings":
        return landing.landing_proof(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    # Nothing was minted here and nothing was meant to be: the landing holds the key and
    # answers for it. Reading the absence as a failure is what a bare `proof` over a
    # provisioned schema would otherwise report.
    if (
        target["kind"] == "credentials"
        and artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {
            "result": "not-applicable",
            "reason": f"{name} is generated on card; its landing holds the key and proves it",
        }

    line = public_line(home, name)

    if line is None:
        return {
            "result": "failed",
            "reason": f"'{name}' has not been minted yet; there is nothing to prove",
        }

    secret = generations.current(scope.secret_artifact(home, name))

    if secret is None or not (secret.path / PRIVATE).is_file():
        return {
            "result": "failed",
            "reason": f"the public key exists but {PRIVATE} does not; nothing can sign",
        }

    proved, reason = sign.round_trip(secret.path / PRIVATE, line)

    return {"result": "proved" if proved else "failed", "reason": reason}


def proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    target = request["target"]
    if target["kind"] == "groups":
        return group.group_proof_plan(request)
    if target["kind"] == "landings":
        return landing.landing_proof_plan(request)
    if (
        target["kind"] == "credentials"
        and artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {"requires": []}
    home = Home(Path(request["home"]["root"]))
    if public_line(home, target["name"]) is None:
        return {"requires": []}
    return {"requires": ["vault-unlocked"]}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_plan(request)

    if target["kind"] == "landings":
        return landing.landing_plan(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if (
        artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {"requires": [], "actions": []}

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['algorithm']} key and its public line for "
                        f"'{target['name']}'"
                    ),
                    "commands": mint.mint_commands(home, target["name"], attributes),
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
                    "summary": "derive the missing public line from the existing private key",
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
                    f"mint a {attributes['algorithm']} key and its public line for "
                    f"'{target['name']}', proved by a signature before it commits"
                ),
                "commands": mint.mint_commands(home, target["name"], attributes),
            }
        ],
    }


def _recover_public(
    orphan: generations.Generation, public: Path, name: str, algorithm: str
) -> dict[str, Any]:
    """Complete a pair whose private generation committed before its public one."""
    private = orphan.path / PRIVATE
    if not private.is_file():
        raise Refused(
            f"{orphan.name} has no {PRIVATE}; cannot derive the missing public line"
        )

    with tempfile.TemporaryDirectory(prefix="cryptid-ssh.") as scratch:
        scope.gate(Path(scratch))

    with generations.stage(
        public, written=orphan.written, operation=orphan.metadata().operation
    ) as staged_public:
        derived = tool.run(mint.mint(private, algorithm, name)[1]).decode().strip()
        split = scope.fields(derived)
        if split is None:
            raise Refused(f"`ssh-keygen -y` printed something unreadable: {derived}")

        line = f"{split[0]} {split[1]} {name}"
        (staged_public.path / PUBLIC).write_text(line + "\n")
        proved, reason = sign.round_trip(private, line)
        if not proved:
            raise Refused(f"recovered public key failed its own proof: {reason}")
        published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"{orphan.name} was minted but its public line never committed; "
                    f"derived it now as {published.name}, without reminting"
                ),
            }
        ],
        "observed": {"public": line, "algorithm": scope.algorithm_of(line)},
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the keypair, prove it signs, then commit — or report there is nothing to mint."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_apply(request)

    if target["kind"] == "landings":
        return landing.landing_apply(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    if (
        artifact.generated_landing(request.get("schema", {}), target["name"])
        is not None
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{name} is generated on card; its landing mints the key, not this apply",
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, name)
    public = scope.public_artifact(home, name)

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_public(orphan, public, name, attributes["algorithm"])

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{name} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(prefix="cryptid-ssh.") as scratch:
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
        private = staged_secret.path / PRIVATE
        generate, derive, _discard = mint.mint(private, attributes["algorithm"], name)

        tool.run(generate)
        derived = tool.run(derive).decode().strip()
        # Remove the sibling `.pub` file `ssh-keygen` writes beside the private key.
        Path(f"{private}.pub").unlink(missing_ok=True)

        split = scope.fields(derived)

        if split is None:
            raise Refused(f"`ssh-keygen -y` printed something unreadable: {derived}")

        line = f"{split[0]} {split[1]} {name}"
        (staged_public.path / PUBLIC).write_text(line + "\n")

        proved, reason = sign.round_trip(private, line)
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
                    f"minted a {attributes['algorithm']} key as {minted.name}, proved by "
                    f"a signature, with its public line as {published.name}"
                ),
            }
        ],
        "observed": {"public": line, "algorithm": attributes["algorithm"]},
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality, off the filesystem and the public line's own first field.

    Reads only the public half by preference, so this stays touchless and answerable with
    the vault closed — `verify` has to be cheap enough to run freely.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_probe(request)

    if target["kind"] == "landings":
        return landing.landing_probe(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]
    producer = artifact.generated_landing(request.get("schema", {}), name)

    public = generations.current(scope.public_artifact(home, producer or name))
    line = (
        (public.path / PUBLIC).read_text().strip()
        if public is not None and (public.path / PUBLIC).is_file()
        else None
    )

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "line": line,
        "algorithm": scope.algorithm_of(line) if line else None,
    }

    if producer is None and home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, name))
        observed["secret"] = secret.name if secret else None
        observed["private"] = bool(secret and (secret.path / PRIVATE).is_file())
    else:
        # Not "no private key": the vault is shut and this verb declines to open it.
        observed["private"] = None

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    exists = line is not None

    findings = []

    if exists:
        findings += algorithm_agrees(declared.get("algorithm"), observed["algorithm"])

    if producer is None and home.vault_is_open and exists and not observed["private"]:
        # The public line exists but the vault is open and the private key is not there.
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"the public line exists but {PRIVATE} does not; the private key is "
                    "missing or was never produced here"
                ),
                "name": "ssh-secret-material-missing",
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
                "name": "ssh-algorithm-agrees",
            }
        ]

    if observed != declared:
        return [
            {
                "level": "problem",
                "message": (
                    f"declares algorithm '{declared}' but the public line names "
                    f"'{observed}'; apply will not overwrite an existing key, and "
                    "verify will not heal it — reconcile the declaration or rotate manually"
                ),
                "name": "ssh-algorithm-agrees",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"algorithm is '{declared}', as declared",
            "name": "ssh-algorithm-agrees",
        }
    ]


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public material for a credential, landing, or group."""
    target = request["target"]
    home = Home(Path(request["home"]["root"]))
    kind = target["kind"]

    if kind == "groups":
        attributes = target["attributes"]
        output_name = payload_filename(attributes["output"])
        if attributes["class"] != "public":
            raise Refused(
                f"'{target['name']}' is secret-class and has no public export"
            )
        box = home.prospective("public", "ssh", target["name"])
        current = generations.current(box)
        if current is None:
            raise Refused(f"'{target['name']}' has no public generation to export")
        stored = current.path / output_name
        if not stored.is_file():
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
            "path": str(stored),
            "line": stored.read_text().strip(),
        }

    name = target["name"]
    if kind in ("credentials", "artifacts"):
        name = _plugin_io.credential_artifact_name(
            request.get("schema", {}), name, "public", Refused
        )
    public = generations.current(scope.public_artifact(home, name))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    filename = (
        LANDING_RECORD
        if kind == "landings" and target["attributes"].get("recipe") == piv.RECIPE
        else PUBLIC
    )
    stored = public.path / filename

    if not stored.is_file():
        raise Refused(f"{public.name} holds no {filename}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {filename} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(stored),
        "line": stored.read_text().strip(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `ssh-keygen` does."""
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_recover(request)

    if target["kind"] == "landings":
        return landing.landing_recover(request)

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    if producer := artifact.generated_landing(request.get("schema", {}), name):
        box = scope.public_artifact(home, producer)
        return card_credential_recovery(name, producer, box, PUBLIC)

    secret_box = home.prospective("secret", "ssh", name)
    public_box = home.prospective("public", "ssh", name)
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
            f"The private key is `{PRIVATE}`, under {secret_box}, which only exists while "
            f"the container is open, and it has no passphrase on it. The public line "
            f"`{PUBLIC}` is under {public_box} and is never encrypted."
        ),
        commands=(
            generation_listing(secret_box, "the versions of the private key"),
            generation_listing(public_box, "and of the public line"),
        ),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            f"`{PRIVATE}` is an ordinary OpenSSH private key — the `openssh-key-v1` "
            f"container every `ssh-keygen` since 2018 writes by default. `{PUBLIC}` is "
            "one line of `<type> <key> <comment>`. If the public line is ever lost, it "
            "is derivable from the private key alone; the reverse is not true."
        ),
        commands=(
            Command(("cat", str(public.path / PUBLIC))),
            Command(
                ("ssh-keygen", "-l", "-f", str(public.path / PUBLIC)),
                "its fingerprint",
            ),
        ),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "`ssh -i` takes the private key directly, with no import step and no agent. "
            "To be let in somewhere, the public line has to be in that account's "
            "`~/.ssh/authorized_keys` on the host — copying it there is the part nothing "
            "here can do for you."
        ),
        commands=(
            (
                Command(
                    ("ssh", "-i", str(secret.path / PRIVATE), "USER@HOST"),
                    "connect with this key",
                ),
                Command(
                    ("ssh-keygen", "-y", "-f", str(secret.path / PRIVATE)),
                    "re-derive the public line from the private key",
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
