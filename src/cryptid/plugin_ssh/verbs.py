"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from pathlib import Path
from typing import Any

from .. import generations, plugins
from ..home import Home
from ..manual import Command, Step
from . import group, landing, mint, scope, sign, tool
from .constants import (
    APPLET,
    EXPOSURE,
    KEYGEN_FLAGS,
    OPERATIONS,
    PRIVATE,
    PUBLIC,
    PURPOSE,
)
from .errors import Refused


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything.

    `requires` is a per-verb ceiling (ADR-0049): the most that verb could ever need, over
    any target. `plan` and `apply` can mint, so both may need the vault; `proof` signs
    with the private half — for a lone credential or every member of a group — so it
    needs the vault too (this plugin no longer answers `not-applicable` for a closed
    vault; see `proof` below). `describe`, `probe`, `export`, and `recover` are all
    touchless.

    `applet` names where a landing of this plugin's material lands (ADR-0055), the same
    reason `plugin_pgp.verbs.describe`/`plugin_age.verbs.describe` carry one -- a resident
    credential on the FIDO2 applet has to be visible to a reset's blast radius, even though
    `endangered.py` cannot yet drive that applet in any double (ADR-0052).
    """
    return {
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE, "hardware"],
        "contract": plugins.CONTRACT_VERSION,
        "algorithms": sorted(KEYGEN_FLAGS),
        "attributes": ["algorithm", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [PRIVATE],
            "public": [PUBLIC],
        },
        # `apply` is touchless for a lone credential (`ssh-keygen -t ed25519`, no `-sk`
        # variant), but `landing.landing_apply`'s `generate-on-card` recipe always runs
        # `ssh-keygen -t *-sk`, which enrolls against a real, present FIDO2 authenticator
        # -- there is no PIN this module ever reads (its own docstring: neither the PIN
        # nor the touch travels through it), but the device itself has to be there to
        # answer. One ceiling per verb, over both target kinds (ADR-0049), so `touch`
        # names that here the same way `card-present`/`pin` do for `plugin_pgp`/
        # `plugin_age`'s own landing verbs -- and per ADR-0052/plan-09/task-08, this
        # plugin registers no simulated-tier double for it, so a landing's `apply` is
        # expected to report `skipped` forever, not `conformant`.
        "requires": {
            "plan": ["vault-unlocked"],
            "apply": ["vault-unlocked", {"touch": True}],
            "proof": ["vault-unlocked"],
        },
        "applet": APPLET,
    }


def public_line(home: Home, name: str) -> str | None:
    """The stored public key line, or `None` if there is not one yet."""
    public = generations.current(scope.public_artifact(home, name))

    if public is None or not (public.path / PUBLIC).is_file():
        return None

    return (public.path / PUBLIC).read_text().strip()


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a lone credential by signing a fresh challenge; a group's is `group_proof`.

    Applicability is a property of the target, not of this plugin (ADR-0043).
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_proof(request)

    if target["kind"] == "landings":
        return landing.landing_proof(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    line = public_line(home, name)

    if line is None:
        return {
            "result": "failed",
            "reason": f"'{name}' has not been minted yet; there is nothing to prove",
        }

    # `secret_artifact` raises `Refused` if the vault is shut (ADR-0049): the vault being
    # closed is not a fact about this target to answer `not-applicable` over, it is this
    # verb being called without its own declared `vault-unlocked` requirement met.
    secret = generations.current(scope.secret_artifact(home, name))

    if secret is None or not (secret.path / PRIVATE).is_file():
        return {
            "result": "failed",
            "reason": f"the public key exists but {PRIVATE} does not; nothing can sign",
        }

    proved, reason = sign.round_trip(secret.path / PRIVATE, line)

    return {"result": "proved" if proved else "failed", "reason": reason}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock. `apply` re-checks with the
    vault open and does nothing if the key is already there. The proof `apply` gates on
    spends nothing beyond what minting already needed — it is software only, so it costs no
    touch and needs no requirement of its own here (ADR-0044).
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_plan(request)

    if target["kind"] == "landings":
        return landing.landing_plan(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    # A `hardware`-exposure credential (plan/09-hardware-credentials/05) has nothing for
    # this to mint at all: its material comes only from a landing's `ssh-keygen -sk`, so
    # this reports no action rather than reaching for a software `ssh-keygen` it has no
    # business running (mirrors `plugin_pgp.verbs._plan_primary`'s own hardware branch).
    if attributes["exposure"] == "hardware":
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

    if generations.current(scope.secret_artifact(home, target["name"])) is not None:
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


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the keypair, prove it signs, then commit — or report there is nothing to mint.

    The secret generation and the public one stage together and commit together, and proof
    runs inside that same staging window: a key that cannot sign for itself is a key
    `apply` never lets exist (ADR-0044). Failure at any point leaves neither half behind
    (ADR-0011).

    The public line is written by this function rather than by `ssh-keygen`, from the type
    and blob `-y` printed plus a comment this plugin chooses. Two reasons, both discovered
    here rather than designed: `-y` has no `-o`, so something has to write the file
    anyway; and the comment field is free text OpenSSH ignores entirely, which makes it
    the plugin's to fix rather than the tool's to decide — a stable comment is what keeps
    a re-derived line byte-identical, and a group's materialization compares bytes.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_apply(request)

    if target["kind"] == "landings":
        return landing.landing_apply(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    if attributes["exposure"] == "hardware":
        return {
            "requires": [],
            "actions": [],
            "summary": f"{name} is hardware-exposure; its landing mints the key, not this apply",
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, name)
    public = scope.public_artifact(home, name)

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
            generations.stage(secret, written=written) as staged_secret,
            generations.stage(public, written=written) as staged_public,
        ):
            private = staged_secret.path / PRIVATE
            generate, derive, _discard = mint.mint(
                private, attributes["algorithm"], name
            )

            tool.run(generate)
            derived = tool.run(derive).decode().strip()
            # The sibling `ssh-keygen` wrote beside the private key: a second copy of the
            # public half, inside the vault, that nothing reads.
            private.with_suffix(".pub").unlink(missing_ok=True)

            split = scope.fields(derived)

            if split is None:
                raise Refused(
                    f"`ssh-keygen -y` printed something unreadable: {derived}"
                )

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

    public = generations.current(scope.public_artifact(home, name))
    line = public_line(home, name)

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "line": line,
        "algorithm": scope.algorithm_of(line) if line else None,
    }

    if home.vault_is_open:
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

    if home.vault_is_open and exists and not observed["private"]:
        # The public line exists but the vault is open and the private key is not there.
        # Whose judgment this is follows from scope (ADR-0038): the fact came from this
        # plugin's own box, so the plugin forms the opinion.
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
    """Declared versus observed, which is the disagreement that is only ever reported.

    Compared for equality and never interpreted (schema.md): the values are OpenSSH's own
    vocabulary, and an algorithm this plugin thought it understood would be an algorithm it
    could be wrong about.
    """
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
                    f"'{observed}'; this needs a plan and an apply, and verify will not "
                    "heal it"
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
    """Emit the public line. Derived, touchless, and safe to hand anyone.

    A line rather than a file, which is where this verb's shape starts to strain: what an
    operator wants from `export` here is usually text to paste into somebody else's
    `authorized_keys`, not a path to a file of cryptid's. Both are returned; which one the
    contract is actually for is 06/04's to settle.
    """
    target = request["target"]
    home = Home(Path(request["home"]["root"]))

    public = generations.current(scope.public_artifact(home, target["name"]))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    stored = public.path / PUBLIC

    if not stored.is_file():
        raise Refused(f"{public.name} holds no {PUBLIC}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {PUBLIC} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(stored),
        "line": stored.read_text().strip(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `ssh-keygen` does.

    Core cannot write this, because the tools are this plugin's and so is the meaning of
    the files in its box (ADR-0032). Nothing here names cryptid or any of its verbs — the
    audience is a person with a shell, the container already open, and no reason to know
    what produced any of it.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_recover(request)

    if target["kind"] == "landings":
        return landing.landing_recover(request)

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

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
            f"Every version of this key is a directory named `<when>@<n>`, newest last. "
            f"The private key is `{PRIVATE}`, under {secret_box}, which only exists while "
            f"the container is open, and it has no passphrase on it. The public line "
            f"`{PUBLIC}` is under {public_box} and is never encrypted."
        ),
        commands=(
            Command(("ls", "-1", str(secret_box)), "the versions of the private key"),
            Command(("ls", "-1", str(public_box)), "and of the public line"),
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
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "probe": probe,
    "export": export,
    "recover": recover,
    "proof": proof,
}
