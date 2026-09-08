"""Materializing a group: merging members' current public lines into one `authorized_keys`
file, and the `plan`/`apply`/`probe`/`proof`/`recover` a group answers for itself.

The file this produces is the first artifact cryptid makes whose *consumer* is somewhere
else — an `authorized_keys` file exists to be installed on a host, not to be read back by
cryptid. This plugin stops at producing it. Whether getting it onto a host is cryptid's
work at all is a question `plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks`
owes an answer to; guessing here would answer it in code before anyone decided.
"""

from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manual import Command, Step
from . import scope, sign
from .constants import PUBLIC
from .errors import NotReady, Refused


def member_names(members: list[dict[str, Any]]) -> list[str]:
    """Ingredient entries (ADR-0048) to the bare names this plugin's own work still uses.

    `ssh`'s one recipe, `grant-usable`, qualifies nothing yet -- the `authorized_keys`
    option vocabulary (`command=`, `restrict`, `from=`) is its own task, not this one's --
    so every ingredient this plugin ever sees carries just the `name` a bare-name entry
    always did, and unwrapping it here is the whole of the work recipes ask of this file.
    """
    return [member["name"] for member in members]


def member_lines(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> dict[str, str]:
    """Each member's current public line, in declaration order.

    Reads only the always-public half of each member, so materializing a group never needs
    the vault open, unlike minting one or proving one — an SSH proof needs the private key,
    which is where a group's proof stops resembling its materialization.

    Raises `NotReady` (never a plain `Refused`) for a member that has never had a single
    generation -- a group is a DAG a member at a time, not a batch, and a member still
    waiting to be minted is this call's normal, expected state, not a configuration error.
    A member whose generation exists but whose file is missing is the real error, and still
    raises the plain `Refused` a caller can't route around.
    """
    lines = {}

    for member in members:
        producer = artifact.credential_artifact_name(schema or {}, member, "public")
        public = generations.current(scope.public_artifact(home, producer))

        if public is None:
            raise NotReady(f"group member '{member}' has no public key yet")

        if not (public.path / PUBLIC).is_file():
            raise Refused(
                f"group member '{member}' has no public key yet; mint it first"
            )

        lines[member] = (public.path / PUBLIC).read_text().strip()

    return lines


def merged_text(lines: dict[str, str]) -> str:
    """The file's own bytes: one member's line each, a `#` comment naming which.

    `sshd` reads exactly this shape — a `#`-prefixed line is a comment, a blank line is
    ignored, and every other line is one independent grant, scanned top to bottom until one
    matches (research cluster 2). So the merge needs no tool, the same way `age`'s
    recipients merge does not. Order carries no meaning here and this writes declaration
    order, which is the only order the schema states.

    Nothing prefixes a line with options (`command=`, `restrict`, `from=`). Those are
    properties of a grant rather than of a key, the schema has nowhere to declare them, and
    a plugin inventing a place for them would be deciding what a group *is*.
    """
    rendered = []

    for member, line in lines.items():
        rendered.append(f"# {member}")
        rendered.append(line)

    return "\n".join(rendered) + "\n"


def group_box(home: Home, target: dict[str, Any]) -> Path:
    """Where this group's own materialization lives, printed rather than written to."""
    return home.prospective(target["attributes"]["class"], "ssh", target["name"])


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do.

    Merging reads only public halves, so whether they exist is always readable from here
    and the answer is always the same shape (ADR-0045 — a group re-derives, never mints).
    Byte-identical re-derivation is idempotent (state.md), so a merge that would change
    nothing reports no work rather than a merge it never runs.

    A member still waiting on its own first generation (`NotReady`) reports the same
    "nothing to do yet" shape rather than refusing: a group is a DAG built up a member at a
    time, and the merge is meant to wait for the rest, not block whichever member this same
    cascaded `apply` was minting alongside it (ADR-0045).
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = member_names(attributes["members"])

    try:
        content = merged_text(member_lines(home, members, request["schema"]))
    except NotReady as error:
        missing = []
        for member in members:
            try:
                member_lines(home, [member], request["schema"])
            except NotReady:
                missing.append(member)
        if missing and set(missing) <= set(request.get("promised", [])):
            return {
                "requires": [],
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"merge {len(members)} member key(s) into {attributes['output']}",
                    }
                ],
            }
        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"{error}; deferring the merge until every member exists",
                }
            ],
        }

    current = generations.current(group_box(home, target))

    if (
        current is not None
        and (current.path / attributes["output"]).is_file()
        and (current.path / attributes["output"]).read_text() == content
    ):
        return {"requires": [], "actions": []}

    gated = attributes.get("recipe") == "grant-usable"

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} member key(s) into "
                    f"{attributes['output']}"
                    + (
                        ", proved by each member's signature before it commits"
                        if gated
                        else ""
                    )
                ),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current public line into one file.

    Never generative — nothing here is minted, so it spends no touch and needs no vault. A
    `grant-usable` group commits only if every member's own signature round trip passes,
    inside the same `generations.stage()` window the merge runs in (ADR-0044, ADR-0048) —
    a failed proof leaves the previous generation exactly as it was. Ungated, this still
    commits without proving anything first, the same way it always has.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = member_names(attributes["members"])

    try:
        lines = member_lines(home, members, request["schema"])
    except NotReady as error:
        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"{error}; deferring the merge until every member exists",
                }
            ],
        }

    content = merged_text(lines)

    box = home.artifact(attributes["class"], "ssh", target["name"])
    existing = generations.current(box)

    if (
        existing is not None
        and (existing.path / attributes["output"]).is_file()
        and (existing.path / attributes["output"]).read_text() == content
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} is already current as {existing.name}",
        }

    gated = attributes.get("recipe") == "grant-usable"

    with generations.stage(box) as staged:
        (staged.path / attributes["output"]).write_text(content)

        if gated:
            producers = {
                member: artifact.credential_artifact_name(
                    request["schema"], member, "secret"
                )
                for member in members
            }
            proved, reason = sign.round_trip_members(lines, home, producers)
            if not proved:
                raise Refused(f"materialization failed its own proof: {reason}")

        committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(members)} member key(s) into "
                    f"{committed.name}/{attributes['output']}"
                    + (", proved by each member's signature" if gated else "")
                ),
            }
        ],
    }


def group_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a group's materialization: does the file on disk still name
    exactly the members' current keys.

    Reads only public halves, so this stays touchless the way a credential's `probe` does.
    Core never parses the file itself; this is the plugin doing that on core's behalf.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(group_box(home, target))
    output = current.path / attributes["output"] if current else None

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "keys": None,
    }

    if output is not None and output.is_file():
        observed["keys"] = [
            line
            for line in output.read_text().splitlines()
            if line and not line.startswith("#")
        ]

    findings: list[dict[str, str]] = []

    if observed["keys"] is not None:
        try:
            expected = list(
                member_lines(
                    home, member_names(attributes["members"]), request["schema"]
                ).values()
            )
        except Refused as error:
            findings.append(
                {
                    "level": "problem",
                    "message": str(error),
                    "name": "ssh-group-materialization",
                }
            )
        else:
            if expected != observed["keys"]:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its declared "
                            "members; this needs a plan and an apply, and verify will "
                            "not heal it"
                        ),
                        "name": "ssh-group-materialization",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": f"{attributes['output']} matches its members",
                        "name": "ssh-group-materialization",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": observed["keys"] is not None},
        "findings": findings,
    }


def group_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a group's materialization: every grant in the file is one a member can use.

    Not a joint operation, because SSH has none to run (see `sign`'s docstring). The
    private halves are read, so unlike this group's `plan`, `apply`, and `probe` this needs
    the vault open — and `round_trip_members` reaches each member's secret through
    `scope.secret_artifact`, which raises `Refused` on its own if the vault is shut
    (ADR-0049): that is this verb being called without its own declared `vault-unlocked`
    requirement met, not a fact about the target to answer `not-applicable` over.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(group_box(home, target))

    if current is None or not (current.path / attributes["output"]).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has not been materialized yet; there is "
            "nothing to prove",
        }

    output = current.path / attributes["output"]
    written = [
        line
        for line in output.read_text().splitlines()
        if line and not line.startswith("#")
    ]
    members = member_names(attributes["members"])

    if len(written) != len(members):
        return {
            "result": "failed",
            "reason": (
                f"{attributes['output']} carries {len(written)} key(s) for "
                f"{len(members)} declared member(s)"
            ),
        }

    producers = {
        member: artifact.credential_artifact_name(request["schema"], member, "secret")
        for member in members
    }
    proved, reason = sign.round_trip_members(
        dict(zip(members, written)), home, producers
    )

    return {"result": "proved" if proved else "failed", "reason": reason}


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and where it goes.

    Core cannot write this, because the meaning of the file is this plugin's (ADR-0032).
    Nothing here names cryptid or any of its verbs.
    """
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    box = home.prospective(attributes["class"], "ssh", name)
    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been made yet",
                    body=(
                        "This group is declared but has never been materialized, so "
                        "there is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    output = current.path / attributes["output"]

    where = Step(
        title=f"{name}: where the file is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, newest last, "
            f"under {box}. It holds `{attributes['output']}`, plain text with no secret "
            "material in it: one public key line per member, each preceded by a comment "
            "naming which credential it is."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "Each line is `<type> <key> <comment>`, and each grants exactly one key "
            "access on its own; the file is their concatenation and the order carries no "
            "meaning. `ssh-keygen -l -f` prints a fingerprint per line, which is the "
            "closest thing OpenSSH has to a validator for this format."
        ),
        commands=(
            Command(("cat", str(output))),
            Command(("ssh-keygen", "-l", "-f", str(output)), "fingerprint every line"),
        ),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "On the host that should accept these keys, this file's contents belong in "
            "the target account's `~/.ssh/authorized_keys` (mode 600, in a directory the "
            "account owns). Nothing on the host needs to know where it came from, and "
            "nothing here installs it for you."
        ),
        commands=(
            Command(
                ("ssh-copy-id", "-f", "-i", str(output), "USER@HOST"),
                "or copy the lines in by hand",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use)]}
