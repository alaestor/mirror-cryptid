"""Materializing a group: merging members' current public lines into one `authorized_keys`."""

from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home, payload_filename
from ..manual import Command, Step, generation_listing
from . import scope, sign
from .constants import PUBLIC
from .errors import NotReady, Refused


def member_names(members: list[dict[str, Any]]) -> list[str]:
    """Ingredient entries to the bare names this plugin's own work still uses."""
    return [member["name"] for member in members]


def member_lines(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> dict[str, str]:
    """Each member's current public line, in declaration order.

    Reads only the always-public half of each member. Reading ingredients needs no
    unlock; a private proof gate or secret-class destination still does.

    Raises `NotReady` (never a plain `Refused`) for a member that has never had a single
    generation -- a group is a DAG a member at a time, not a batch, and a member still
    waiting to be minted is this call's normal, expected state, not a configuration error.
    A member whose generation exists but whose file is missing is the real error, and still
    raises the plain `Refused` a caller can't route around.
    """
    lines = {}

    for member in members:
        producer = artifact.credential_artifact_name(
            schema or {}, artifact.credential_name(member), "public"
        )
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


def group_requirements(request: dict[str, Any], *, proof: bool = False) -> list[Any]:
    attributes = request["target"]["attributes"]
    gated = proof or attributes.get("recipe") == "grant-usable"
    needs: list[Any] = (
        ["vault-unlocked"] if gated or attributes["class"] == "secret" else []
    )
    if gated:
        schema = request["schema"]
        for member in member_names(attributes["members"]):
            producer = artifact.generated_landing(
                schema, artifact.credential_name(member)
            )
            if producer:
                landing = schema["landings"][producer]
                if landing.get("device"):
                    needs.append({"card-present": landing["device"]})
                if landing.get("config", {}).get("touchRequired", True):
                    needs.append({"touch": 1})
    return needs


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do."""
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = member_names(attributes["members"])
    promised = set(request.get("promised", []))

    try:
        content = merged_text(member_lines(home, members, request["schema"]))
    except NotReady as error:
        missing = []
        for member in members:
            try:
                member_lines(home, [member], request["schema"])
            except NotReady:
                missing.append(member)
        if missing and all(
            artifact.promised_side(promised, member, "public") for member in missing
        ):
            return {
                "requires": group_requirements(request),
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
        and not any(
            artifact.promised_side(promised, member, "public") for member in members
        )
        and (current.path / attributes["output"]).is_file()
        and (current.path / attributes["output"]).read_text() == content
    ):
        return {
            "requires": ["vault-unlocked"] if attributes["class"] == "secret" else [],
            "actions": [],
        }

    gated = attributes.get("recipe") == "grant-usable"

    return {
        "requires": group_requirements(request),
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
    """Materialize the group: merge every member's current public line into one file."""
    target = request["target"]
    attributes = target["attributes"]
    payload_filename(attributes["output"])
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
                    request["schema"], artifact.credential_name(member), "secret"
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
    """Prove a group's materialization: every grant in the file is one a member can use."""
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
        member: artifact.credential_artifact_name(
            request["schema"], artifact.credential_name(member), "secret"
        )
        for member in members
    }
    proved, reason = sign.round_trip_members(
        dict(zip(members, written)), home, producers
    )

    return {"result": "proved" if proved else "failed", "reason": reason}


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and where it goes."""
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
            f"Every version of this file is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, "
            f"under {box}. It holds `{attributes['output']}`, plain text with no secret "
            "material in it: one public key line per member, each preceded by a comment "
            "naming which credential it is."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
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
