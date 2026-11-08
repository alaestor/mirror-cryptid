"""Materializing a group: merging members' current recipients, and the `plan`/`apply`/
`probe`/`proof`/`recover` a group answers for itself rather than sharing with a lone
credential."""

from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home, payload_filename
from ..manual import Command, Step, generation_listing
from . import landing, roundtrip, scope
from .constants import RECIPIENT
from .errors import NotReady, Refused


def member_names(members: list[dict[str, Any]]) -> list[str]:
    """Ingredient entries to the bare names this plugin's own work still uses."""
    return [member["name"] for member in members]


def group_recipients(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> list[str]:
    """Each member's current recipient, in declaration order.

    Reads only the always-public `recipient.txt` half of each member (the file an age
    credential produces regardless of its own exposure). Reading ingredients needs no
    unlock; a private proof gate or secret-class destination still does.

    Raises `NotReady` (never a plain `Refused`) for a member that has never had a single
    generation -- a group is a DAG a member at a time, not a batch, and a member still
    waiting to be minted is this call's normal, expected state, not a configuration error.
    A member whose generation exists but whose file is missing is the real error, and still
    raises the plain `Refused` a caller can't route around.
    """
    recipients = []

    for member in members:
        producer = artifact.credential_artifact_name(schema or {}, member, "public")
        public = generations.current(scope.public_artifact(home, producer))

        if public is None:
            raise NotReady(f"group member '{member}' has no recipient to merge yet")

        if not (public.path / RECIPIENT).is_file():
            raise Refused(
                f"group member '{member}' has no recipient to merge yet; mint it first"
            )

        recipients.append((public.path / RECIPIENT).read_text().strip())

    return recipients


def merged_text(members: list[str], recipients: list[str]) -> str:
    """The recipients file's own bytes: one recipient per line, a member name above it.

    `age -R` reads exactly this shape -- a `#`-prefixed line is a comment, everything else
    is a recipient -- so no tool call is needed to build it, unlike `pgp`'s certificate
    merge. The member names are not for `age`; they are for a person reading the file
    later, the same reason `recover`'s steps exist.
    """
    lines = []

    for member, recipient in zip(members, recipients, strict=True):
        lines.append(f"# {member}")
        lines.append(recipient)

    return "\n".join(lines) + "\n"


def group_box(home: Home, target: dict[str, Any]) -> Path:
    """Where this group's own materialization lives, printed rather than written to."""
    return home.prospective(target["attributes"]["class"], "age", target["name"])


def proof_landings(request: dict[str, Any]) -> dict[str, dict[str, Any]]:
    schema = request["schema"]
    result = {}
    for member in member_names(request["target"]["attributes"]["members"]):
        producer = artifact.generated_landing(schema, member)
        if producer and schema["landings"][producer].get("device"):
            result[member] = landing.check_landing_scope(
                {"name": producer, "attributes": schema["landings"][producer]}, schema
            )
    return result


def group_requirements(request: dict[str, Any], *, proof: bool = False) -> list[Any]:
    attributes = request["target"]["attributes"]
    gated = proof or attributes.get("recipe") == "mutually-encryptable"
    needs: list[Any] = (
        ["vault-unlocked"] if gated or attributes["class"] == "secret" else []
    )
    if gated:
        for scoped in proof_landings(request).values():
            needs.extend(landing.proof_requirements(scoped)[1:])
    return needs


def proof_options(request: dict[str, Any]) -> dict[str, dict[str, Any]]:
    options = {}
    pins = {}
    for member, scoped in proof_landings(request).items():
        device = scoped["device"]
        if scoped["pin_policy"] != "never" and device not in pins:
            pins[device] = landing._secret(request, device, "pin")
        options[member] = {
            "serial": scoped["serial"],
            "pin": pins.get(device) if scoped["pin_policy"] != "never" else None,
        }
    return options


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do."""
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = member_names(attributes["members"])

    try:
        recipients = group_recipients(home, members, request["schema"])
    except NotReady as error:
        missing = []
        for member in members:
            try:
                group_recipients(home, [member], request["schema"])
            except NotReady:
                missing.append(member)
        if missing and set(missing) <= set(request.get("promised", [])):
            return {
                "requires": group_requirements(request),
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"merge {len(members)} member recipient(s) into {attributes['output']}",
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

    content = merged_text(members, recipients)

    current = generations.current(group_box(home, target))
    if (
        current is not None
        and not set(members).intersection(request.get("promised", []))
        and (current.path / attributes["output"]).is_file()
        and (current.path / attributes["output"]).read_text() == content
    ):
        return {
            "requires": ["vault-unlocked"] if attributes["class"] == "secret" else [],
            "actions": [],
        }

    gated = attributes.get("recipe") == "mutually-encryptable"

    return {
        "requires": group_requirements(request),
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} member recipient(s) into "
                    f"{attributes['output']}"
                    + (", proved by a round trip before it commits" if gated else "")
                ),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current recipient into one file."""
    target = request["target"]
    attributes = target["attributes"]
    payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))
    members = member_names(attributes["members"])

    try:
        recipients = group_recipients(home, members, request["schema"])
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

    content = merged_text(members, recipients)

    box = home.artifact(attributes["class"], "age", target["name"])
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

    gated = attributes.get("recipe") == "mutually-encryptable"

    with generations.stage(box) as staged:
        output = staged.path / attributes["output"]
        output.write_text(content)

        if gated:
            producers = {
                member: artifact.credential_artifact_name(
                    request["schema"], member, "secret"
                )
                for member in members
            }
            proved, reason = roundtrip.round_trip_group(
                output, home, members, producers, hardware=proof_options(request)
            )
            if not proved:
                raise Refused(f"materialization failed its own proof: {reason}")

        committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(members)} member recipient(s) into "
                    f"{committed.name}/{attributes['output']}"
                    + (", proved by a round trip" if gated else "")
                ),
            }
        ],
    }


def group_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a group's materialization: does the file on disk still name."""
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(group_box(home, target))
    output = current.path / attributes["output"] if current else None

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recipients": None,
    }

    if output is not None and output.is_file():
        observed["recipients"] = [
            line
            for line in output.read_text().splitlines()
            if line and not line.startswith("#")
        ]

    findings: list[dict[str, str]] = []

    if observed["recipients"] is not None:
        try:
            expected = group_recipients(
                home, member_names(attributes["members"]), request["schema"]
            )
        except Refused as error:
            findings.append(
                {
                    "level": "problem",
                    "message": str(error),
                    "name": "age-group-materialization",
                }
            )
        else:
            if expected != observed["recipients"]:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its declared "
                            "members; this needs a plan and an apply, and verify will "
                            "not heal it"
                        ),
                        "name": "age-group-materialization",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": f"{attributes['output']} matches its members",
                        "name": "age-group-materialization",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": observed["recipients"] is not None},
        "findings": findings,
    }


def group_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a group's materialization: one shared ciphertext, every member's identity."""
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
    members = member_names(attributes["members"])
    producers = {
        member: artifact.credential_artifact_name(request["schema"], member, "secret")
        for member in members
    }
    proved, reason = roundtrip.round_trip_group(
        output, home, members, producers, hardware=proof_options(request)
    )

    return {"result": "proved" if proved else "failed", "reason": reason}


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and how to read it."""
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    box = home.prospective(attributes["class"], "age", name)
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
        title=f"{name}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, "
            f"under {box}. It holds `{attributes['output']}`, a plain text recipients "
            "file with no secret material in it: every member's own recipient, one per "
            "line, each preceded by a comment naming which credential it is."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The file is a concatenation of the members' recipients. `cat` reads it; "
            "nothing needs importing anywhere."
        ),
        commands=(Command(("cat", str(output))),),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "`age -R` reads a recipients file directly: anything encrypted this way is "
            "decryptable by any one member's own identity, not all of them."
        ),
        commands=(
            Command(
                ("age", "-R", str(output), "-o", "CIPHERTEXT", "PLAINTEXT"),
                "encrypt to every current member",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use)]}
