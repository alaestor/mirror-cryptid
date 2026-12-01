"""Materializing a group: merging members' current certificates, and the `plan`/`apply`/
`probe`/`recover` a group answers for itself rather than sharing with a lone credential."""

import json
import tempfile
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home, payload_filename
from ..manual import Command, Step, generation_listing
from . import outputs, scope, tool
from .constants import CERT, FINGERPRINT, INPUTS, PRINTED_HOME
from .errors import NotReady, Refused


def member_names(members: list[dict[str, Any]]) -> list[str]:
    """Ingredient entries to the bare names this plugin's own work still uses."""
    return [member["name"] for member in members]


def group_certificates(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> list[Path]:
    """Each member's current certificate, in declaration order.

    Merging reads only the always-public `cert.pgp` half of each member (the file a PGP
    credential produces regardless of its own exposure), so materializing a group never
    needs the vault open, unlike minting one.

    Raises `NotReady` (never a plain `Refused`) for a member that has never had a single
    generation -- a group is a DAG a member at a time, not a batch, and a member still
    waiting to be minted is this call's normal, expected state, not a configuration error.
    A member whose generation exists but whose certificate file is missing is the real
    error, and still raises the plain `Refused` a caller can't route around.
    """
    certificates = []

    for member in members:
        producer = artifact.credential_artifact_name(
            schema or {}, artifact.credential_name(member), "public"
        )
        public = generations.current(scope.public_artifact(home, producer))

        if public is None:
            raise NotReady(f"group member '{member}' has no certificate yet")

        if not (public.path / CERT).is_file():
            raise Refused(
                f"group member '{member}' has no certificate to merge yet; mint it first"
            )

        certificates.append(public.path / CERT)

    return certificates


def merge(tool_home: Path, output: Path, certificates: list[Path]) -> list[str]:
    """The `sq` invocation that materializes a group. Written once, here."""
    return tool.invocation(
        tool_home,
        "keyring",
        "merge",
        *(str(certificate) for certificate in certificates),
        "--output",
        str(output),
    )


def group_box(home: Home, target: dict[str, Any]) -> Path:
    """Where this group's own materialization lives, printed rather than written to."""
    return home.prospective(target["attributes"]["class"], "pgp", target["name"])


def group_inputs(home: Home, members: list[str], certificates: list[Path]) -> dict:
    return {
        "members": [
            [name, str(certificate.relative_to(home.root))]
            for name, certificate in zip(members, certificates, strict=True)
        ]
    }


def group_current(
    current: generations.Generation | None, output: str, inputs: dict
) -> bool:
    return (
        current is not None
        and (current.path / output).is_file()
        and outputs.recorded(current) == inputs
    )


def merge_commands(
    home: Home, target: dict[str, Any], certificates: list[Path]
) -> list[dict[str, Any]]:
    """The merge sequence as `plan` prints it: the real one, plus its scaffolding."""
    box = group_box(home, target)
    written = generations.now()
    staged = box / f"{written}@{generations.next_number(box)}"
    output_name = target["attributes"]["output"]

    return [
        {
            "argv": ["mkdir", "-p", str(PRINTED_HOME), str(staged)],
            "summary": "a scratch home for sq, and the directory this generation lands in",
        },
        {
            "argv": merge(PRINTED_HOME, staged / output_name, certificates),
            "summary": f"merge {len(certificates)} member certificate(s) into {output_name}",
        },
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home; it does not survive",
        },
    ]


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do."""
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    output = payload_filename(attributes["output"])
    members = member_names(attributes["members"])
    promised = request.get("promised", [])
    requires = ["vault-unlocked"] if attributes["class"] == "secret" else []

    try:
        certificates = group_certificates(home, members, request["schema"])
    except NotReady as error:
        missing = []
        for member in members:
            try:
                group_certificates(home, [member], request["schema"])
            except NotReady:
                missing.append(member)
        if missing and all(
            artifact.promised_side(promised, member, "public") for member in missing
        ):
            return {
                "requires": requires,
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"merge {len(members)} member certificate(s) into {attributes['output']}",
                    }
                ],
            }
        return {
            "requires": requires,
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"{error}; deferring the merge until every member exists",
                }
            ],
        }

    changing = any(
        artifact.promised_side(promised, member, "public") for member in members
    )
    current = generations.current(group_box(home, target))
    if not changing and group_current(
        current, output, group_inputs(home, members, certificates)
    ):
        return {"requires": [], "actions": []}

    return {
        "requires": requires,
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(certificates)} member certificate(s) into "
                    f"{target['attributes']['output']}"
                ),
                **(
                    {}
                    if changing
                    else {"commands": merge_commands(home, target, certificates)}
                ),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current certificate into one file.

    Never generative — nothing here is minted, so it never spends a touch and never
    strictly needs the vault; `home.artifact()` still gates a `secret`-class group's own
    box on the vault being open, the same way it would for anything else written there.
    """
    target = request["target"]
    attributes = target["attributes"]
    output = payload_filename(attributes["output"])
    members = member_names(attributes["members"])
    home = Home(Path(request["home"]["root"]))
    box = home.artifact(attributes["class"], "pgp", target["name"])

    try:
        certificates = group_certificates(home, members, request["schema"])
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

    inputs = group_inputs(home, members, certificates)
    if group_current(generations.current(box), output, inputs):
        return {"requires": [], "actions": []}

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        tool_home = Path(scratch) / "sq-home"
        tool_home.mkdir()

        with generations.stage(box) as staged:
            tool.run(merge(tool_home, staged.path / output, certificates))
            (staged.path / INPUTS).write_text(json.dumps(inputs) + "\n")
            committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(certificates)} member certificate(s) into "
                    f"{committed.name}/{attributes['output']}"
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
        "fingerprints": None,
    }

    if output is not None and output.is_file():
        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            observed["fingerprints"] = sorted(
                FINGERPRINT.findall(tool.sq(work, "keyring", "list", str(output)))
            )

    findings: list[dict[str, str]] = []

    if observed["fingerprints"] is not None:
        members = member_names(attributes["members"])
        try:
            certificates = group_certificates(home, members, request["schema"])
        except Refused as error:
            findings.append(
                {
                    "level": "problem",
                    "message": str(error),
                    "name": "pgp-group-materialization",
                }
            )
        else:
            with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
                work = Path(scratch) / "sq-home"
                work.mkdir()
                expected = sorted(
                    {
                        scope.inspect(work, certificate)["fingerprint"]
                        for certificate in certificates
                    }
                )

            if expected != observed["fingerprints"] or not group_current(
                current, attributes["output"], group_inputs(home, members, certificates)
            ):
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its declared "
                            "members; this needs a plan and an apply, and verify will "
                            "not heal it"
                        ),
                        "name": "pgp-group-materialization",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": f"{attributes['output']} matches its members",
                        "name": "pgp-group-materialization",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": observed["fingerprints"] is not None},
        "findings": findings,
    }


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and how to read it."""
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    box = home.prospective(attributes["class"], "pgp", name)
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
            f"under {box}. It holds `{attributes['output']}`, a plain OpenPGP keyring "
            "with no secret material in it: every member's own certificate, concatenated."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The file is a concatenation of the members' certificates. `sq` lists every "
            "one it holds without importing anything anywhere."
        ),
        commands=(Command(("sq", "keyring", "list", str(output))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}
