"""Materializing a group: merging members' current certificates, and the `plan`/`apply`/
`probe`/`export`/`recover` a group answers for itself rather than sharing with a lone
credential."""

from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations
from ..home import Home, payload_filename
from ..manual import Command, Step, generation_listing
from . import outputs, scope, tool
from .constants import CERT, FINGERPRINT
from .errors import NotReady, Refused


def member_names(members: list[dict[str, Any]]) -> list[str]:
    """Ingredient entries to the bare names this plugin's own work still uses."""
    return [member["name"] for member in members]


def _member_certificate(
    home: Home, member: str, schema: dict[str, Any] | None = None
) -> Path:
    producer = _plugin_io.credential_artifact_name(
        schema or {}, artifact.credential_name(member), "public", Refused
    )
    public = generations.current(scope.public_artifact(home, producer))

    if public is None:
        raise NotReady(f"group member '{member}' has no certificate yet")

    if not (public.path / CERT).is_file():
        raise Refused(
            f"group member '{member}' has no certificate to merge yet; mint it first"
        )

    return public.path / CERT


def group_certificates(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> list[Path]:
    """Each member's current certificate, in declaration order."""
    return [_member_certificate(home, member, schema) for member in members]


def _missing_members(
    home: Home, members: list[str], schema: dict[str, Any] | None = None
) -> tuple[list[Path], list[str], str | None]:
    """Collect available certificates and missing members in a single pass."""
    certificates: list[Path] = []
    missing: list[str] = []
    first_error: str | None = None
    for member in members:
        try:
            certificates.append(_member_certificate(home, member, schema))
        except NotReady as error:
            missing.append(member)
            if first_error is None:
                first_error = str(error)
    return certificates, missing, first_error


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
    output_name = payload_filename(target["attributes"]["output"])
    work = staged / "sq-home"

    return [
        {
            "argv": ["mkdir", "-p", str(staged)],
            "summary": "the directory this generation lands in",
        },
        {
            "argv": ["mkdir", "-m", "700", str(work)],
            "summary": "a fresh scratch home for sq",
        },
        {
            "argv": merge(work, staged / output_name, certificates),
            "summary": f"merge {len(certificates)} member certificate(s) into {output_name}",
        },
        {
            "argv": ["rm", "-rf", "--", str(work)],
            "summary": "sq's scratch home; it does not survive",
        },
    ]


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do."""
    target = request["target"]
    attributes = target["attributes"]
    home = outputs.home_of(request)
    output = payload_filename(attributes["output"])
    members = member_names(attributes["members"])
    promised = request.get("promised", [])
    requires = ["vault-unlocked"] if attributes["class"] == "secret" else []

    certificates, missing, first_error = _missing_members(
        home, members, request["schema"]
    )
    if missing:
        if all(
            artifact.promised_side(promised, member, "public") for member in missing
        ):
            return {
                "requires": requires,
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"merge {len(members)} member certificate(s) into {output}",
                    }
                ],
            }
        return {
            "requires": requires,
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"{first_error}; deferring the merge until every member exists",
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
                "summary": f"merge {len(certificates)} member certificate(s) into {output}",
                **(
                    {}
                    if changing
                    else {"commands": merge_commands(home, target, certificates)}
                ),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current certificate into one file."""
    target = request["target"]
    attributes = target["attributes"]
    output = payload_filename(attributes["output"])
    members = member_names(attributes["members"])
    home = outputs.home_of(request)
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

    with tool.sq_home() as (_, tool_home):
        with generations.stage(box) as staged:
            tool.run(merge(tool_home, staged.path / output, certificates))
            outputs.write_recorded(staged.path, inputs)
            committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(certificates)} member certificate(s) into "
                    f"{committed.name}/{output}"
                ),
            }
        ],
    }


def group_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a group's materialization against its declared members."""
    target = request["target"]
    attributes = target["attributes"]
    home = outputs.home_of(request)
    output_name = payload_filename(attributes["output"])

    if attributes["class"] == "secret" and not home.vault_is_open:
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": None, "fingerprints": None},
            "facts": {"exists": None},
            "findings": [],
        }

    current = generations.current(group_box(home, target))
    output = current.path / output_name if current else None

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "fingerprints": None,
    }

    if output is not None and output.is_file():
        with tool.sq_home() as (_, work):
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
            with tool.sq_home() as (_, work):
                expected_set: set[str] = set()
                missing_fpr = False
                for certificate in certificates:
                    fingerprint = scope.inspect(work, certificate).get("fingerprint")
                    if fingerprint is None:
                        missing_fpr = True
                        break
                    expected_set.add(fingerprint)
                expected = sorted(expected_set)

            if (
                missing_fpr
                or expected != observed["fingerprints"]
                or not group_current(
                    current, output_name, group_inputs(home, members, certificates)
                )
            ):
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{output_name} does not match its declared "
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
                        "message": f"{output_name} matches its members",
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


def group_export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the merged group keyring."""
    target = request["target"]
    attributes = target["attributes"]
    home = outputs.home_of(request)
    output_name = payload_filename(attributes["output"])

    if attributes["class"] == "secret" and not home.vault_is_open:
        raise Refused(
            f"the vault is closed; cannot export secret group '{target['name']}'"
        )

    current = generations.current(group_box(home, target))
    if current is None:
        raise Refused(f"'{target['name']}' has no generation to export")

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
        "certificate": payload.read_text(),
    }


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and how to read it."""
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = outputs.home_of(request)
    output_name = payload_filename(attributes["output"])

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

    output = current.path / output_name

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, "
            f"under {box}. It holds `{output_name}`, a merged OpenPGP keyring "
            "with no secret material in it: every member's own certificate, merged by "
            "`sq keyring merge`."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The file is a merged keyring of the members' certificates. `sq` lists every "
            "one it holds without importing anything anywhere."
        ),
        commands=(Command(("sq", "keyring", "list", str(output))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}
