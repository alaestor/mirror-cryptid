"""Landing a resident credential on the FIDO2 applet: `plan`/`apply`/`probe`/`proof` for a."""

import json
from pathlib import Path
from typing import Any

from .. import generations, interaction
from ..home import Home
from ..manual import Command, Step, generation_listing
from . import binding, pending, piv, scope, sign, tool
from .constants import (
    GENERATE_ON_CARD,
    LANDING_RECORD,
    PRIVATE,
    PUBLIC,
    PURPOSE,
    SK_KEYGEN_FLAGS,
)
from .errors import Refused


def check_landing_scope(
    target: dict[str, Any], schema: dict[str, Any]
) -> dict[str, Any]:
    """Refuse what this module does not implement, and fold the landing's own attributes
    together with the credential's, the way `plugin_pgp.landing`/`plugin_age.landing` do."""
    attributes = target["attributes"]

    if attributes["recipe"] == piv.RECIPE:
        return piv.check(target, schema)
    if attributes["recipe"] != GENERATE_ON_CARD:
        raise Refused(
            f"'{target['name']}' selects an unknown recipe '{attributes['recipe']}'"
        )

    credential = schema.get("credentials", {}).get(attributes["credential"])

    if credential is None:
        raise Refused(
            f"'{target['name']}' names an undeclared credential '{attributes['credential']}'"
        )

    if credential["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' lands a '{credential['purpose']}' credential; this "
            f"plugin lands only {PURPOSE}"
        )

    if credential["policy"]["maxExposure"] == "offline":
        raise Refused(
            f"'{target['name']}' names a credential of exposure '{credential['policy']['maxExposure']}'; "
            "a landing only ever applies to a hardware-exposure credential"
        )

    if credential["config"]["algorithm"] not in SK_KEYGEN_FLAGS:
        known = ", ".join(sorted(SK_KEYGEN_FLAGS))
        raise Refused(
            f"'{target['name']}' records algorithm '{credential['config']['algorithm']}', "
            f"which this plugin cannot land on card; it knows {known}"
        )

    config = attributes["config"]

    if not attributes.get("serial"):
        raise Refused(f"'{target['name']}' requires a serial to bind FIDO enrollment")

    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": str(attributes["serial"]),
        "algorithm": credential["config"]["algorithm"],
        "discoverable": config["discoverable"],
        "application": config["application"],
        "verify_required": config["verifyRequired"],
        "touch_required": config["touchRequired"],
    }


def generate_command(
    handle: Path,
    algorithm: str,
    comment: str,
    application: str,
    discoverable: bool,
    verify_required: bool,
    touch_required: bool,
    device_path: str,
) -> list[str]:
    """The `ssh-keygen -t *-sk` argv. Built rather than run, so `plan` prints exactly what."""
    argv = [
        "ssh-keygen",
        *SK_KEYGEN_FLAGS[algorithm],
        "-N",
        "",
        "-C",
        comment,
        "-f",
        str(handle),
        "-O",
        f"application={application}",
        "-O",
        f"device={device_path}",
    ]

    if discoverable:
        argv += ["-O", "resident"]

    if verify_required:
        argv += ["-O", "verify-required"]

    if not touch_required:
        argv += ["-O", "no-touch-required"]

    return argv


def _record(generation: generations.Generation | None) -> dict[str, Any] | None:
    if generation is None:
        return None

    path = generation.path / LANDING_RECORD

    if not path.is_file():
        return None

    return json.loads(path.read_text())


def _record_drift(recorded: dict | None, scoped: dict) -> list[str]:
    return [
        key
        for key, value in scoped.items()
        if recorded is None or recorded.get(key) != value
    ]


def _refuse_record_drift(recorded: dict | None, scoped: dict) -> None:
    if changed := _record_drift(recorded, scoped):
        raise Refused(
            "recorded FIDO scope/policy differs in "
            + ", ".join(changed)
            + "; no reenrollment authorized. Preserve the handle and reconcile the declared token and resident inventory first"
        )


def _check_public_payload(current: generations.Generation, recorded: dict) -> None:
    try:
        expected = scope.fields(recorded.get("line", ""))
        lines = (current.path / PUBLIC).read_text().strip().splitlines()
        actual = scope.fields(lines[0]) if len(lines) == 1 else None
    except OSError as error:
        raise Refused(
            "recorded FIDO public payload is missing or unreadable; restore the saved files, never reenroll as repair"
        ) from error
    if expected is None or actual is None or expected[:2] != actual[:2]:
        raise Refused(
            "recorded FIDO public payload does not match the saved enrollment; preserve the handle and restore the correct public line, never reenroll as repair"
        )


def _fido_requirements(scoped: dict[str, Any], *, enrolling: bool = False) -> list[Any]:
    # OpenSSH handles the FIDO PIN itself. Enrollment requests presence even for
    # a credential whose later signing operations do not require another touch.
    needs: list[Any] = ["vault-unlocked", {"card-present": scoped["device"]}]
    touches = int(enrolling) + int(scoped["touch_required"])
    if touches:
        needs.append({"touch": touches})
    return needs


def landing_proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    target = request["target"]
    if target["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_proof_plan(request)

    scoped = check_landing_scope(target, request["schema"])
    home = Home(Path(request["home"]["root"]))
    current = generations.current(scope.public_artifact(home, target["name"]))
    if _record(current) is None:
        return {"requires": []}
    return {"requires": _fido_requirements(scoped)}


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Like the lone credential's own `plan`, this reports the
    generative case whenever nothing is recorded yet -- there is no PIN-less read to check
    against first (this module's own docstring)."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_plan(request)
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    public_box = scope.public_artifact(home, target["name"])

    if (current := generations.current(public_box)) is not None and not (
        home.vault_is_open
        and (scope.secret_artifact(home, target["name"]) / pending.DIRECTORY).exists()
    ):
        recorded = _record(current)
        _refuse_record_drift(recorded, scoped)
        _check_public_payload(current, recorded)
        # Apply also validates the retained private handle. Budget the unlock even
        # though an intact enrollment needs neither token access nor new material.
        return {"requires": ["vault-unlocked"], "actions": []}

    if (
        home.vault_is_open
        and (scope.secret_artifact(home, target["name"]) / pending.DIRECTORY).exists()
    ):
        return {
            "requires": _fido_requirements(scoped),
            "actions": [
                {
                    "kind": "derived",
                    "summary": "prove and publish the retained pending FIDO handle; do not enroll again",
                }
            ],
        }
    binding.resolve(scoped["serial"])

    return {
        "requires": _fido_requirements(scoped, enrolling=True),
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generate a {scoped['algorithm']} resident credential "
                    f"('{scoped['application']}') on {scoped['device']} "
                    f"(serial {scoped['serial']}), proved by a "
                    "signature before it commits -- the FIDO2 PIN and touch this may ask "
                    "for are answered at the terminal, not by this apply"
                ),
            }
        ],
    }


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the resident credential, prove it signs, then commit -- or report it already
    exists. Never `destructive` (module docstring): a fresh landing never overwrites an
    older one."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_apply(request)
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret_box = scope.secret_artifact(home, name)
    public_box = scope.public_artifact(home, name)

    if (existing := generations.current(public_box)) is not None and not (
        secret_box / pending.DIRECTORY
    ).exists():
        recorded = _record(existing)
        _refuse_record_drift(recorded, scoped)
        _check_public_payload(existing, recorded)
        secret = generations.current(secret_box)
        if (
            secret is None
            or not (secret.path / PRIVATE).is_file()
            or not (existing.path / PUBLIC).is_file()
        ):
            raise Refused(
                "recorded FIDO enrollment has a missing handle or public payload; restore the saved files or recover resident handles, never enroll again as repair"
            )
        return {
            "requires": [],
            "actions": [],
            "summary": f"{name} already landed as {existing.name}",
        }

    device_path = binding.resolve(scoped["serial"])
    path, intent, fresh = pending.begin(secret_box, scoped)
    try:
        handle = path / PRIVATE
        if fresh:
            interaction.fido(request, "resident enrollment starting")
            tool.run(
                generate_command(
                    handle,
                    scoped["algorithm"],
                    name,
                    scoped["application"],
                    scoped["discoverable"],
                    scoped["verify_required"],
                    scoped["touch_required"],
                    device_path,
                )
            )
        pub_path = handle.with_suffix(".pub")
        if not handle.is_file() or not pub_path.is_file():
            raise Refused(
                "enrollment outcome is uncertain: missing handle or public half"
            )
        line = pub_path.read_text().strip()
        record = {**scoped, "line": line}
        (path / LANDING_RECORD).write_text(json.dumps(record))
        for file in path.iterdir():
            file.chmod(0o600)
        pending.sync(path)
        interaction.fido(
            request, "separate signing proof starting; saved handle retained on failure"
        )
        proved, reason = sign.round_trip(handle, line)
        if not proved:
            raise Refused(f"landed material failed its own proof: {reason}")
        minted, published = pending.promote(path, intent, public_box)
    except Exception as error:
        raise Refused(f"{error}. {pending.guidance(path)}") from error

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generated a resident credential on {scoped['device']} as "
                    f"{minted.name}, proved by a signature, recorded as {published.name}"
                ),
            }
        ],
        "observed": {"line": line, "algorithm": scoped["algorithm"]},
    }


def landing_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to reach a landed resident credential with cryptid gone."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_recover(request)
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    home = Home(Path(request["home"]["root"]))
    credential = schema.get("credentials", {}).get(scoped["credential"], {})

    secret_box = home.prospective("secret", "ssh", name)
    public_box = home.prospective("public", "ssh", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

    pending_path = secret_box / pending.DIRECTORY
    if home.vault_is_open and pending_path.exists():
        return {
            "steps": [
                Step(
                    title=f"{name}: enrollment is pending",
                    body=pending.guidance(pending_path),
                    commands=(
                        Command(
                            ("ls", "-l", str(pending_path)),
                            "inspect the retained handle and intent",
                        ),
                    ),
                ).emit()
            ]
        }

    if public is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been landed yet",
                    body=(
                        "This landing is declared but has never been minted, so there "
                        "is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this landing is a directory named `<when>@<n>`, newest "
            f"last. The handle `{PRIVATE}` is under {secret_box}, which only exists "
            f"while the container is open. The public line `{PUBLIC}` is under "
            f"{public_box} and is never encrypted."
        ),
        commands=(
            generation_listing(secret_box, "the versions of the handle"),
            generation_listing(public_box, "and of the public line"),
        ),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            f"`{PUBLIC}` is one line of `<type> <key> <comment>`, the same shape a "
            "software SSH key publishes."
        ),
        commands=(Command(("cat", str(public.path / PUBLIC))),),
    )

    if scoped["discoverable"]:
        use = Step(
            title=f"{name}: use it",
            body=(
                f"`ssh -i` takes `{PRIVATE}` directly and asks the authenticator for a "
                "touch (and its PIN, if `verifyRequired` is set) at connection time. "
                f"Because this credential is discoverable, `{PRIVATE}` is only a "
                "convenience: the authenticator itself still carries the credential, "
                "so `ssh-keygen -K` re-downloads it fresh from any host, even with this "
                "box gone entirely."
            ),
            commands=(
                (
                    Command(
                        ("ssh", "-i", str(secret.path / PRIVATE), "USER@HOST"),
                        "connect with this key",
                    ),
                    Command(
                        ("ssh-keygen", "-K"),
                        "re-download every resident credential on the authenticator",
                    ),
                )
                if secret is not None
                else (Command(("ssh-keygen", "-K"), "re-download it from the token"),)
            ),
        )
    else:
        use = Step(
            title=f"{name}: use it -- and why losing this is terminal",
            body=(
                f"`ssh -i` takes `{PRIVATE}` directly and asks the authenticator for a "
                "touch (and its PIN, if `verifyRequired` is set) at connection time. "
                f"This credential is **not** discoverable: `{PRIVATE}` is a wrapped "
                "handle the authenticator needs back to perform the private operation "
                "at all, not a convenience copy of something it can also hand back on "
                "its own. This box is the only copy of it that will ever exist -- "
                "losing it is terminal for this credential even though the "
                "authenticator itself is fine."
            ),
            commands=(
                (
                    Command(
                        ("ssh", "-i", str(secret.path / PRIVATE), "USER@HOST"),
                        "connect with this key",
                    ),
                )
                if secret is not None
                else ()
            ),
        )

    steps = [where, read, use]

    recovery_name = credential.get("meta", {}).get("recovery")

    if recovery_name:
        steps.append(
            Step(
                title=f"{name}: if this box is gone",
                body=(
                    f"'{recovery_name}' is declared as this credential's break-glass "
                    "pair; use its own recovery instructions instead."
                ),
            )
        )

    return {"steps": [step.emit() for step in steps]}


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of one landing: only ever what was recorded here, since there is no
    PIN-less way to ask the authenticator whether the credential still exists (module
    docstring). `exists` is `null` while a record exists but cannot be reconfirmed, and
    `False` only when nothing was ever landed -- that absence needs no prompt to know."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_probe(request)
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    public_box = scope.public_artifact(home, target["name"])
    current = generations.current(public_box)
    recorded = _record(current)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "line": recorded.get("line") if recorded else None,
        "algorithm": recorded.get("algorithm") if recorded else None,
    }

    findings: list[dict[str, str]] = []

    if recorded is not None:
        try:
            _check_public_payload(current, recorded)
        except Refused as error:
            findings.append(
                {
                    "level": "problem",
                    "name": "ssh-landing-public-mismatch",
                    "message": str(error),
                }
            )

    changed = _record_drift(recorded, scoped) if recorded is not None else []
    if changed:
        findings.append(
            {
                "level": "problem",
                "name": "ssh-landing-scope-mismatch",
                "message": "recorded FIDO scope/policy differs in "
                + ", ".join(changed)
                + "; inspect before any reenrollment",
            }
        )

    pending_path = home.prospective("secret", "ssh", target["name"]) / pending.DIRECTORY
    is_pending = home.vault_is_open and pending_path.exists()
    if is_pending:
        findings.append(
            {
                "level": "problem",
                "message": pending.guidance(pending_path),
                "name": "ssh-landing-pending",
            }
        )

    elif recorded is None:
        findings.append(
            {
                "level": "ok",
                "message": "nothing has been landed here yet",
                "name": "ssh-landing-nothing-recorded",
            }
        )
    else:
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"recorded in {current.name}, but this plugin has no PIN-less way to "
                    "confirm the authenticator still holds it; verify by hand with "
                    "ssh-keygen -K, or by attempting a real login"
                ),
                "name": "ssh-landing-unconfirmable",
            }
        )

        if recorded.get("application") != scoped["application"]:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"declares application '{scoped['application']}' but "
                        f"{current.name} recorded '{recorded.get('application')}'"
                    ),
                    "name": "ssh-landing-application-mismatch",
                }
            )

        if recorded.get("algorithm") != scoped["algorithm"]:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"declares algorithm '{scoped['algorithm']}' but {current.name} "
                        f"recorded '{recorded.get('algorithm')}'"
                    ),
                    "name": "ssh-landing-algorithm-mismatch",
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": None if recorded is not None or is_pending else False},
        "findings": findings,
    }


def landing_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a landing by signing a fresh challenge with the handle `apply` recorded --
    the same `sign.round_trip` a lone credential's own `proof` rests on, since a FIDO2
    handle file is `ssh-keygen -Y sign`'s `-f` argument exactly the way a software private
    key is. Spends a real touch (and the FIDO2 PIN, if `verifyRequired`), at the terminal
    this runs in, every time it is asked -- there is no cheaper question to ask instead."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_proof(request)
    target = request["target"]
    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    public_box = scope.public_artifact(home, name)
    current = generations.current(public_box)
    recorded = _record(current)

    if recorded is None:
        return {
            "result": "failed",
            "reason": f"'{name}' has not been landed yet; there is nothing to prove",
        }

    secret_box = scope.secret_artifact(home, name)
    secret = generations.current(secret_box)

    if secret is None or not (secret.path / PRIVATE).is_file():
        return {
            "result": "failed",
            "reason": f"the public line exists but {PRIVATE} does not; nothing can sign",
        }

    try:
        scoped = check_landing_scope(target, request["schema"])
        _refuse_record_drift(recorded, scoped)
        _check_public_payload(current, recorded)
        binding.resolve(scoped["serial"])
    except Refused as error:
        return {"result": "failed", "reason": str(error)}

    interaction.fido(request, "signing proof starting")
    proved, reason = sign.round_trip(secret.path / PRIVATE, recorded["line"])

    return {"result": "proved" if proved else "failed", "reason": reason}
