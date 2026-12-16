"""Landing a FIDO2 SSH credential: `plan`/`apply`/`probe`/`proof`/`recover`."""

import shutil
import sys
from pathlib import Path
from typing import Any

from .. import _plugin_io, generations, interaction
from ..cards import decimal_serial
from ..home import Home
from ..manual import Command, Step, generation_listing
from . import binding, pending, piv, scope, sign, tool
from .constants import (
    GENERATE_ON_CARD,
    HARDWARE,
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

    if credential["policy"]["maxExposure"] != HARDWARE:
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
    serial = decimal_serial(attributes.get("serial"))

    if serial is None:
        raise Refused(
            f"'{target['name']}' requires a serial (valid decimal) to bind FIDO enrollment"
        )

    if any(
        config.get(field) is None
        for field in ("discoverable", "application", "verifyRequired", "touchRequired")
    ):
        raise Refused(
            f"'{target['name']}' FIDO2 landing needs discoverable, application, "
            "verifyRequired, and touchRequired"
        )

    if config["discoverable"]:
        for other_name, other in schema.get("landings", {}).items():
            if other_name == target["name"] or not isinstance(other, dict):
                continue
            if other.get("type") != "ssh" or other.get("recipe") != GENERATE_ON_CARD:
                continue
            other_config = other.get("config") or {}
            if not other_config.get("discoverable"):
                continue
            if (
                decimal_serial(other.get("serial")) == serial
                and other_config.get("application") == config["application"]
            ):
                raise Refused(
                    f"'{target['name']}' and '{other_name}' declare duplicate discoverable "
                    f"FIDO2 application '{config['application']}' on serial {serial}; "
                    "a second resident enrollment with the same RP ID would overwrite the first"
                )

    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": serial,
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
    """Build the `ssh-keygen -t *-sk` argv for `plan`, `apply`, and `recipe`."""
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
    return _plugin_io.read_json_record(
        generation.path / LANDING_RECORD,
        Refused,
        label=f"FIDO landing record in {generation.name}",
        optional=True,
    )


def _record_drift(recorded: dict | None, scoped: dict) -> list[str]:
    drifted = []
    for key, value in scoped.items():
        if recorded is None:
            drifted.append(key)
        elif key == "serial":
            if decimal_serial(recorded.get(key)) != decimal_serial(value):
                drifted.append(key)
        elif recorded.get(key) != value:
            drifted.append(key)
    return drifted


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


FIDO_PROOF = "FIDO2 signing proof"
GROUP_PROOF = "group grant signing proof"
FIDO_ENROLL = "FIDO2 enrollment"


def fido_requirements(
    device: str,
    touch_required: bool,
    *,
    enrolling: bool = False,
    member: str | None = None,
) -> list[Any]:
    needs: list[Any] = [{"card-present": device}]
    if enrolling:
        needs.append(
            interaction.Wait(
                device,
                FIDO_ENROLL,
                "required",
                "enrollment",
                operation="ssh.fido.enroll",
            ).requirement()
        )
    if touch_required:
        phase = GROUP_PROOF if member else FIDO_PROOF
        needs.append(
            interaction.Wait(
                device,
                phase,
                "required",
                "declared",
                member,
                operation="ssh.fido.sign",
            ).requirement()
        )
    return needs


def _fido_requirements(scoped: dict[str, Any], *, enrolling: bool = False) -> list[Any]:
    # OpenSSH handles the FIDO PIN itself. Enrollment requests presence even for
    # a credential whose later signing operations do not require another touch.
    return [
        "vault-unlocked",
        *fido_requirements(
            scoped["device"], scoped["touch_required"], enrolling=enrolling
        ),
    ]


def _has_pending(home: Home, name: str) -> bool:
    if not home.vault_is_open:
        return False
    entry = scope.secret_artifact(home, name) / pending.DIRECTORY
    return entry.exists() or entry.is_symlink()


def landing_proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    target = request["target"]
    if target["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_proof_plan(request)

    scoped = check_landing_scope(target, request["schema"])
    home = Home(Path(request["home"]["root"]))
    current = generations.current(scope.public_artifact(home, target["name"]))
    recorded = _record(current)
    if recorded is None or _record_drift(recorded, scoped):
        return {"requires": []}
    try:
        assert current is not None
        _check_public_payload(current, recorded)
    except Refused:
        return {"requires": []}
    return {"requires": _fido_requirements(scoped)}


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do without touching physical FIDO hardware."""
    if request["target"]["attributes"]["recipe"] == piv.RECIPE:
        return piv.landing_plan(request)
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    public_box = scope.public_artifact(home, target["name"])
    is_pending = _has_pending(home, target["name"])

    if (current := generations.current(public_box)) is not None and not is_pending:
        recorded = _record(current)
        _refuse_record_drift(recorded, scoped)
        assert recorded is not None
        _check_public_payload(current, recorded)
        # Apply also validates the retained private handle. Budget the unlock even
        # though an intact enrollment needs neither token access nor new material.
        return {"requires": ["vault-unlocked"], "actions": []}

    if is_pending:
        inspected = pending.inspect(scope.secret_artifact(home, target["name"]), scoped)
        if inspected is not None:
            _, intent = inspected
            if (
                pending.already_committed(
                    scope.secret_artifact(home, target["name"]), public_box, intent
                )
                is not None
            ):
                return {
                    "requires": ["vault-unlocked"],
                    "actions": [
                        {
                            "kind": "derived",
                            "summary": "finish cleaning up already-published pending FIDO enrollment",
                        }
                    ],
                }
        return {
            "requires": _fido_requirements(scoped),
            "actions": [
                {
                    "kind": "derived",
                    "summary": "prove and publish the retained pending FIDO handle; do not enroll again",
                }
            ],
        }

    kind_label = (
        "resident credential"
        if scoped["discoverable"]
        else "non-resident FIDO2 credential"
    )
    return {
        "precondition": {"enroll": scoped},
        "requires": _fido_requirements(scoped, enrolling=True),
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generate a {scoped['algorithm']} {kind_label} "
                    f"('{scoped['application']}') on {scoped['device']} "
                    f"(serial {scoped['serial']}), proved by a "
                    "signature before it commits -- the FIDO2 PIN and touch this may ask "
                    "for are answered at the terminal, not by this apply"
                ),
            }
        ],
    }


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the FIDO2 credential, prove it signs, then commit -- or report it already
    exists. Never `destructive`: a fresh landing never overwrites an older one."""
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
    is_pending = _has_pending(home, name)

    if (existing := generations.current(public_box)) is not None and not is_pending:
        recorded = _record(existing)
        _refuse_record_drift(recorded, scoped)
        assert recorded is not None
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

    if is_pending:
        inspected = pending.inspect(secret_box, scoped)
        if inspected is None:
            raise Refused("pending enrollment disappeared; inspect before replanning")
        path, intent = inspected
        fresh = False
        committed = pending.already_committed(secret_box, public_box, intent)
        if committed is not None:
            minted, published = committed
            line = (published.path / PUBLIC).read_text().strip()
            shutil.rmtree(path)
            _plugin_io.sync_directory(secret_box)
            return {
                "requires": [],
                "actions": [
                    {
                        "kind": "derived",
                        "summary": f"finished cleaning up pending enrollment already published as {published.name}",
                    }
                ],
                "observed": {"line": line, "algorithm": scoped["algorithm"]},
            }
        device_path = binding.resolve(scoped["serial"])
        if scoped["verify_required"]:
            tool.check_fido_askpass()
    else:
        if request.get("precondition") != {"enroll": scoped}:
            raise Refused(
                "fresh FIDO enrollment was not planned; inspect before replanning"
            )
        if generations.current(secret_box) is not None:
            raise Refused(
                "FIDO handle history exists without a public record; recover it instead of enrolling again"
            )
        # Resolve the authenticator and verify askpass BEFORE creating `.pending/`,
        # so pre-enrollment failures never strand a pending directory on disk.
        device_path = binding.resolve(scoped["serial"])
        tool.check_fido_askpass()
        path, intent, fresh = pending.begin(secret_box, scoped)

    kind_label = (
        "resident credential"
        if scoped["discoverable"]
        else "non-resident FIDO2 credential"
    )
    try:
        handle = path / PRIVATE
        if fresh:
            interaction.fido(
                request,
                f"{FIDO_ENROLL} ({kind_label})",
                serial=scoped["serial"],
                touch_required=True,
                verify_required=True,
            )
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
        pub_path = Path(f"{handle}.pub")
        if (
            handle.is_symlink()
            or pub_path.is_symlink()
            or not handle.is_file()
            or not pub_path.is_file()
        ):
            raise Refused(
                "enrollment outcome is uncertain: missing handle or public half"
            )
        line = pub_path.read_text().strip()
        record = {**scoped, "line": line}
        _plugin_io.write_json_record(path / LANDING_RECORD, record, mode=0o600)
        for file in path.iterdir():
            if file.is_file() and not file.is_symlink():
                file.chmod(0o600)
        pending.sync(path)
        interaction.fido(
            request,
            f"separate {FIDO_PROOF} (saved handle retained on failure)",
            serial=scoped["serial"],
            touch_required=scoped["touch_required"],
            verify_required=scoped["verify_required"],
        )
        proved, reason = sign.round_trip(handle, line)
        if not proved:
            raise Refused(f"landed material failed its own proof: {reason}")
        minted, published = pending.promote(path, intent, public_box)
    except Exception as error:
        raise Refused(
            f"{error}. {pending.guidance(path, discoverable=scoped['discoverable'])}"
        ) from error
    except BaseException:
        print(
            pending.guidance(path, discoverable=scoped["discoverable"]),
            file=sys.stderr,
            flush=True,
        )
        raise

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generated a {kind_label} on {scoped['device']} as "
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
                    body=pending.guidance(
                        pending_path, discoverable=scoped["discoverable"]
                    ),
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

    pending_path = home.prospective("secret", "ssh", target["name"]) / pending.DIRECTORY
    is_pending = home.vault_is_open and (
        pending_path.exists() or pending_path.is_symlink()
    )
    changed = _record_drift(recorded, scoped) if recorded is not None else []
    scope_changed = (
        changed
        if is_pending
        else [field for field in changed if field not in ("application", "algorithm")]
    )
    if scope_changed:
        findings.append(
            {
                "level": "problem",
                "name": "ssh-landing-scope-mismatch",
                "message": "recorded FIDO scope/policy differs in "
                + ", ".join(scope_changed)
                + "; inspect before any reenrollment",
            }
        )

    if is_pending:
        findings.append(
            {
                "level": "problem",
                "message": pending.guidance(
                    pending_path, discoverable=scoped["discoverable"]
                ),
                "name": "ssh-landing-pending",
            }
        )

    elif recorded is None:
        if current is not None:
            findings.append(
                {
                    "level": "problem",
                    "message": f"{current.name} is missing {LANDING_RECORD}",
                    "name": "ssh-landing-public-mismatch",
                }
            )
        else:
            findings.append(
                {
                    "level": "ok",
                    "message": "nothing has been landed here yet",
                    "name": "ssh-landing-nothing-recorded",
                }
            )
    else:
        verify_hint = (
            "verify by hand with ssh-keygen -K, or by attempting a real login"
            if scoped["discoverable"]
            else "verify by running cryptid proof or attempting a real login with the saved handle"
        )
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"recorded in {current.name}, but this plugin has no PIN-less way to "
                    f"confirm the authenticator still holds it; {verify_hint}"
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
        if scoped["verify_required"]:
            tool.check_fido_askpass()
    except Refused as error:
        return {"result": "failed", "reason": str(error)}

    interaction.fido(
        request,
        FIDO_PROOF,
        serial=scoped["serial"],
        touch_required=scoped["touch_required"],
        verify_required=scoped["verify_required"],
    )
    proved, reason = sign.round_trip(secret.path / PRIVATE, recorded["line"])

    return {"result": "proved" if proved else "failed", "reason": reason}
