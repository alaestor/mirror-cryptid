"""Landing a resident credential on the FIDO2 applet: `plan`/`apply`/`probe`/`proof` for a
`landings`-kind target, and the `generate-on-card` recipe that is the only one this
plugin's schema module publishes (FIDO2 has no import operation `ssh-keygen -sk` exposes).

**Unlike `plugin_pgp.landing`/`plugin_age.landing`, there is no PIN-less read of the
authenticator.** `oct status` and `age-plugin-yubikey --identity` both answer without a
PIN; nothing in `ssh-keygen` does the equivalent for a FIDO2 credential -- `-K` downloads
resident credentials, but doing so is itself generative (it writes files) and needs the
FIDO2 PIN when `verify-required` is set. So this module never adopts a credential it did
not itself mint, and `probe` can only ever check what was recorded here against itself; it
cannot ask the token to confirm the credential still exists, and reports that as `exists:
null` rather than blocking on a prompt to find out (task 05's own note).

**The FIDO2 PIN and touch are never delivered by this module.** `ykman`/`oct` take a PIN
as a stdin line or an fd path because both tools special-case a non-interactive stdin
(docs/tooling.md). `ssh-keygen -sk`'s libfido2 backend does not: it opens `/dev/tty`
directly for both, the same way a passphrase prompt would. `tool.run` never redirects the
child's stdin unless a caller passes bytes for it (`subprocess.run(..., input=None)`
leaves it inherited), so this module simply never passes any -- the operator sitting at
the terminal `apply` runs in answers the prompt directly, off this module's own I/O
entirely. That is also why this landing declares no `{pin: ...}` entry in `requires`,
unlike `plugin_age.landing`/`plugin_pgp.landing`: there is no secret for core to deliver.

**Not generative-then-destructive the way a PIV/OpenPGP landing is.** A retired PIV slot
or an OpenPGP SIG/DEC/AUT slot is a fixed, named unit a landing owns outright, so
regenerating it always destroys whatever was there. A FIDO2 resident credential has no
such slot: two credentials with different `application` strings coexist, and generating a
second never overwrites the first. So this landing is never `destructive` (ADR-0062) --
only ever a fresh mint, refused as a no-op if this landing's own record already exists.
"""

import json
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from ..manual import Command, Step
from . import scope, sign, tool
from .constants import (
    APPLET,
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

    if credential["exposure"] != "hardware":
        raise Refused(
            f"'{target['name']}' names a credential of exposure '{credential['exposure']}'; "
            "a landing only ever applies to a hardware-exposure credential"
        )

    if credential["config"]["algorithm"] not in SK_KEYGEN_FLAGS:
        known = ", ".join(sorted(SK_KEYGEN_FLAGS))
        raise Refused(
            f"'{target['name']}' records algorithm '{credential['config']['algorithm']}', "
            f"which this plugin cannot land on card; it knows {known}"
        )

    config = attributes["config"]

    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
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
) -> list[str]:
    """The `ssh-keygen -t *-sk` argv. Built rather than run, so `plan` prints exactly what
    `apply` runs (ADR-0031) -- including the flags a person reading the plan would need to
    type themselves, since neither the FIDO2 PIN nor the touch this invocation may ask for
    travels through this module at all (see the module docstring)."""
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


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Like the lone credential's own `plan`, this reports the
    generative case whenever nothing is recorded yet -- there is no PIN-less read to check
    against first (this module's own docstring)."""
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    home = Home(Path(request["home"]["root"]))

    public_box = scope.public_artifact(home, target["name"])

    if generations.current(public_box) is not None:
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"generate a {scoped['algorithm']} resident credential "
                    f"('{scoped['application']}') on {scoped['device']}, proved by a "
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
    target = request["target"]
    schema = request["schema"]
    scoped = check_landing_scope(target, schema)
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret_box = scope.secret_artifact(home, name)
    public_box = scope.public_artifact(home, name)

    if (existing := generations.current(public_box)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{name} already landed as {existing.name}",
        }

    written = generations.now()

    with (
        generations.stage(secret_box, written=written) as staged_secret,
        generations.stage(public_box, written=written) as staged_public,
    ):
        handle = staged_secret.path / PRIVATE
        tool.run(
            generate_command(
                handle,
                scoped["algorithm"],
                name,
                scoped["application"],
                scoped["discoverable"],
                scoped["verify_required"],
                scoped["touch_required"],
            )
        )

        pub_path = handle.with_suffix(".pub")

        if not pub_path.is_file():
            raise Refused(
                "ssh-keygen ran, but wrote no public half; nothing was recorded"
            )

        line = pub_path.read_text().strip()
        pub_path.unlink(missing_ok=True)
        (staged_public.path / PUBLIC).write_text(line + "\n")

        proved, reason = sign.round_trip(handle, line)
        if not proved:
            raise Refused(f"landed material failed its own proof: {reason}")

        record = {
            "line": line,
            "algorithm": scoped["algorithm"],
            "application": scoped["application"],
            "discoverable": scoped["discoverable"],
            "verify_required": scoped["verify_required"],
            "touch_required": scoped["touch_required"],
        }
        (staged_public.path / LANDING_RECORD).write_text(json.dumps(record))

        minted = staged_secret.commit()
        published = staged_public.commit()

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
    """How to reach a landed resident credential with cryptid gone (ADR-0032/task 06).

    Unlike `plugin_pgp.landing`/`plugin_age.landing`, this module's own `[!CAUTION]`
    about the FIDO2 PIN applies here too: there is no PIN-less way to ask the
    authenticator whether a credential still exists, so this reads only what was
    recorded here, the same box `landing_apply` wrote.

    **`discoverable`** is the fork task 06's own checklist asks this to say plainly:
    a discoverable credential's private half lives resident on the authenticator itself,
    so `ssh-keygen -K` can download it fresh from any host that authenticator is plugged
    into, even with this box gone. A non-discoverable one has no such fallback --
    `{PRIVATE}` is not a key at all but a wrapped *handle* the authenticator needs back
    to reconstruct the actual private operation (`ssh-keygen -sk`'s own `-O resident`
    documentation), so this box is the only copy of it that will ever exist, and losing
    it is terminal for this credential even though the authenticator itself survives.
    """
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
            Command(("ls", "-1", str(secret_box)), "the versions of the handle"),
            Command(("ls", "-1", str(public_box)), "and of the public line"),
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

    if recorded is None:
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
        "facts": {"exists": None if recorded is not None else False},
        "findings": findings,
    }


def landing_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a landing by signing a fresh challenge with the handle `apply` recorded --
    the same `sign.round_trip` a lone credential's own `proof` rests on, since a FIDO2
    handle file is `ssh-keygen -Y sign`'s `-f` argument exactly the way a software private
    key is. Spends a real touch (and the FIDO2 PIN, if `verifyRequired`), at the terminal
    this runs in, every time it is asked -- there is no cheaper question to ask instead."""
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

    proved, reason = sign.round_trip(secret.path / PRIVATE, recorded["line"])

    return {"result": "proved" if proved else "failed", "reason": reason}
