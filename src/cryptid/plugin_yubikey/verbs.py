"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface.

`session.py` now resolves a `pin`/`new-pin` producer to bytes and delivers it by
descriptor, keyed by the requirement's own spelling (ADR-0060, ADR-0061) -- the seam this
module was blocked on is closed. `describe`, `proof` (for the materialization target),
`plan`, and `apply` (for a `deviceSecrets` target, initial provisioning only) are
implemented below. Still not implemented: `probe`, `export`, `recover`, `proof` for a
device secret, and `plan`/`apply` for an already-provisioned applet (that needs the
reset-versus-rotation classification `scope.py` does not have yet) or for a
`materializations` target. See `.claude/handoff.md`.
"""

import os
from pathlib import Path
from typing import Any

from .. import generations, roles
from ..home import Home
from . import provision, scope, tool
from .constants import APPLETS, PIN_CONSTRAINTS
from .errors import Refused


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do -- the answer core can trust without running anything.

    `plan` and `apply` both need `vault-unlocked` (a device secret is vault-resident,
    ADR-0057) and a fresh value from every declared producer to provision with (`new-pin`);
    a rotation would additionally need the value in force (`pin`), so it is named here too
    even though it is not yet a case this plugin's `plan`/`apply` produce (ADR-0049's
    ceiling is the most a verb could ever need, not only what it needs today). `proof`
    needs nothing extra: it costs a retry decrement rather than a touch
    (docs/plugins.md#the-credential-verb-contract-applied-to-a-device), which is a fact
    about the target it is handed, not a ceiling `describe` can state in advance.
    """
    return {
        "applets": list(APPLETS),
        "pins": {
            applet: list(constraints) for applet, constraints in PIN_CONSTRAINTS.items()
        },
        "verbs": sorted(VERBS),
        "requires": {
            "plan": ["vault-unlocked", "new-pin", "pin"],
            "apply": ["vault-unlocked", "new-pin", "pin"],
        },
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """A device secret's `proof` costs a retry decrement, not a touch, and only applies to
    `deviceSecrets` targets -- the derived materialization has nothing of its own to
    authenticate against (docs/plugins.md#the-credential-verb-contract-applied-to-a-device).

    Not yet implemented for either target: proving a PIN against the token needs the same
    producer-to-bytes resolution `plan`/`apply` are blocked on above, and `not-applicable`
    would be a false answer for a `deviceSecrets` target this plugin is fully in scope for
    -- ADR-0043's tri-state exists so a plugin never has to lie about which is true.
    """
    target = request["target"]

    if target["kind"] != "deviceSecrets":
        return {
            "result": "not-applicable",
            "reason": (
                "the derived per-device file has no authenticator of its own to check; "
                "proof is a per-applet device secret's question"
            ),
        }

    return {
        "result": "failed",
        "reason": "not implemented yet: proving a PIN spends a retry and needs the "
        "producer-resolution mechanism plan/apply are also blocked on",
    }


def _device_and_applet(target: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    if target["kind"] != "deviceSecrets":
        raise Refused(
            f"'{target['kind']}' is not a target this plugin's plan/apply handles yet; "
            "only a deviceSecrets target's initial provisioning is implemented"
        )

    attributes = target["attributes"]
    device, applet = attributes["device"], attributes["applet"]
    scope.check_applet(applet)

    return device, applet, attributes


def read_secret(descriptor: int) -> str:
    """The bytes core delivered under one descriptor, decoded. Read once: the descriptor
    is a pipe, not a file, and there is nothing to seek back to."""
    with os.fdopen(descriptor, "rb") as stream:
        return stream.read().decode()


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do: reset the applet and set every PIN-like value it declares.

    Only the never-provisioned case is answered -- an applet with a device secret already
    on file needs the reset-versus-rotation classification `scope.py` does not have yet
    (see the module docstring), so that case is refused rather than guessed at.
    """
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    home = Home(Path(request["home"]["root"]))

    if home.vault_is_open:
        existing = generations.current(
            scope.device_secret_artifact(home, device, applet)
        )

        if existing is not None:
            raise Refused(
                f"{device}.{applet} is already provisioned as {existing.name}; "
                "reset-versus-rotation classification is not implemented yet"
            )

    return {
        "requires": [
            "vault-unlocked",
            *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
        ],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"provision the {applet} applet on {device}: reset it, then set "
                    f"{', '.join(names) if names else 'nothing'}"
                ),
                "commands": provision.printable_sequence(applet, names),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Persist the minted device secret, then apply it to the token (ADR-0056's ordering,
    the task's own caution). Refuses rather than reprovisions an applet already on file.
    """
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a device secret has nowhere to go")

    artifact = scope.device_secret_artifact(home, device, applet)

    if (existing := generations.current(artifact)) is not None:
        raise Refused(
            f"{device}.{applet} is already provisioned as {existing.name}; "
            "reset-versus-rotation classification is not implemented yet"
        )

    delivered = request.get("secrets", {})
    values: dict[str, str] = {}

    for role in names:
        key = f"new-pin:{device}.{applet}.{role}"

        if key not in delivered:
            raise Refused(f"{key} was not delivered; apply cannot provision without it")

        value = read_secret(delivered[key])
        pattern, description = scope.check_pin_name(applet, role)

        if not pattern.match(value):
            raise Refused(
                f"the '{role}' value for {applet} does not conform: {description}"
            )

        values[role] = value

    with generations.stage(artifact) as staged:
        (staged.path / roles.FILE).write_text(roles.render(values))
        minted = staged.commit()

    # The generation above is committed -- the token has not been touched yet. Only now
    # does anything irreversible happen (ADR-0056's ordering).
    for argv, env in provision.commands(applet, values):
        tool.run(argv, env=env)

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": f"provisioned {device}.{applet} as {minted.name}",
            }
        ],
    }


VERBS = {
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "proof": proof,
}
