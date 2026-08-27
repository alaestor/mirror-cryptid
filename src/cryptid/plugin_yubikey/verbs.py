"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface.

Only `describe` and `proof` are implemented so far. `plan`/`apply`/`probe`/`export`/
`recover` all need a PIN producer resolved to bytes before this plugin ever sees them --
`{ prompt = true; }` or `{ command = [...]; }}` (docs/plugins.md#device-secrets) -- and
that resolution is `session.py`'s job, not this plugin's: secret material reaches a plugin
over a file descriptor core delivers (plugins.md), never one this plugin opens itself.
`session.py` today only knows `vault-unlocked` and `touch` (`session.KNOWN`); its own
comment already names this the seam a device plugin's arrival extends, and doing that
extension is a core change with its own design questions (what requirement kind names a
PIN producer, whether `command` runs in core or here, how its stdout becomes a session
secret) that deserve the same deliberate pass Phase B's decision got, not a guess bolted on
underneath this plugin. See `.claude/handoff.md`.
"""

from typing import Any

from .constants import APPLETS, PIN_CONSTRAINTS


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do -- the answer core can trust without running anything.

    `plan` and `apply` both need `vault-unlocked` (a device secret is vault-resident,
    ADR-0057) and, once producer resolution exists, whatever requirement kind names one.
    `proof` needs nothing extra: it costs a retry decrement rather than a touch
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
            "plan": ["vault-unlocked"],
            "apply": ["vault-unlocked"],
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


VERBS = {
    "describe": describe,
    "proof": proof,
}
