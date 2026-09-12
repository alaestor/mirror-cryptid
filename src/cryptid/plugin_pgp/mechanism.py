"""Which mechanism an `outputs` target names, and where its verbs live.

Every mechanism this plugin publishes is a sibling here. Nothing in this module knows what
any of them do: the shared plumbing is `outputs.py`, and each mechanism owns its own `sq`
invocations and its own idea of proof.
"""

from typing import Any

from . import certify, revoke
from .errors import Refused

MECHANISMS = {
    "pgp-certify": certify,
    "pgp-revoke": revoke,
}


def _implementation(target: dict[str, Any]):
    """The module answering for this target's mechanism.

    `Refused` rather than a `KeyError`: the schema refuses an unpublished mechanism at
    evaluation, so reaching this means a request was built from something that never went
    through it, and saying so is more use than a traceback.
    """
    mechanism = target["attributes"]["mechanism"]

    if mechanism not in MECHANISMS:
        known = ", ".join(sorted(MECHANISMS))
        raise Refused(
            f"'{target['name']}' names mechanism '{mechanism}', which this plugin does "
            f"not publish; it publishes {known}"
        )

    return MECHANISMS[mechanism]


def mechanism_plan(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).plan(request)


def mechanism_apply(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).apply(request)


def mechanism_probe(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).probe(request)


def mechanism_proof(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).proof(request)


def mechanism_export(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).export(request)


def mechanism_recover(request: dict[str, Any]) -> dict[str, Any]:
    return _implementation(request["target"]).recover(request)
