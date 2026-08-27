"""What this plugin will provision, where its artifacts live, and the checks that refuse
before anything reaches hardware."""

from typing import Any

from ..home import Home
from .constants import APPLETS, PIN_CONSTRAINTS
from .errors import Refused


def check_applet(applet: str) -> dict[str, tuple[Any, str]]:
    """Refuse an applet this plugin was never taught a constraint for.

    The schema's `provision.<applet>` is freeform by design (ADR-0056) -- cryptid invents
    no vocabulary for touch policy or retry counters -- but the PIN-like values themselves
    are this plugin's own to know the shape of, and a name outside `PIN_CONSTRAINTS` is not
    something to guess a shape for.
    """
    if applet not in APPLETS:
        known = ", ".join(APPLETS)
        raise Refused(
            f"'{applet}' is not an applet this plugin provisions; it knows {known}"
        )

    return PIN_CONSTRAINTS[applet]


def check_pin_name(applet: str, name: str) -> tuple[Any, str]:
    """The format constraint one `pins.<name>` entry publishes, or a refusal."""
    constraints = check_applet(applet)

    if name not in constraints:
        known = ", ".join(constraints)
        raise Refused(
            f"'{applet}' has no PIN-like value named '{name}'; it knows {known}"
        )

    return constraints[name]


def device_secret_artifact(home: Home, device: str, applet: str):
    """Where one applet's device secret lives (docs/plugins.md#device-secrets): scoped per
    applet, never per token, so provisioning one applet never touches another's box."""
    return home.artifact("secret", "yubikey", f"{device}/{applet}")


def materialization_artifact(home: Home, device: str):
    """Where the derived, per-token merged file lives (ADR-0058). Named by the device
    alone, distinct from any `<device>/<applet>` box a device secret occupies."""
    return home.artifact("secret", "yubikey", device)
