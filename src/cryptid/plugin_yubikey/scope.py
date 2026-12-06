"""What this plugin will provision, where its artifacts live, and the checks that refuse
before anything reaches hardware."""

from pathlib import Path

from ..home import Home
from .constants import APPLETS, PIN_CONSTRAINTS, PinConstraint
from .errors import Refused


def check_applet(applet: str) -> dict[str, PinConstraint]:
    """Refuse an applet this plugin was never taught a constraint for."""
    if applet not in APPLETS:
        known = ", ".join(APPLETS)
        raise Refused(
            f"'{applet}' is not an applet this plugin provisions; it knows {known}"
        )

    return PIN_CONSTRAINTS[applet]


def check_pin_name(applet: str, name: str) -> PinConstraint:
    """The format constraint one `pins.<name>` entry publishes, or a refusal."""
    constraints = check_applet(applet)

    if name not in constraints:
        known = ", ".join(constraints)
        raise Refused(
            f"'{applet}' has no PIN-like value named '{name}'; it knows {known}"
        )

    return constraints[name]


def device_secret_artifact(home: Home, device: str, applet: str) -> Path:
    """Where one applet's device secret lives, scoped per device and applet."""
    return home.artifact("secret", "yubikey", f"{device}/{applet}")


def materialization_artifact(home: Home, device: str) -> Path:
    """Where the derived, per-token merged file lives, named by the device."""
    return home.artifact("secret", "yubikey", device)
