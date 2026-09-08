"""Which declared credentials a destructive step would take with it."""

from .home import Home
from .manifest import Manifest, Target
from .plugins import PluginError, applet


def by(target: Target, manifest: Manifest, home: Home) -> tuple[str, ...]:
    """The credentials landed onto this target's device *and* its applet, each named
    with its `config.slot` where the landing declares one (this module's own docstring).

    Empty is the ordinary answer today and is not a failure: no credential plugin lands on
    hardware yet, so nothing publishes a `landing` and no reset endangers anything. It
    stays correct rather than becoming wrong when they do.
    """
    device = target.attributes.get("device")
    landing = target.attributes.get("applet")

    if not device or not landing:
        return ()

    endangered = []

    for entry in sorted(
        manifest.data.get("landings", {}).values(),
        key=lambda entry: entry["credential"],
    ):
        if entry.get("device") != device:
            continue

        try:
            where = applet(entry["type"], home)
        except (PluginError, KeyError):
            # A credential whose plugin cannot be asked is not a reason to abandon the
            continue

        if where != landing:
            continue

        slot = entry.get("config", {}).get("slot")
        name = entry["credential"]
        endangered.append(f"{name} (slot {slot})" if slot else name)

    return tuple(endangered)
