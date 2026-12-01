"""Scheduling a resolved target list by (device, applet), so a multi-target invocation."""

from .home import Home
from .manifest import Manifest, Target
from .plugins import PluginError, applet


def key(target: Target, home: Home) -> tuple[str, str] | None:
    """The (device, applet) pair a target's own execution is scoped to, or `None` when it
    is not scoped to hardware at all and has nothing to be ordered around.
    """
    attributes = target.attributes

    if target.kind == "deviceSecrets":
        device, landing = attributes.get("device"), attributes.get("applet")
    elif target.kind == "landings":
        device = attributes.get("device")
        try:
            landing = applet(target.type, home, attributes.get("recipe"))
        except (PluginError, KeyError):
            landing = None
    else:
        return None

    if not device or not landing:
        return None

    return (device, landing)


def physical_device(device: str, manifest: Manifest) -> tuple[str, str]:
    """The physical token, or the declared device if no serial is known."""
    serial = manifest.data.get("devices", {}).get(device, {}).get("serial")
    if serial is None:
        return ("device", device)
    serial = str(serial)
    if serial.isascii() and serial.isdigit():
        serial = serial.lstrip("0") or "0"
    return ("serial", serial)


def physical_key(
    target: Target, manifest: Manifest, home: Home
) -> tuple[str, str, str] | None:
    scoped = key(target, home)
    if scoped is None:
        return None
    device, applet = scoped
    return (*physical_device(device, manifest), applet)


def by_applet(
    targets: tuple[Target, ...], manifest: Manifest, home: Home
) -> tuple[Target, ...]:
    """`targets`, grouped so every target sharing a physical token applet is contiguous.

    Stable: a group forms at the position its first member already held, and everything
    without a (device, applet) key keeps its own original position, one-element group
    of its own. The caller must restore dependency order after grouping.
    """
    order: list[object] = []
    buckets: dict[object, list[Target]] = {}

    for target in targets:
        scoped = physical_key(target, manifest, home)
        bucket = scoped if scoped is not None else id(target)

        if bucket not in buckets:
            buckets[bucket] = []
            order.append(bucket)

        buckets[bucket].append(target)

    return tuple(target for bucket in order for target in buckets[bucket])
