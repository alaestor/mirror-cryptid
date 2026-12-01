"""Which declared credentials a destructive step would take with it."""

from . import ordering
from .home import Home
from .manifest import Manifest, Target


def by(target: Target, manifest: Manifest, home: Home) -> tuple[str, ...]:
    """The credentials landed onto this target's device *and* its applet, each named
    with its `config.slot` where the landing declares one (this module's own docstring).

    Only the selected applet is endangered; other applets on the same token survive.
    """
    if target.kind != "deviceSecrets":
        return ()
    scope = ordering.physical_key(target, manifest, home)
    if scope is None:
        return ()

    endangered = []

    for name, entry in sorted(
        manifest.data.get("landings", {}).items(),
        key=lambda pair: pair[1]["credential"],
    ):
        if ordering.physical_key(manifest.resolve(name), manifest, home) != scope:
            continue

        slot = entry.get("config", {}).get("slot")
        name = entry["credential"]
        endangered.append(f"{name} (slot {slot})" if slot else name)

    return tuple(endangered)
