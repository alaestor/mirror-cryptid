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

    physical = scope[:2]
    endangered = []

    for name, entry in sorted(
        manifest.data.get("landings", {}).items(),
        key=lambda pair: pair[1]["credential"],
    ):
        landing_target = manifest.resolve(name)
        landing_scope = ordering.physical_key(landing_target, manifest, home)
        if landing_scope == scope:
            unknown_applet = False
        elif (
            landing_scope is None
            and (device := entry.get("device"))
            and ordering.physical_device(device, manifest) == physical
        ):
            unknown_applet = True
        else:
            continue

        slot = entry.get("config", {}).get("slot")
        credential = entry["credential"]
        details = [
            part
            for part in (
                f"slot {slot}" if slot else "",
                "applet unknown" if unknown_applet else "",
            )
            if part
        ]
        endangered.append(
            f"{credential} ({', '.join(details)})" if details else credential
        )

    return tuple(endangered)
