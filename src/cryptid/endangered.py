"""Which declared credentials a destructive step would take with it.

`ykman piv reset` destroys every key resident in the PIV applet, and the operator agreeing
to that needs to know what it costs in the terms they declared — credential names — not in
terms of an applet they may not think of by that name. Enumerating "which credentials live
on this applet" is exactly the hub behaviour docs/plugins.md forbids the device plugin from
doing: it would mean the device plugin knowing every credential type's landing facts. So
core does it, from two edges that already exist and that neither plugin has to learn the
other's half of — `landings.<credential>/<device>.device` names the token, and the
credential plugin's own `describe` names the applet it lands on (ADR-0055,
docs/plugins.md#applet-provisioning).

Applet-scoped rather than device-wide, because the reset is: the OpenPGP subkeys on a token
whose PIV is being wiped are not endangered, and naming them would be the false alarm
ADR-0055 exists to prevent.
"""

from .home import Home
from .manifest import Manifest, Target
from .plugins import PluginError, applet


def by(target: Target, manifest: Manifest, home: Home) -> tuple[str, ...]:
    """The credentials landed onto this target's device *and* its applet.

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
            # warning for the ones that can. The step is destructive either way, and a
            # short list beats no list.
            continue

        if where == landing:
            endangered.append(entry["credential"])

    return tuple(endangered)
