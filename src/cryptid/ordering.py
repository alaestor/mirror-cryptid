"""Scheduling a resolved target list by (device, applet), so a multi-target invocation
never breaks its own PIN cache (ADR-0068).

`age-plugin-yubikey`'s `--pin-policy once` cache is cleared by using a different applet on
the same physical token, because switching applets closes the PIV session. An invocation
that interleaves, say, an `age` landing and a `pgp` landing on the same token would
re-prompt mid-run through no plugin's fault — `requires:` is a manifest of totals, and no
plugin can see what else is in the invocation. Grouping every target on one applet together
before moving to the next closes that gap without a new declaration: a `deviceSecrets`
target already names its `device`/`applet` directly, and a `landings` target names its
`device` and resolves its applet the same way `endangered.py` does, through the credential
plugin's own `describe`.

This is scheduling, never policy: it changes only the order a resolved target list is
acted on in, never which targets are in it or what they do. It is a stable partition —
every distinct (device, applet) key, plus every unkeyed target treated as a group of one,
keeps the relative order its *first* occurrence established; only a later occurrence of an
already-seen key is pulled forward to sit beside that first one. An invocation that never
touches hardware has every target as its own one-element group, so nothing in it is
reordered at all. One with only a single target per applet is likewise untouched. Reordering
happens only once a key repeats — and only a repeat's own later members move, never an
unrelated target's *relative* order against any other key.

What this module does not do: cache a PIN across a genuine applet switch that ordering
cannot avoid (a target that spans applets on the same token by its own declaration). That
is `session.py`'s Session-wide secrets dict, already resolved once for the whole
invocation regardless of order (see its docstring) — this module only ever protects the
*device's own* internal session state, which core cannot see or hold onto from the outside.
"""

from .home import Home
from .manifest import Target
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
            landing = applet(target.type, home)
        except (PluginError, KeyError):
            landing = None
    else:
        return None

    if not device or not landing:
        return None

    return (device, landing)


def by_applet(targets: tuple[Target, ...], home: Home) -> tuple[Target, ...]:
    """`targets`, grouped so every target sharing one (device, applet) is contiguous.

    Stable: a group forms at the position its first member already held, and everything
    without a (device, applet) key — the ordinary case today, since no plugin lands on
    hardware yet — keeps its own original position, one-element group of its own.
    """
    order: list[object] = []
    buckets: dict[object, list[Target]] = {}

    for target in targets:
        scoped = key(target, home)
        bucket = scoped if scoped is not None else id(target)

        if bucket not in buckets:
            buckets[bucket] = []
            order.append(bucket)

        buckets[bucket].append(target)

    return tuple(target for bucket in order for target in buckets[bucket])
