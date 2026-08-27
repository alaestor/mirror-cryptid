"""The YubiKey device plugin: applet provisioning, PINs, and the per-device secrets file.

**This package is partial, not a finished plugin.** Every verb answers for both target
kinds this plugin owns, including both cases ADR-0056 names for `plan`/`apply` (a reset
and a rotation, see `verbs.py`'s `_is_rotation`). What is still not real: `proof` for a
device secret, honestly `failed` rather than guessed at -- verified against the full
pinned `oct`/`ykman` CLI trees, neither exposes a PIN check that does not also change or
spend something on the token, so there is no non-mutating operation to build `proof` from
without deciding new hardware behaviour (see `verbs.py`'s `proof`). `resolve_identifier`'s
`oct list` card lookup (`provision.py`) is built against the pinned CLI's own documented
shape but still unverified against a live card, since none has been available to test
against. See `verbs.py`'s module docstring.

Owns the *device* lifecycle only: PIN/PUK/management-key policy, retry counters, transport
configuration, applet provisioning and reset. It has no business knowing what age or PGP
is, and it must not become a hub that knows how to provision a credential onto the device
it administers (docs/plugins.md's explicit warning) -- a credential plugin declares what it
needs from a device (`device = "yubikey-primary"`, an applet, an admin PIN); this plugin
never reaches the other way.

## What this plugin owns

Two kinds of target, both derived rather than declared (docs/plugins.md#device-secrets):

- A **device secret** -- one per provisioned applet (ADR-0057), inside its
  `private/yubikey/<device>/<applet>/<generation>/` box: `secrets.env`, `KEY=value` for
  every PIN-like value that applet's `provision.<applet>.pins` names.
- The **per-device materialization** -- the operator-facing merged file (ADR-0058), inside
  `private/yubikey/<device>/<generation>/`: `<device>.env`, the current generation of every
  provisioned applet's device secret, namespaced by applet so two applets never collide on
  a PIN name.

Provisioning is a wipe; rotation is the one in-place exception (ADR-0056) -- `verbs.py`'s
`_is_rotation` is where the two are told apart, and `provision.py` builds each one's
command sequence separately.

## The Yubico/generic boundary (docs/tooling.md)

`oct` administers any conformant OpenPGP card and is preferred wherever an applet is
standard rather than Yubico-specific. `ykman` is reserved for what is Yubico-only: retry
counters, `config usb`/`config nfc`, PIV/FIDO reset, serial enumeration, attestation. PIV
itself is Yubico's own applet, so it is `ykman`-only regardless of operation.

## Layout

Mirrors `plugin_pgp`'s split: `constants` and `errors` first, `tool` (running `ykman` and
`oct`) beneath everything, `scope` this plugin's own concern, `verbs` the dispatch table,
`cli` the stdio loop. Every cross-module call goes through the module itself
(`tool.ykman(...)`, never `from .tool import ykman`), so a test that patches
`plugin_yubikey.tool.ykman`/`.oct`/`.run` reaches every call site regardless of which
module makes it.
"""

from .cli import main

__all__ = ["main"]
