---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: done
blocked-by:
  - "[[plan/02-walking-skeleton/02-selftest]]"
  - "[[plan/02-walking-skeleton/07-dispatcher]]"
---

The first plugin, and the first credential that actually exists. Scope is narrow on
purpose: a certify-only PGP primary at `offline` exposure, plus its pre-generated
revocation certificate. No card subkeys, no host subkeys — those need hardware and a
second segment.

> [!IMPORTANT]
> **Implement this concretely, with no abstraction. Let it be ugly.** That is
> [plugins.md](../../docs/plugins.md#yagni-warning-up-front)'s explicit instruction and it
> is the single easiest thing on this plan to get wrong. Writing a general plugin ABI for
> three plugins you already understand is how this project dies. The contract gets
> extracted at the *third* plugin, where SSH fights the shape — not here.

Verbs: `describe`, `plan`, `apply`, `probe`, `export`. `probe` is non-negotiable — it is
what makes the record a cache rather than an authority, and `verify` is built on it.
`proof` is **not implemented**, because a lone certify-only primary has no pairing to
check — not because PGP has nothing to prove. PGP's joint operation is the primary
certifying its subkeys, and it lands with the card subkeys of the hardware segment
([ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)).
Absence of the capability is how core knows it doesn't apply; there is no opt-out flag.

Tooling is `sq`, and every invocation points at an **explicit, ephemeral** home. No
operation may depend on a tool's implicit default. The danger isn't the live ISO, where
tool state vanishes at reboot anyway — it's code that quietly comes to depend on that
state during a single session. See
[tooling.md](../../docs/tooling.md#explicit-tool-homes).

**All `expect` usage should disappear.** Sequoia's design is the opposite of GnuPG's:
every input explicit on the command line, no hidden defaults, no interactive menus. If
this plugin reaches for `expect`, the operation is being done the wrong way.

The revocation certificate is deliberately `public` — useless to an attacker, priceless
if the vault is destroyed. It is the concrete test that the class/type placement rules
from [[plan/02-walking-skeleton/04-app-home-and-generations]] work in both directions,
since this one credential produces artifacts on both sides of the vault boundary.

# Tasks
- [x] `describe`: capabilities, supported purposes, schema attributes understood
- [x] `pgp` schema module: `identity`, native `expiry`, layered on the shared base
- [x] `apply`: mint a certify-only primary into the vault via `sq`, explicit ephemeral home
- [x] Pre-generated revocation certificate written `public`
- [x] `probe`: report observed reality off the filesystem and the certificate
- [x] `export`: emit the public certificate
- [x] Wire [ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md)'s
      gate — generative `apply` refuses without a passing `selftest`
- [x] No `expect`, anywhere
