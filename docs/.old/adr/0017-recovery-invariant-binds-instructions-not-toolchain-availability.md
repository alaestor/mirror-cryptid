# The recovery-without-Nix invariant binds `RECOVERY.md`'s instructions, not the app's own toolchain availability

Cryptid is packaged and shipped as a Nix flake, names its dependencies as explicit Nix
inputs, and requires no Nix evaluation to run once built. The "recovery must never
require Nix" invariant does not extend that into a promise that `sq`, `oct`, or
`cryptsetup` remain reachable without Nix five years from now; it constrains
`RECOVERY.md`'s content to plain shell invoking tools by their ordinary names, so the
procedure makes sense in whatever environment eventually has those tools on `$PATH`.
Whether that environment has them without Nix, by bundling pinned binaries onto a
recoverable medium or some other means, is the cryptid-*host*'s deployment policy, not
this repo's concern. **Considered:** having cryptid itself vendor or bundle its
dependency binaries so the app can make the stronger guarantee directly. Rejected —
that reintroduces exactly the app/protocol/host conflation the legacy system suffered
from (where "cryptid" meant three different things depending on context), duplicates
work the host is already positioned to do, and assumes a single "five years from now"
target environment that is actually host-specific.
