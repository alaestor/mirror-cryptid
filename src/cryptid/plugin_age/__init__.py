"""The age credential plugin: a bare X25519 or post-quantum hybrid keypair.

Scope is narrow the way `plugin_pgp`'s is, and for the same reason: this segment mints
an `offline`, `encryption`-purpose recipient/identity pair and nothing else. A
`hardware`-exposure age credential needs `age-plugin-yubikey` and arrives with
plan/09-hardware-credentials; refusing it here loudly is better than half-implementing it.

Written concretely, with no abstraction shared with `plugin_pgp`, on the same instruction
that governed that plugin: `docs/plugins.md`'s YAGNI warning puts contract extraction at
the third plugin (SSH, plan/06-ssh-and-the-plugin-contract), not the second. The duplication
between the two is the evidence that segment is meant to argue from.

Two things are reused from core rather than reimplemented, and neither is a plugin ABI:
`home` and `generations` are the layout and versioning core owns on every plugin's behalf
(state.md), and `selftest` is the toolchain gate ADR-0018 puts in front of generative work.

`proof` for a lone credential is a self round trip (docs/artifact-model.md#proof): encrypt
freshly drawn random bytes to the credential's own recipient, decrypt them with its own
identity, and compare. That is meaningful -- it proves the minted material actually works,
which `verify`'s structural check cannot -- and it is what `apply` gates its own commit on
(ADR-0044), inside the same `generations.stage()` window the mint itself runs in. The
payload never touches a file: it is drawn in this process's memory and reaches `age`
through a pipe (docs/plugins.md#where-the-plaintext-goes).

A group's *joint* proof is the same idea widened: encrypt once to the merged
`recipients.txt`, decrypt with every member's own identity, and compare each result
(plan/05-age-and-joint-operations/05-materialization-and-the-cascade.md). A group that
selects the `mutually-encryptable` recipe (ADR-0048, retiring ADR-0046's
`policy.mutually-encryptable` flag for this plugin) gates its own `apply` on this proof,
the same way a lone credential's mint gates on its self round trip (ADR-0044, one
vocabulary for both now) -- asking the tool rather than re-implementing its stanza-label
rules.
Materializing a group is otherwise never generative: it only reads members' public
recipients, and a rebuild producing byte-identical `recipients.txt` commits no new
generation (ADR-0045).

## The files this plugin owns

Inside its `<class>/age/<name>/<generation>/` box, fixed and documented rather than
computed:

- `identity.txt`  — the secret key, Bech32 text, `secret` class, vault-resident
- `recipient.txt` — the public key, Bech32 text, `public` class

The algorithm is intrinsic to the keypair and legible from the recipient's own prefix
(`age1…` is `x25519`, `age1pq1…` is `mlkem768x25519`), so `probe` reads it off a public
file with the vault shut, unlike `pgp` which has to ask `sq` to read prose out of a
certificate. `selftest`'s `age.keygen-postquantum` check is what makes that prefix
load-bearing rather than incidental: a release that changes it fails there instead of here.

No `expect`, anywhere: `age` and `age-keygen` take every input as a flag, a path, or a
pipe, and have no interactive menus. Every invocation is built once, by the function
`apply` runs and `plan` prints, so the two can never say different words (ADR-0031).

## Layout

Split along the seams a symbol outline already showed (see
`plan/06-ssh-and-the-plugin-contract/01-split-the-plugin-files.md`): `constants` and
`errors` first, `tool` (running `age`/`age-keygen`) beneath everything, `scope`/`mint`
each their own concern, `roundtrip` the proof mechanics both a lone credential and a group
rest on, `group` the group-specific verbs, `verbs` the actual dispatch table, `cli` the
stdio loop. Every cross-module call goes through the module itself (`tool.run(...)`, never
`from .tool import run`), so a test that patches e.g. `plugin_age.tool.run` reaches every
call site regardless of which module makes it — the same guarantee a single file gave for
free.
"""

from .cli import main as main
