"""The ssh credential plugin: an offline OpenSSH authentication keypair.

Scope is narrow the way `plugin_pgp`'s and `plugin_age`'s are, and for the same reason:
this plugin mints an `offline`, `authentication`-purpose keypair and nothing else. A
`hardware`-exposure SSH credential is `ssh-keygen -sk` against a FIDO2 token and arrives
with plan/09-hardware-credentials; refusing it here loudly is better than half-implementing
it. Certificates — a CA signing a key with principals and a validity window — are
deliberately absent too: they are a second artifact with its own lifecycle, and this plugin
exists first of all to find out what the current shape can and cannot hold. They are a
capability nobody has asked for yet rather than a gap: ADR-0008 keeps SSH so the operator
can break in and revoke a *resident* key, which asks nothing of SSH itself.

Written concretely, with no abstraction shared with either plugin before it, on the same
instruction that governed those: `docs/plugins.md`'s YAGNI warning puts contract extraction
at the *third* plugin, which is this one — and extraction is
`plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks`'s ADR to make, not
something this file should do by reflex while writing itself. What this plugin owes that
grilling is evidence, recorded in
`plan/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin.md`.

Two things are reused from core rather than reimplemented, and neither is a plugin ABI:
`home` and `generations` are the layout and versioning core owns on every plugin's behalf
(state.md), and `selftest` is the toolchain gate ADR-0018 puts in front of generative work.

## Where this credential type is not like the two before it

- **Its proof is a signature, not a round trip.** An authentication key has no encryption
  mode, so `proof` signs a fresh random challenge with the private half and verifies it
  against the public one (`ssh-keygen -Y sign` / `-Y verify`), needing no server.
- **A group is a disjunction, not a joint operation.** `authorized_keys` is a list of
  independent grants; there is no operation two members take part in together. So a
  group's proof is every member's own proof against the line the file carries, and
  `policy.mutually-encryptable` is a question this credential type cannot be asked.
- **The public half is a line, and its consumer is elsewhere.** Everything cryptid has
  produced so far is read back by cryptid or by its operator. An `authorized_keys` file
  exists to be installed on a host, and this plugin stops at producing it.

## The files this plugin owns

Inside its `<class>/ssh/<name>/<generation>/` box, fixed and documented rather than
computed:

- `key`     — the private key, `openssh-key-v1` container, `secret` class, vault-resident
- `key.pub` — the public line, `<type> <blob> <comment>`, `public` class

No passphrase on the private key: the vault is this material's confidentiality boundary
(threat-model.md), and a passphrase would be a second secret nothing manages or recovers.

No `expect`, anywhere: `ssh-keygen` takes every input as a flag, a path, or a pipe, and
prompts only for a passphrase it is never asked for. Every invocation is built once, by the
function `apply` runs and `plan` prints, so the two can never say different words
(ADR-0031).

## Layout

The same split `plugin_pgp/` and `plugin_age/` carry, one module per seam: `constants` and
`errors` first, `tool` (running `ssh-keygen`) beneath everything, `scope`/`mint` each their
own concern, `sign` the proof mechanics both a lone credential and a group rest on, `group`
the group-specific verbs, `verbs` the actual dispatch table, `cli` the stdio loop. Every
cross-module call goes through the module itself (`tool.run(...)`, never `from .tool import
run`), so a test that patches e.g. `plugin_ssh.tool.run` reaches every call site regardless
of which module makes it.
"""

from .. import selftest  # noqa: F401  (re-exported: `plugin_ssh.selftest` for patch.object)
from .cli import main
from .constants import (
    EXPOSURE,
    KEYGEN_FLAGS,
    KEY_TYPES,
    NAMESPACE,
    OPERATIONS,
    PAYLOAD_SIZE,
    PRINCIPAL,
    PRIVATE,
    PUBLIC,
    PURPOSE,
)
from .errors import Refused
from .group import (
    group_apply,
    group_box,
    group_plan,
    group_probe,
    group_proof,
    group_recover,
    member_lines,
    merged_text,
)
from .mint import mint, mint_commands, prospective
from .scope import (
    algorithm_of,
    check_scope,
    fields,
    gate,
    public_artifact,
    secret_artifact,
)

# Note what is *not* re-exported here: `sign.sign`. Every other module reaches a sibling
# by module attribute (`sign.round_trip(...)`), and re-exporting a function whose name is
# also its module's would rebind `plugin_ssh.sign` from the module to the function — which
# breaks nothing at run time, since each module already holds its own reference, and breaks
# every test that patches `plugin_ssh.sign.round_trip`. The back-compat re-export and the
# module-attribute convention collide exactly here, and the convention wins.
from .sign import allowed_signers, round_trip, round_trip_members, verify
from .tool import as_paths, run
from .verbs import (
    VERBS,
    algorithm_agrees,
    apply,
    describe,
    export,
    plan,
    probe,
    proof,
    public_line,
    recover,
)
