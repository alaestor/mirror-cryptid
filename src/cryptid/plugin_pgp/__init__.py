"""The PGP credential plugin: a certify-only primary, and its revocation certificate.

Scope is narrow on purpose. This mints an `offline`, `certification`-purpose primary key
and nothing else — no signing subkey, no card binding, no host material. Those need
hardware and arrive with a later segment, and refusing them here loudly is better than
half-implementing them.

Written concretely, with no abstraction, because that is plugins.md's explicit
instruction: the contract between core and a plugin gets *extracted* at the third plugin,
where SSH fights the shape, not invented at the first. Everything here that looks like it
wants to be a helper for some future plugin is deliberately left as PGP's own business.

Two things are reused from core rather than reimplemented, and neither is a plugin ABI:
`home` and `generations` are the layout and versioning core owns on every plugin's behalf
(state.md), and `selftest` is the toolchain gate ADR-0018 puts in front of generative work.

`proof` answers `not-applicable` for every target this plugin is ever handed (ADR-0043),
and the reason is scope rather than PGP. PGP's joint operation is a primary certifying its
subkeys, and each subkey performing the purpose it was declared for; a lone certify-only
primary has no such pairing to check, and a group here is a merge of certificates rather
than a pairing either. Proving one node against throwaway material would only be asking
whether `sq` works, which is `selftest`'s question. The capability lands with card subkeys
(ADR-0030); until then the plugin says so in the answer rather than declining to ship the
verb.

## The files this plugin owns

Inside its `<class>/pgp/<name>/<generation>/` box, fixed and documented rather than
computed:

- `key.pgp`     — the transferable secret key, `secret` class, vault-resident
- `cert.pgp`    — the certificate, `public` class
- `revocation.pgp` — the pre-generated revocation certificate, `public` class

The revocation certificate being public is deliberate: it is useless to an attacker, who
can only use it to turn the key off, and priceless if the vault is ever destroyed. One
credential therefore produces artifacts on *both* sides of the vault boundary, which is the
concrete test that the class/type placement rules work in both directions.

No `expect`, anywhere. Sequoia takes every input on the command line and has no interactive
menus; if this plugin ever reaches for a pseudo-terminal, the operation is being done the
wrong way. Every `sq` invocation points at an explicit, ephemeral home (tooling.md).

## Layout

Split along the seams a symbol outline already showed (see
`plan/06-ssh-and-the-plugin-contract/01-split-the-plugin-files.md`): `constants` and
`errors` first, `tool` (running `sq`) beneath everything, `scope`/`mint`/`group` each
their own concern, `verbs` the actual dispatch table, `cli` the stdio loop. Every
cross-module call goes through the module itself (`tool.sq(...)`, never
`from .tool import sq`), so a test that patches e.g. `plugin_pgp.tool.sq` reaches every
call site regardless of which module makes it — the same guarantee a single file gave for
free.
"""

from .. import selftest  # noqa: F401  (re-exported: `plugin_pgp.selftest` for patch.object)
from .cli import main
from .constants import (
    ALGORITHMS,
    CERT,
    CIPHER_SUITES,
    EXPIRES,
    EXPOSURE,
    FIELDS,
    FINGERPRINT,
    KEY,
    OPERATIONS,
    PRINTED_HOME,
    PURPOSE,
    REVOCATION,
    USERID,
    WARNING_WINDOW,
)
from .errors import Refused
from .group import (
    group_apply,
    group_box,
    group_certificates,
    group_plan,
    group_probe,
    group_recover,
    merge,
    merge_commands,
)
from .mint import mint, mint_commands, prospective
from .scope import check_scope, gate, inspect, public_artifact, secret_artifact
from .tool import invocation, run, sq
from .verbs import (
    VERBS,
    algorithm_agrees,
    apply,
    describe,
    export,
    expires,
    expiry_is_not_imminent,
    facts,
    now,
    plan,
    probe,
    proof,
    recover,
)
