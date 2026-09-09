---
tags:
  - type/plan/task
  - scope/ssh
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]"
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/02-research-the-ssh-ecosystem]]"
---

Write the third plugin, concretely, and record where it fights the shape the first two
settled into. [[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]] owns the
decisions; this task owns the evidence they are made from. `docs/plugins.md`'s YAGNI
warning names the order — implement PGP, implement age, implement SSH, *then* extract the
contract where the third one fights — and this is the third one.

> [!CAUTION]
> **Extract nothing.** Not a shared library, not a base class, not a helper module. Two of
> `plugin_ssh`'s files are byte-identical to `plugin_age`'s modulo the plugin's own name,
> and that is the finding, not a chore. Collapsing it here would answer 04's ADR in code
> before anyone decided.

Scope, deliberately: an `offline`, `authentication`-purpose keypair, `ed25519` or
`ecdsa-p256`, and an `authorized_keys` group. No `-sk` (hardware, and
[[plan/00-archive/09-hardware-credentials]] owns it), and no certificates. Leaving certificates out is
itself a finding, recorded below — though not the finding an earlier draft claimed, since
[ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md) does not ask
SSH to revoke anything.

# What was built

- `src/cryptid/plugin_ssh/` — the same module split `plugin_pgp/` and `plugin_age/` carry,
  with `sign.py` where age has `roundtrip.py`.
- `modules/plugins/ssh.nix` and `modules/plugins/_schema/ssh.nix`, composed into
  `official-plugins` so the `type` enum admits `"ssh"` (ADR-0022).
- `ssh.keygen`, `ssh.pubkey-derive`, and `ssh.sign-verify` in `selftest.py`, gating this
  plugin's generative work (ADR-0018).
- `tests/test_plugin_ssh.py`, 61 tests against the real `ssh-keygen`, plus two refused
  schema fixtures. `nix flake check` passes: 342 unit tests, 15 selftest checks.

# Where it fought

Each of these is a place the shape held for `pgp` and `age` and did not hold here. They are
recorded as observations with the evidence attached, not as proposals — 04 decides.

## The tool decides where the public half lands, and it is wrong

`ssh-keygen` writes `<f>` and `<f>.pub` into one directory, with no flag to separate them.
Cryptid's two halves live in two trees, so minting drops a second copy of the public key
*inside the vault* and the plugin deletes it. That `rm` is real work in the `secret` tree,
so `plan` prints it. Neither of the other plugins has a command in its sequence whose only
purpose is to undo the tool.

## `plan` prints argv; `apply` does more than argv

`ssh-keygen -y` prints the public line on stdout and has no `-o`, unlike `age-keygen -y`.
So `apply` captures and writes, while `plan` prints a command that, run literally, prints
to a terminal. [ADR-0031](../../docs/adr/0031-printed-commands-come-from-the-plugin-not-from-core.md)
guarantees the two cannot drift, and they don't — but what it guarantees is the *argv*, and
an operation is argv plus what happens to its output. The contract has no word for the
second part.

## Nobody owns an artifact's canonical bytes

The public line's comment field is free text OpenSSH ignores entirely, and `ssh-keygen`
fills it with `user@host` at generation time. This plugin overwrites it with the
credential's own name, because a group's `probe` compares the merged file byte for byte and
a comment that drifts makes a re-derivation look like a change. So the artifact is written
by the plugin from fields the tool printed, rather than being the tool's own output — a
thing `pgp` and `age` never had to decide, and the contract never says whose decision it
is.

## Proof and materialization want different things

A group's `plan`, `apply`, and `probe` read public halves only and never need the vault. Its
`proof` signs, so it needs every member's private key and therefore the open vault. This is
the first artifact whose proof has strictly stronger requirements than its own
materialization. `requires:` is declared per verb (`docs/plugins.md`), which almost covers
it — except `proof` here needs the vault for a *group* target and not for a lone
unminted one, and the manifest declares per verb, not per target.

## `not-applicable` is carrying two meanings

With the vault shut, an SSH key cannot be asked to prove itself at all. That is not
`failed` — nothing is wrong — and it is not `proved`. This plugin answers `not-applicable`
with a reason naming the closed vault, which is the only one of
[ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md)'s three
answers that fits, and it is not what the ADR meant by it: `not-applicable` there means
*there is nothing about this target to prove*, permanently, whereas this means *ask me
again with the vault open*. `plugin_age` in the same position raises instead, which is a
third behaviour and no more correct. Two plugins, two answers, and the contract sanctions
neither.

## A group is not always a joint operation

`authorized_keys` is a disjunction of grants: each line lets one key in on its own, and no
operation involves two members at once. So:

- `policy.mutually-encryptable` cannot be asked of this plugin. Not false — unanswerable.
  The plugin's schema module refuses it at eval time
  (`tests/schema/refused/ssh-group-mutually-encryptable.nix`), because quietly ignoring it
  would let a schema claim a guarantee nothing checks.
- The property that *would* be worth gating an `apply` on — every grant in this file is
  still one its member can use — has no way to be declared. `proof` answers it on demand;
  [ADR-0046](../../docs/adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md)'s
  gating shape has no room for it, because that ADR's vocabulary is joint usability.
- The group's proof is therefore every member's own proof against the line the file
  carries, run once per member. It is a real question with a real answer; it is just not
  age's shape.

## The schema has nowhere to put a grant

`authorized_keys` per-line options (`command=`, `restrict`, `from=`, `expiry-time=`) are
properties of the *grant of access*, not of the key — the same key appears in two files
with different options and is unaffected (research cluster 2). A group in cryptid's schema
is `members`, `output`, `class`, and a policy, so a group of SSH keys can only ever be
un-optioned. Most real `authorized_keys` files are not. This plugin writes bare lines and
declines to invent a place for options.

## The first artifact whose consumer is elsewhere

Everything cryptid has produced so far is read back by cryptid or by its operator. An
`authorized_keys` file exists to be installed on a host. This plugin stops at producing it,
and `recover`'s final step is an instruction to a person. Whether the third plugin drags
the export/rekey mechanism forward with it — the question 04's note already raised — the
prototype answers only negatively: nothing forced it to, and the file is useful sitting
still.

## `export` has no agreed shape

`pgp` returns a certificate, `age` returns `recipient`, this returns `line` *and* `path`,
because what an operator wants here is usually text to paste rather than a path to a file
of cryptid's. Three plugins, three key names, no shared shape. The same is true of
`describe` and of `probe`'s `observed`. Only `probe`'s `facts` is a shape core actually
agreed to, and it is one field.

## A proof that needs paths, and the fd trick that saves it

`ssh-keygen -Y verify` takes its allowed-signers list and the signature as *paths* and
offers no stdin form for either. `docs/plugins.md` says a proof needing the filesystem is
usually implemented wrong; here it would be the tool's fault, not the implementation's. The
way out is the mechanism the contract already has for PIN delivery: both are written into
pipes and passed as `/dev/fd/<n>`, which `ssh-keygen` accepts. `ssh.sign-verify` in
`selftest` is where a release that changed that fails. The contract should probably say
this out loud — it is a general answer for "the tool insists on a path" — and it currently
says it only about secret material.

## Certificates, which are a capability rather than a missing verb

An earlier draft of this section claimed the plugin was missing a revocation artifact and
that ADR-0008 was the reason. Both halves are wrong, and the correction is worth keeping
because it is easy to make twice.

ADR-0008 is about the operator using a break-glass SSH key to log into a host and revoke or
rotate the *resident* key. Independent revocability is a property of that key existing, not
an operation performed on it — nothing in the ADR asks SSH to revoke anything. And SSH has
no revocation concept to implement: revoking an SSH credential is deleting its line from an
`authorized_keys` file and redeploying, which is a membership change cryptid already
re-derives (ADR-0045) and a host-config act besides. Revocation as a first-class artifact
belongs to PGP, whose revocation certificates are a real thing with a real lifecycle; it is
neither core's concern nor this plugin's.

What is genuinely absent is *certificates*, and they are a new capability rather than the
repair of a gap. Hosts trusting one CA up front buys revocation by KRL serial and expiry by
short validity, but a CA is a credential that signs other credentials, and a certificate is
a second artifact with its own lifecycle, its own expiry, and a `certifiedBy`-shaped
reference to the CA. Unscoped, wanted by nobody yet, and named here only so its absence is
a decision.

## One finding about the split, not about SSH

`plugin_ssh/sign.py` exports a function named `sign`. Re-exporting it from `__init__.py`
for back-compat rebinds `plugin_ssh.sign` from the module to the function, which breaks
nothing at run time and breaks every test that patches `plugin_ssh.sign.round_trip`. The
module-attribute convention [[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]
established and the re-export-everything convention collide exactly where a module and one
of its functions share a name. Here the convention won and the function is not re-exported.

# What held

Worth recording, because a grilling that only hears about friction will over-correct.

- **The verb set.** Seven verbs, no gaps, nothing this credential type wanted that the set
  could not express.
- **JSON on stdio.** Never strained (ADR-0021).
- **The box.** `<class>/ssh/<name>/<generation>/`, two files, staged and committed
  together, proof inside the staging window. `generations` and `home` needed no change.
- **`selftest`'s prefix gate.** Three `ssh.` checks, no new mechanism (ADR-0018).
- **`recover`.** The strongest of the three plugins': `ssh-keygen` is everywhere, `-y`
  re-derives the public half from the private one, and `ssh -i` needs no import step.
  ADR-0017's "instructions, not toolchain availability" framing survives its best test.

# The duplication, measured

For the shared-library question 04 owes an ADR on:

- `cli.py` and `errors.py` are **byte-identical** between `plugin_age` and `plugin_ssh`
  once the plugin's own name is substituted.
- `tool.run` differs by one optional parameter (`pass_fds`).
- `scope.check_scope`, `mint.prospective`, and the `plan`/`apply`/`probe` skeletons are
  structurally parallel and textually different throughout — same shape, different words.
- Line counts: `plugin_pgp` 1217, `plugin_age` 1147, `plugin_ssh` 1373.

# Tasks
- [x] Write `plugin_ssh` concretely, hoisting nothing
- [x] Software-only: no `-sk`, no certificates
- [x] Selftest checks, schema module, package, and composition
- [x] Tests against the real `ssh-keygen`, and refused schema fixtures
- [x] Record where the shape fought, as evidence rather than as proposals
- [ ] *(04's, not this task's)* decide what any of it means
