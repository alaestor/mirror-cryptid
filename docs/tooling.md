# Tooling

## Surface

**Owns:** tool selection and rationale, version pinning, the self-test requirement, Nix's
role, the recovery-without-Nix constraint, what simulated hardware may and may not prove,
and which operations require a YubiKey specifically.

**Defers:** everything conceptual → the other docs. This is the layer where reality
intrudes.

---

## INVARIANT: recovery instructions must never require Nix

The backup strategy is "bundle the data with a plain-language procedure for using it."
That implies a hard floor:

> If the only way to decrypt data in five years is to evaluate a flake pinned to a dead
> nixpkgs, the recovery story has failed.

This binds `RECOVERY.md`'s *content*, not cryptid's own packaging. Cryptid is a Nix
package, full stop — it names its dependencies as explicit Nix inputs, and using it never
requires evaluating a Nix package yourself (build once, run many times, same as any other
software). What the invariant rules out is `RECOVERY.md` describing the procedure in
terms of cryptid at all: no "run the dispatcher," no "re-evaluate this flake," nothing
that only makes sense inside cryptid's own machinery. Instead:

- `RECOVERY.md` lives in the plaintext portion and spells out the manual procedure in
  plain shell invoking tools by their ordinary names: how to open the container, where
  the key material is, which commands decrypt and sign. It is prose, in the clear,
  always readable, and **generated from the rule definitions** rather than
  hand-maintained, so it cannot drift. See [principles.md](principles.md).
- Whether the tools those commands name (`sq`, `cryptsetup`, `age`, ...) are themselves
  reachable without Nix five years from now is a **deployment concern, not an app
  concern**. The legacy system blurred "cryptid" across three things at once — a
  protocol, a set of scripts, and a bootable host — and this exact question is where
  that blur used to bite hardest. Making the toolchain physically available at recovery
  time (bundling pinned binaries onto a recoverable medium, or whatever else a given
  deployment chooses) is the cryptid-*host*'s policy to set, not something this repo
  designs or guarantees. See [ADR-0017](adr/0017-recovery-invariant-binds-instructions-not-toolchain-availability.md).
- **Everything else in these docs is an optimization on top of this floor.** If a design
  choice conflicts with it, the design choice loses.

## Nix's role

Nix is the **compiler and validator**, not the runtime.

What Nix does:
- Validate the schema at evaluation time — unknown plugins, policy violations,
  misclassified artifacts, dependency cycles. Catching these before touching hardware is
  most of the value.
- Evaluate the app home's schema into the **frozen manifest** (JSON) core reads, on
  every invocation rather than once at build time
  ([ADR-0029](adr/0029-the-schema-is-evaluated-at-runtime-not-frozen-into-the-build.md)):
  what a build settles is the composed plugin set, not the operator's declarations. Nix is
  therefore a runtime dependency, and `nix-instantiate` is pinned like any other tool.
- Pin the exact tool versions tested. The resulting build wraps cryptid's `$PATH` with those exact store
  paths, so cryptid's own code performs ordinary `$PATH` lookups by name rather than
  hardcoding store paths itself — pinning lives in how the build composes `$PATH`, not in
  cryptid's logic.
- Build the dispatcher and the plugin executables.

What Nix does **not** do:
- Generate a script per credential × operation. That is combinatorial explosion producing
  near-identical shell, and it is what makes the legacy catalog hard to extend. One
  executable per plugin *rule*, parameterized by the manifest, not per credential.
- Touch secret material. **Nothing generative ever enters the Nix store.**
- Hold state. See [state.md](state.md).

So `cryptid apply alice/laptop` resolves as: the dispatcher evaluates the schema into the
manifest, looks the name up, finds `type = age`, and execs the age plugin with the
credential's attributes as JSON. The verb is cryptid's own (`plan`, `apply`, `verify`), not
the plugin's — there is no `cryptid age rotate` layer above `plan`/`apply`, because a
workflow layer is exactly what plugins.md declines to build. Plugins number in the dozens,
not the hundreds.

### Plugin distribution

A plugin is a Nix package, not a registration in this flake. `cryptid.official-plugins`
and `cryptid.thirdparty-plugins` (both `listOf package`, defaulting to `[
cryptid-plugin-pgp ]` and `[ ]` respectively) are where a build composes its plugin set;
the split is purely ergonomic — it lets a downstream add without clobbering the
defaults — and both lists meet in exactly one `++`, never told apart after it.

A plugin package's output carries both halves a plugin contributes: the executable in
`bin/`, found by an ordinary `$PATH` lookup as `cryptid-plugin-<name>`
([ADR-0021](adr/0021-plugin-wire-format-is-json-on-stdio.md)), and its schema module at
`share/cryptid/<name>/plugin.nix`, which the generated evaluator references by path the
same way it always has — only the path's origin changed. `<name>` has exactly one
source, the package's own `pname`, shaped `cryptid-plugin-<name>`; nothing else names a
plugin, so the enum entry and the executable's name cannot disagree.
`mkCryptidPlugin` is the builder every plugin — first-party or third-party — is expected
to use, and it is what makes a malformed output (a missing or duplicate schema module)
impossible for anyone using it, rather than a convention to get right by hand. A
collision between two distinct plugin packages claiming the same name is caught at
evaluation time instead, since `pname` is known without building anything. See
[ADR-0041](adr/0041-a-plugin-is-a-package-carrying-both-halves.md).

This is why `docs/plugins.md`'s "the plugin set composes the `type` enum" claim needed no
change here: distribution is how that composed set is *assembled*, not what it means.

### Store visibility

The manifest is evaluated from a schema in the app home and the evaluator itself lands in
`/nix/store`, which is world-readable. For this project
that is largely moot: the ISO is read-only, the protocol is public, and only public
material (fingerprints, public keys, structure) is in the manifest. Worth stating
explicitly so it stays a deliberate choice: **the manifest is public by design, so
nothing sensitive goes in it.**

## Tool selection

### Replacing GnuPG

GnuPG's interactive `--card-edit` and `--edit-key` menus are the entire reason the legacy
scripts carry `expect` wrappers, a hand-rolled Tcl helper library, and subkey-counting
heuristics. That is fragile and unpleasant to maintain.

| Tool | Role | Replaces |
|---|---|---|
| `sq` (Sequoia) | Key generation, signing, encryption, certificate management | `gpg` |
| `oct` (openpgp-card-tools) | OpenPGP smartcard management | `gpg --card-edit` |
| `sqop` | Stateless OpenPGP, deterministic pipeline CLI | pipeline usage |

Sequoia's design is explicitly the opposite of GnuPG's: every input explicit on the
command line, no hidden defaults, no implicit keyring lookups, no interactive menus.
`oct` accepts every PIN via file or file descriptor and offers JSON output.

**All `expect` usage should disappear.** If a plugin still reaches for `expect`, that is
a signal the operation is being done the wrong way — but it's the plugin's own call how
it drives its underlying tool, same as it's the plugin's own call how it satisfies its
`requires:` block. Core has no opinion on a plugin's internal implementation, only on
whether the operation succeeds and what it declares it needs. `ykman` (device
administration) bears this out in practice: the legacy scripts already automate
everything except the physical touch, which is the one thing that genuinely cannot be
scripted around.

Other tools remain: `cryptsetup` (or `age`) for the vault, `age`/`age-plugin-yubikey`,
`ssh-keygen`, `ykman` for device administration, `paperkey`, `qrencode`. The LUKS backend
also pins `mkfs.ext4`, `mount`, and `umount`: a container with no filesystem in it and no
way to attach that filesystem is not a vault, so they are part of the backend's toolchain
exactly as `cryptsetup` is.
The age-tarball backend pins `tar` for the same reason.

`age -p` is the one place a pinned tool has no non-interactive passphrase path: it reads
the passphrase from a terminal or from `/dev/tty`, and offers no flag, file descriptor, or
environment variable instead. The backend allocates a pty from Python's standard library
and types at it, which is what `expect` would have been reached for and is not the same
thing — there is no pattern matching against a tool's output, no timeout, and no second
language in the loop, only a file descriptor the passphrase is written to. The prompt is a
canonical-mode read, so the passphrase carries a trailing newline for the tty driver to
strip; `cryptsetup --key-file -` takes stdin bytes as typed and must carry none. Both
spellings deliver the passphrase an operator would type, and the difference is only in who
delimits it.

### PIN, PUK, and management-key handling

`oct` and `ykman` do not take secret material the same way, and neither takes it by
environment variable — verified against the pinned `oct 0.11.13`/`ykman 5.9.2`, not
assumed from either tool's prose docs. `oct pin set-user`/`set-admin` take the current
and new PIN each as a file path (`--user-pin-old`/`--user-pin-new`, `--admin-pin-old`/
`--admin-pin-new`), so a plugin points that path at `/proc/self/fd/<n>` for a value it
was handed by descriptor. `ykman`'s `piv access change-pin`/`change-puk`/
`change-management-key` take `-P`/`-n`/etc. as literal argv text *only* if given — the
plugin must never pass a secret this way, since `ps` makes argv as visible as a disk
write. Omit the flag instead: `ykman`'s own prompt helper special-cases a non-interactive
stdin, reading exactly one line per prompt with no confirmation re-ask (`ykman`'s
`_cli/util.py:click_prompt`), so the off-argv, off-disk path for `ykman` is piping each
value as a line on stdin, in prompt order, with the corresponding flag omitted. Which
mechanism a given plugin uses for which tool is that plugin's own implementation choice,
not a core policy, as long as the material never touches disk in cleartext or argv. This
is the mechanism underlying `plugins.md`'s "reliable off-disk delivery" contract: core's
obligation stops at getting the material to the plugin process; how the plugin hands it
to `oct`/`ykman` from there is not core's concern.

Where that material comes from in the first place — a vault-resident **device secret**,
provisioned once per token rather than re-entered every session — is
[plugins.md](plugins.md#device-secrets)'s design, not this doc's; this section only
states what the tools themselves are willing to accept.

### Explicit tool homes

Per the disposable-state invariant in [state.md](state.md): `sq` maintains a cert store
and a home directory. Every invocation must point at an **explicit, ephemeral**
location, or use `sqop`, which is stateless by design. No operation may depend on a
tool's implicit default home. On a live ISO that state vanishes at reboot anyway; the
danger is code that quietly comes to depend on it during a single session.

## Pinning and self-test

`sq` and `oct` are both moving quickly, and reports of their exact flag surface,
including passphrase handling, should be verified against the pinned version rather than
trusted from documentation or secondhand summaries.

Therefore:

- **Pin** the toolchain explicitly via `flake.lock`. The legacy config already pins a
  specific nixpkgs revision for the cryptid host, for unrelated reasons; the same
  discipline applies here with better justification.
- **Self-test.** `cryptid selftest` exercises the pinned tool surface itself, not any
  real credential: generate a throwaway key, sign, encrypt, decrypt, verify, parse the
  JSON output, all against synthetic material that means nothing and is discarded
  immediately after. This is a different question from `verify` (does a *real* artifact
  match what's declared) or `proof` (does a *real* credential actually work) — self-test
  asks whether the pinned binaries still behave the way cryptid's code assumes, before
  any real credential is involved at all.

Parsing tool output is narrower than it sounds. `sq` 1.4 has no machine-readable output
at all, so a fingerprint is read out of `sq inspect`'s prose and self-test checks that the
line it reads is still there. The machine-readable surfaces are `sqop`, whose verification
line ends in a JSON object naming the signers, and `oct`, which takes `--output-format
json` alongside an explicit `--output-version`. Self-test pins that version, so an `oct`
that stops offering it fails there rather than mid-operation.

`cryptsetup` needed the same treatment, and gave up one fact that would have been a very
unpleasant surprise later. Its `--key-file -` is how a passphrase reaches it without going
through argv, and it takes the bytes on stdin **exactly as given, trailing newline
included** — `printf 'hunter2\n'` and `printf 'hunter2'` are two different keys, and only
the second one matches what an operator types at the interactive prompt. Since
`RECOVERY.md` tells a human to run `cryptsetup open vault.img` and type the passphrase,
that equivalence is load-bearing rather than cosmetic. Verified against the pinned version:
formatting a file container and testing a passphrase (`open --test-passphrase`) both work
unprivileged, and `luksChangeKey` in batch mode reads the current passphrase up to a
newline and the replacement to end of input, which is why a passphrase may not contain
one.

Each check reports **pass, fail, or unreachable** — the same three-way vocabulary
`verify` already uses — with overall failure driven only by an actual `fail`. A check
that needs a YubiKey reports `unreachable` when none is attached; that is an operational
condition, the same as calling an operation against a closed vault, not a special
CI-only case. This means `selftest` doesn't need two modes: it runs every check every
time and lets the environment decide what's reachable. In CI, with no token present, the
hardware checks come back `unreachable` and the software checks (`sq`/`sqop` round-trips)
run for real.

`selftest` is exposed as a Nix flake check, so `nix flake check`, already the standard
thing to run after bumping `flake.lock`, *is* the CI and pin-review integration point —
not a separate bespoke command someone has to remember to also run.

> [!IMPORTANT]
> Given that credential operations are destructive and involve hardware, discovering an
> incompatibility mid-rotation is the worst available outcome. `apply` for any generative
> rule therefore requires a passing self-test before it proceeds, rather than leaving the
> check to operator discipline. The whole point of self-test is failing fast, and that
> only holds if it's actually in `apply`'s failure path. See
> [ADR-0018](adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md).

## Simulated hardware, and what it may not prove

Everything hardware-shaped is a provisioning story, so the cost of an untested mistake is a
bricked token rather than a red test. Doubles are therefore layered, with the seam at the
applet boundary, and each layer is allowed to prove different things. See
[ADR-0052](adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md).

**Tier one** is a recording stand-in for a pinned tool — a fake `ykman`, `oct`, or
`age-plugin-yubikey` on `$PATH` that logs argv, environment, and descriptor reads. It
proves claims about cryptid: that invocations are well-formed for the pinned version, that
provisioning is idempotent and correctly ordered, that a plugin refuses sensibly when a
token is absent or is the wrong serial, and that secret material arrives by descriptor and
never by argv. It is hermetic and gates `nix flake check`. Its broadest assertion is that
no secret the fixture minted appears in argv, in the environment, or on disk, for any
invocation — the legacy scripts passed every PIN on argv, and that is the regression worth
catching generically rather than one test at a time.

**Tier two** is a bespoke applet double behind `vsmartcard`'s virtual reader, driven by the
real pinned tools. It proves claims about the token's state machine: that a sequence leaves
the applet holding a subkey, that a retry counter decrements, that a reset destroys keys.
The open-applet route it was originally meant to take is closed — every one of them compiles
against Oracle's Java Card Development Kit, which a sandboxed build cannot fetch and this
repository cannot vendor — so the double is ours, and its lower fidelity to a real applet is
a stated cost rather than a discovered one. It wants `pcscd` and a namespace, so it is an
opt-in output rather than a sandboxed check.

Tier two never runs outside an isolation harness. The tools it drives are the destructive
ones and the machines it runs on have real tokens plugged in, so the harness shadows
`/run`, raw USB, and the hidraw nodes: no path to real hardware exists inside it,
rather than no command naming one. The reader name is not the safety property. See
[ADR-0063](adr/0063-a-hardware-double-is-isolated-by-namespace-not-by-addressing.md).

Neither tier is selectable from inside cryptid. Substitution happens at `$PATH` and beneath
the real binaries at the PC/SC layer; there is no environment variable, schema field, or
flag that names a double, because such a switch is a way to forge provisioning state. A
hardware `selftest` check under simulation therefore stays `unreachable` and never `pass`.
See [ADR-0053](adr/0053-a-double-is-substituted-outside-cryptids-code.md).

**Uncoverable by any double:**

| Claim | Why |
|---|---|
| Touch policy *enforcement* | Nothing simulated has a button. A double can store a policy and could be written to pretend to enforce one, which proves only that we wrote it that way. |
| Attestation against Yubico's roots | A double holds no Yubico attestation key. |
| Real entropy | A simulator's randomness is a simulator's randomness. |
| Firmware behaviour | Not modelled by any applet. |
| CTAP2 over USB HID | The double is reached over PC/SC, which is CTAP2's contactless binding — same commands, different framing. An `ssh-keygen -sk` enrollment that passes against the double can still fail on metal for a report-size or keepalive reason. FIDO2 applet *state* is coverable; the transport a real token is actually reached over is not. |

The honest complement is a manual checklist run against a real token, covering exactly this
list and nothing else. It is deferred to the first live-fire migration onto real hardware,
since a checklist nobody is in a position to run is not a control.

## What requires a YubiKey, and what does not

Cryptid should not demand a YubiKey for work that any conformant card or authenticator can
do. Verified against the pinned tools: `oct` administers any OpenPGP card — PINs
(`oct pin`, with `--admin-pin` taking a file), touch policy (`oct admin touch`), signing-PIN
validity, on-card keygen and import, and `oct system factory-reset`. `ssh-keygen -sk` works
with any FIDO2 authenticator.

What is Yubico-only, and therefore what a non-Yubico token cannot opt into:

| Operation | Tool |
|---|---|
| Retry counters | `ykman openpgp access set-retries`, `ykman piv access set-retries` |
| Transport configuration | `ykman config usb`, `ykman config nfc` |
| PIV and FIDO applet reset | `ykman piv reset`, `ykman fido reset` |
| Serial enumeration | `ykman` |
| Attestation | `ykman`, `oct attestation` (marked Yubico-only) |

A non-Yubico card that declares provisioning needing one of these is refused with the
vendor named, rather than left to produce a confusing `ykman` error. Splitting the
`yubikey` plugin into a generic card plugin and a Yubico one is deferred until a second
vendor's proprietary surface actually needs modelling; writing the boundary down now is
what makes that split cheap.

## Migrating the legacy scripts

The legacy catalog maps onto the new structure cleanly, which is a point in the design's
favor:

| Legacy | Becomes |
|---|---|
| `scripts/helpers/list-*` | `probe` / reporting verbs |
| `scripts/internal/timestamped_*` | Generation handling in [state.md](state.md) |
| `scripts/operations/vault/*` | The vault backend interface |
| `scripts/operations/{gpg,age,ssh}/*` | Credential plugin rules |
| `scripts/operations/yubikey/*` | Device plugin |
| `scripts/workflows/*` | Multi-target `plan`/`apply`/`proof` invocations, or (for anything genuinely property-based) an external script querying the schema directly and calling cryptid with the resulting name list — see [plugins.md](plugins.md#multi-target-invocation) |
| `script-context.nix` expect helpers | **Deleted.** No longer needed. |
| `constants.nix` paths | Schema-relative, derived |
| `constants.nix` crypto parameters | Schema defaults |

The plugin interface being language-agnostic, subprocess-based, and JSON-on-stdio means
existing shell can be ported largely as-is and cleaned up incrementally, rather than
requiring a rewrite before anything works — see
[plugins.md](plugins.md#interface-style). Cryptid's own core and the first-party plugins
are Python; `pgp` is written first and is the implementation the plugin contract is later
extracted from. See [ADR-0020](adr/0020-core-and-first-party-plugins-are-python.md) and
[ADR-0021](adr/0021-plugin-wire-format-is-json-on-stdio.md).
