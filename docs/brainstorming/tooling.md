# Tooling

## Surface

**Owns:** tool selection and rationale, version pinning, the self-test requirement, Nix's
role, and the recovery-without-Nix constraint.

**Defers:** everything conceptual → the other docs. This is the layer where reality
intrudes.

---

## INVARIANT: recovery must never require Nix

The backup strategy is "bundle the data with the tools needed to use it." That implies a
hard floor:

> If the only way to decrypt data in five years is to evaluate a flake pinned to a dead
> nixpkgs, the system is a liability rather than an asset.

Consequences:

- Generated artifacts must be plain, readable shell plus stock tools — reconstructible by
  hand from the partition's contents.
- `RECOVERY.md` lives in the plaintext portion and spells out the manual procedure:
  how to open the container, where the key material is, which commands decrypt and sign.
  It is prose, in the clear, always readable — and **generated from the rule definitions**
  rather than hand-maintained, so it cannot drift. See [principles.md](principles.md).
- **Everything else in these docs is an optimization on top of this floor.** If a design
  choice conflicts with it, the design choice loses.

## Nix's role

Nix is the **compiler and validator**, not the runtime.

What Nix does:
- Validate the schema at evaluation time — unknown plugins, policy violations,
  misclassified artifacts, dependency cycles. Catching these before touching hardware is
  most of the value.
- Resolve defaults and produce a **frozen manifest** (JSON) with absolute tool paths baked
  in, pinning the exact closure that was tested.
- Build the dispatcher and the plugin executables.

What Nix does **not** do:
- Generate a script per credential × operation. That is combinatorial explosion producing
  near-identical shell, and it is what makes the legacy catalog hard to extend. One
  executable per plugin *rule*, parameterized by the manifest — not per credential.
- Touch secret material. **Nothing generative ever enters the Nix store.**
- Hold state. See [state.md](state.md).

So `cryptid age rotate alice/laptop` resolves as: dispatcher reads manifest → looks up the
name → finds `type = age` → execs the age plugin's `rotate` with the credential's
attributes as JSON. Plugins number in the dozens, not the hundreds.

### Store visibility

The schema and manifest land in `/nix/store`, which is world-readable. For this project
that is largely moot: the ISO is read-only, the protocol is public, and only public
material (fingerprints, public keys, structure) is in the manifest. Worth stating
explicitly so it stays a deliberate choice — **the manifest is public by design, so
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
| `sqop` | Stateless OpenPGP — deterministic pipeline CLI | pipeline usage |

Sequoia's design is explicitly the opposite of GnuPG's: every input explicit on the command
line, no hidden defaults, no implicit keyring lookups, no interactive menus. `oct` accepts
every PIN via file or file descriptor and offers JSON output.

**All `expect` usage should disappear.** If a workflow still needs `expect`, that is a
signal the operation is being done the wrong way.

Other tools remain: `cryptsetup` (or `age`) for the vault, `age`/`age-plugin-yubikey`,
`ssh-keygen`, `ykman` for device administration, `paperkey`, `qrencode`.

### PIN handling

`oct` accepts PINs via file descriptors, e.g. through process substitution, which keeps
PINs off disk entirely. This is the mechanism underlying the session-credential handling in
[plugins.md](plugins.md) — prompt once, hold in memory, feed via descriptors.

### Explicit tool homes

Per the disposable-state invariant in [state.md](state.md): `sq` maintains a cert store and
a home directory. Every invocation must point at an **explicit, ephemeral** location — or
use `sqop`, which is stateless by design. No operation may depend on a tool's implicit
default home. On a live ISO that state vanishes at reboot anyway; the danger is code that
quietly comes to depend on it during a single session.

## Pinning and self-test

`sq` and `oct` are both moving quickly, and reports of their exact flag surface — including
passphrase handling — should be verified against the pinned version rather than trusted
from documentation or secondhand summaries.

Therefore:

- **Pin** the toolchain explicitly. The legacy config already pins a specific nixpkgs
  revision for the cryptid host, for unrelated reasons; the same discipline applies here
  with better justification.
- **Self-test.** `cryptid selftest` exercises the tool surface actually depended upon —
  generate a throwaway key, sign, encrypt, decrypt, verify, parse the JSON output — against
  the pinned versions.

> [!IMPORTANT]
> The point of the self-test is that a nixpkgs bump that changes a flag surfaces as a test
> failure, not as a half-provisioned YubiKey. Given that these operations are destructive
> and involve hardware, discovering an incompatibility mid-rotation is the worst available
> outcome.

The self-test must not require a token for the parts that don't need one, so it can run in
CI.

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
| `scripts/workflows/*` | Declared workflows with property selectors |
| `script-context.nix` expect helpers | **Deleted.** No longer needed. |
| `constants.nix` paths | Schema-relative, derived |
| `constants.nix` crypto parameters | Schema defaults |

The plugin interface being "executable, JSON in, JSON out" means existing shell can be
ported largely as-is and cleaned up incrementally, rather than requiring a rewrite before
anything works.
