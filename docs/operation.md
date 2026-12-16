# Operating Cryptid

Run Cryptid from a controlled environment. An offline, disposable machine limits the time vault plaintext and working files exist. Cryptid cannot protect a vault passphrase entered on a compromised machine, a malicious token or toolchain, or an operator under coercion.

## Normal workflow

Run Cryptid with `nix shell .` (just `cryptid`, with its internal tools wrapped) or `nix shell .#cryptid-with-tools` (adds `cryptid`, `cryptid-fido-askpass`, and the pinned native tools such as `sq`, `ykman`, `age`, `gpg`, `ssh-keygen`, `cryptsetup`, `diceware`, and `openssl` to your interactive `PATH`). Use `nix build .#cryptid-with-tools` for a self-contained closure on an offline system. Custom schemas must supply any extra producer binaries on `PATH`; `apply` checks producer availability before asking for consent and runs producers only when preparing replacement PINs.

1. Create the app home and `schema/default.nix`.
2. Initialize and open the vault: `cryptid vault init && cryptid vault open`.
3. Inspect work: `cryptid plan TARGET...`.
4. Apply after reviewing effects: `cryptid apply TARGET...`.
5. Verify (`cryptid -v verify`), optionally prove (`cryptid -v proof`), and close (`cryptid vault close`).

**Vault open/close rules:**
- `apply` never unlocks the vault, even with `--yes`. Open it explicitly before vault-dependent work; public-only changes can run while closed.
- `proof` **may unlock a closed vault** (prompting for the passphrase or reading `CRYPTID_VAULT_PASSPHRASE`) and leaves closing it to the operator. Under `luks`, unlocking requires root and leaves `$CRYPTID_HOME/private` mounted until you run `cryptid vault close`.
- `plan` and `apply` cascade downstream to derived groups and `age-encrypt` outputs unless `--no-cascade` is passed. OpenPGP certification and revocation outputs still require explicit naming.

## CLI reference

Global flags: `--home DIR`, `--schema FILE`, `-v`/`--verbose`, `--version`.
`TARGET` may name a credential, landing, group, output, device secret, device materialization, or a declared identity (selecting all credentials with that `identity`).

| Command | Purpose & key flags |
| --- | --- |
| `plan TARGET...` | Show actions and requirements without mutating state. `--no-cascade`, `--print-commands`, `-v`. |
| `apply TARGET...` | Execute planned actions. `--no-cascade`, `--yes`, `-v`. |
| `verify [TARGET...]` | Touchless observation against declared state (omitting targets checks the whole schema). Suppresses `ok` findings without `-v`. `--werror` / `--no-werror` override `settings.warnings-as-errors`. |
| `proof [TARGET...]` | Run functional challenges (may unlock vault and request PINs/touches; omitting targets checks the whole schema). Bare `proof` prints a summary and failures/warnings; pass `-v` (or name targets) to print every `proved` and `not-applicable` line. |
| `explain TARGET [OP]` | Print the declared rule, inputs, outputs, and native-tool recipe (`OP` defaults to `apply`) without probing hardware or running producers. |
| `path TARGET` | Print the current generation's primary payload path (never copies or exports). `--generation NAME`, `--generations` (newest first), `--json`. Takes **one** target. |
| `vault VERB` | `init`, `open`, `close`, `status`, `rekey`, or `adopt [--yes]` (`adopt` commits out-of-band changes made inside an open `private/` tree as a new vault generation and refreshes `RECOVERY.md`). |
| `selftest` | Exercise the pinned native toolchain against disposable material. |

Set `CRYPTID_VAULT_PASSPHRASE` only in non-interactive automation or rehearsals (never in interactive ceremonies).

`path` resolves the primary payload declared by the owning plugin without filtering by extension (so JSON payloads work alongside provenance files). An undeclared legacy generation resolves only when it contains exactly one file besides `metadata`.

## Native recipes and proof results

`explain TARGET` shows an offline recipe. Some operations are library-only; others deliberately omit policy writes that require independent proof. Neither this view nor the optional commands in `plan --print-commands` is an execution transcript. Use fresh staging directories; never point a recipe at an existing generation. Native recipes reproduce payloads, not Cryptid metadata or every proof gate; follow each inspection step before running destructive commands.

The touch estimate in plan, apply and verbose proof counts potentially touch-gated operations, not physical touches or printed notices. A cached policy can cover multiple operations or expire between them. One command may prompt more than once. Group challenges count separately from landing proofs. Follow the current device and phase notice rather than trying to meet a quota.

If `proof` is interrupted, it summarizes completed targets, the uncertain target, and unattempted work. A passing challenge does not clear a PIN-gated observation warning or verify every token policy. FIDO enrollment and signing proof announce their phases separately and may each request the FIDO PIN and a touch.

## Generation order and retention

Within each artifact, the sequence number in `<timestamp>@<number>` defines order (highest is current, lowest is pruned first under retention). Hand-built or imported histories must use unique increasing numbers; duplicates are refused.

Private and public halves share an `operation` ID in `metadata`. Each directory rename is atomic, but publishing both halves is two renames; if interrupted between them, `apply` derives the missing public half from the preserved private half without minting a new key. Cryptid syncs contents and directories before reporting success; unpublished `.staging.*` directories do not block retries.

## Device secret identity

Each published applet generation includes a private `device.txt` with the normalized decimal serial and applet (for example, `12345678:piv` followed by a newline). Rotation, stored PIN delivery and building a combined PIN file refuse missing or mismatched bindings, including generations created before this change. Do not infer ownership from a logical device name, relabel old secrets for a replacement token, or remove history to force provisioning. Preserve the vault and independently reconcile the original device and applet before proceeding.

## Interrupted applet provisioning

Before changing an applet, Cryptid writes `.pending/{current.env,candidate.env,operation.json}` under the applet's private artifact directory. Steps transition `saved` → `attempted` → `confirmed`. If provisioning stops mid-way:

1. **Stop and preserve state.** Keep all `.pending/` files and prior generations. Do not retry `apply`, reset as rollback, or guess PINs (`probe` reports pending state and consumers refuse stored secrets until resolved).
2. **Read `.pending/operation.json`.** Identify the serial, applet, and the exact step left in `attempted` or `saved`.
3. **Establish actual token state.** Unattempted roles still hold `current.env`; `confirmed` roles hold `candidate.env`; a `confirmed` reset establishes factory state. For an `attempted` step, confirm its outcome independently without guessing retries (if uncertain, plan recovery instead).
4. **Finish remaining native steps manually.** Execute only unfinished changes and mark each `confirmed` in `operation.json` only after it actually succeeds.
5. **Finalize locally.** Once every step is `confirmed`, run a narrow `cryptid apply <device>.<applet>` to publish the generation without touching hardware again (this also recovers a failed local publication after confirmed hardware changes).

## Rehearse first

Rehearse any schema on the isolated hardware double before touching a physical token:

```sh
nix run .#schema-simulated -- path/to/schema.nix
```

This tests Cryptid's `plan`, `apply`, `proof`, `verify`, and `RECOVERY.md` paths against simulated applets. A simulator proves our software behaves, not that a specific physical token or firmware does. See [development](development.md) for coverage and limits.

## Hardware warning

- **Destructive resets:** Device provisioning resets only explicitly declared applets, destroying their existing keys and configuration. Confirm the serial number and keep independent recovery copies before consenting.
- **Irreversible touch policies:** OpenPGP `Fixed` / `CachedFixed` cannot be relaxed without deleting the key and require `config.allowIrreversible = true` (`--yes` does not bypass this).
- **Losing admin secrets:** Losing an OpenPGP admin PIN or PIV management key leaves destructive applet reset as the only recovery path.
- **Testing scope:** Automated checks exercise the LUKS vault lifecycle (`checks.luks`) and simulated YubiKey applets (`checks.schema-simulated`, `checks.conformance-simulated`, `checks.migration-vm`), not physical hardware. In particular, `age` `tagpq` landings have not yet been verified across physical YubiKey firmware revisions. Test any new schema on a disposable token first; simulation does not prove real-token firmware quirks, touch enforcement, attestation, or hardware entropy.
