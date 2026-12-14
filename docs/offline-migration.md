# Offline legacy migration

Operator runbook for promoting YubiKey `33205814` to the operational primary.

## Invariants

- **Keep primary `27413718` intact and out of Cryptid's scope** until every retirement gate passes; never name `27413718` in the new schema or run helpers against it.
- **Keep legacy PGP subkeys, export, revocation cert, and old token** for historical decryption. The importer strips old subkeys from the new primary artifact.
- **Do not import the legacy post-quantum age break-glass key**; fresh `mlkem768x25519` + `tagpq` replace it.
- **Do not infer `LEGACY_VAULT` as `/vault`**; use the verified mount path reported by your legacy open script.
- **Keep `CRYPTID_HOME` and pinned `PATH` identical across root invocations**; LUKS `init`/`open`/`close`/`rekey` require root. Never copy production secrets to a development machine or paste PINs/keys/unredacted transcripts into chat.

## Before the air-gapped run

1. Run the simulated migration on your reviewed schema from a pinned checkout:
   ```sh
   nix run .#migration-simulated -- reviewed-schema.nix
   ```
   This exercises synthetic PGP import, `plan`, `apply`, `proof`, and `verify` on the hardware double (substituting serial `12345678` and `age-tarball`; `checks.migration-vm` additionally exercises a real LUKS VM). It does not validate physical `33205814` firmware, USB storage, or real legacy exports.
2. **Physical `tagpq` prerequisite:** Because `age` `tagpq` has only been exercised on the hardware double so far, rehearse a disposable `tagpq` landing on physical `33205814` before the air-gapped ceremony.

## Credential disposition

| Credential | Origin | New location |
| --- | --- | --- |
| `Alaestor/pgp-primary` | Imported legacy cert-only primary | Cryptid vault only (fingerprint preserved, old subkeys stripped) |
| `Alaestor/ssh-resident-bg` | Fresh `mldsa44-ed25519` break-glass | Cryptid vault only (minted before reset; needs OpenSSH 10.6+ on targets) |
| `Alaestor/age-resident-bg` | Fresh `mlkem768x25519` break-glass | Cryptid vault only (minted before reset) |
| `Alaestor/pgp-primary-{sig,enc}` | Fresh subkeys under imported primary | Cryptid vault + OpenPGP SIG/DEC slots on `33205814` |
| `Alaestor/age-resident` | Fresh `tagpq` (ML-KEM-768 + P-256) | PIV slot `82` + C2SP `piv-data` on `33205814` (not exportable) |
| `Alaestor/ssh-resident` | Fresh discoverable FIDO2 (`ssh:Alaestor`) | FIDO2 resident key on `33205814` |
| `Alaestor/ssh-agent-ca` | Fresh `ecdsa-p256` SSH CA | Cryptid vault + PIV slot `9c` (with X.509 slot cert) on `33205814` |

## 1. Prepare the air-gapped machine

Use `nix develop .#ceremony` or a pinned `nix build .#ceremony` closure on the USB. Allow ~1 GiB free on `/persist` for LUKS generations (`128 MiB × 5`) plus staging. Copy the self-contained schema (`reviewed-schema.nix`), your legacy open/close scripts, and all three reviewed helpers from [`helpers/`](../helpers/README.md) (`legacy-migration.sh`, `reset-secondary-applets.sh`, `fido-askpass.sh`) to `/persist`.

**Run (preflight & schema install):**
```bash
export CRYPTID_HOME=/persist/cryptid
export MIGRATION_HELPERS=/persist/migration-helpers

for bin in cryptid bash gpg gpgconf sq ssh-keygen ykman mountpoint findmnt \
           awk cmp realpath install stty nix-instantiate diceware openssl shuf; do
  command -v "$bin" >/dev/null || { echo "Missing tool: $bin" >&2; exit 1; }
done
for h in legacy-migration.sh reset-secondary-applets.sh fido-askpass.sh; do
  test -x "$MIGRATION_HELPERS/$h"
done

install -d -m 700 "$CRYPTID_HOME/schema"
test ! -e "$CRYPTID_HOME/schema/default.nix" && test ! -L "$CRYPTID_HOME/schema/default.nix"
install -m 600 /reviewed/reviewed-schema.nix "$CRYPTID_HOME/schema/default.nix"
cmp /reviewed/reviewed-schema.nix "$CRYPTID_HOME/schema/default.nix"

nix-instantiate --eval --strict --json \
  --expr 'let s = import (builtins.toPath (builtins.getEnv "CRYPTID_HOME" + "/schema/default.nix")); in {
    vault = s.vault.provider;
    devices = builtins.mapAttrs (_: d: d.serial) s.devices;
    landings = builtins.mapAttrs (_: builtins.attrNames) s.landings;
  }'
```

**Verify:** Output shows `vault: "luks"`, single device `yubikey-primary: "33205814"`, five landings all on `yubikey-primary`, and `/persist` is a Unix-permissions mount. Record the Cryptid revision and schema SHA-256.
**Stop if:** `27413718` appears anywhere, any tool/helper is missing, or `default.nix` already exists.

## 2. Disposable LUKS smoke test

With no token attached, create a separate disposable home (`test_home=/persist/cryptid-luks-smoke`) with `{ schemaVersion = 1; vault.provider = "luks"; }` and run as root:

- `cryptid --home "$test_home" vault init` → `open` → `status` → record `mapper=$(findmnt --noheadings --output SOURCE --mountpoint "$test_home/private")` → `close` → verify `! mountpoint -q "$test_home/private"` and `test ! -e "$mapper"`.
- Reopen and close a second time with the same mapper check (`mapper` is home-specific, `/dev/mapper/cryptid-vault-*`).

**Stop if:** Any step fails or leaves the mapper device behind. Do not reuse `$test_home` for production.

## 3. Inventory, vault open, and PGP primary import

1. Confirm independent backups of the legacy VeraCrypt vault and `/persist`. Open the legacy vault with your copied open script, set `LEGACY_VAULT` to its verified mount path, and set `LEGACY_PERSIST` to the directory holding `pgp-cert/` (e.g. `/persist`).
2. Inspect the two latest timestamped PGP source files:
   - Secret: `$LEGACY_VAULT/pgp/pgp.key.asc.<timestamp>`
   - Public: `$LEGACY_PERSIST/pgp-cert/pgp.certificate.asc.<timestamp>`
   Record paths, sizes, hashes, primary fingerprint (`sq inspect`), old subkey fingerprints, revocation cert, old age recipient, and SSH host inventory offline.
3. Initialize, open, import, and adopt:
   ```bash
   cryptid vault init
   cryptid vault open
   cryptid vault status
   mountpoint -q "$CRYPTID_HOME/private"

   "$MIGRATION_HELPERS/legacy-migration.sh" import-pgp-primary \
     "$CRYPTID_HOME" "$LEGACY_VAULT" "$LEGACY_PERSIST"

   cryptid vault adopt --yes
   ```
   *(Only if your schema keeps `Alaestor/ssh-resident-bg` on legacy `ed25519` instead of minting `mldsa44-ed25519`, also run `legacy-migration.sh import-ssh-breakglass` before `vault adopt --yes`.)*
4. Close the legacy VeraCrypt vault and confirm it is unmounted.

**Verify:**
```bash
sq inspect "$(cryptid path Alaestor/pgp-primary.public)"
cryptid path Alaestor/pgp-primary.private --generations
cryptid path Alaestor/pgp-primary.public --generations
```
Primary fingerprint matches inventory, zero `Subkey:` lines appear, and both sides list exactly one identical generation name.
**Stop if:** The importer refuses (e.g. GPG agent socket > 107 bytes — use a shorter home on `/persist`), fingerprints differ, or partial generations exist.

## 4. Pre-mint break-glass keys

```bash
cryptid plan Alaestor/age-resident-bg Alaestor/ssh-resident-bg
cryptid apply Alaestor/age-resident-bg Alaestor/ssh-resident-bg
```

**Verify:** Round-trip decrypt a disposable ciphertext with the new `mlkem768x25519` key; check `ssh-keygen -lf "$(cryptid path Alaestor/ssh-resident-bg.public)"` reports `ssh-mldsa44-ed25519`. Make an independent recovery copy per `RECOVERY.md`.

## 5. Destructive reset checkpoint & FIDO PIN

Disconnect `27413718` so **only `33205814`** is attached. Define the target array (keep it in this shell for Step 6):

```bash
targets=(
  Alaestor/pgp-primary
  Alaestor/pgp-primary-sig
  Alaestor/pgp-primary-enc
  Alaestor/age-resident
  Alaestor/age-resident-bg
  Alaestor/ssh-resident
  Alaestor/ssh-resident-bg
  Alaestor/ssh-agent-ca
  Alaestor/pgp-primary-sig/yubikey-primary
  Alaestor/pgp-primary-enc/yubikey-primary
  Alaestor/age-resident/yubikey-primary
  Alaestor/ssh-resident/yubikey-primary
  Alaestor/ssh-agent-ca/yubikey-primary
  yubikey-primary.openpgp
  yubikey-primary.piv
  yubikey-primary
  may-decrypt-my-files
  may-login-to-hosts
)
cryptid plan "${targets[@]}"
```

**Verify:** `Alaestor/pgp-primary`, `Alaestor/age-resident-bg`, and `Alaestor/ssh-resident-bg` are already present (not scheduled for replacement), and only `33205814` is named.
**Stop if:** Any of those three would be replaced, or `27413718` is attached.

After explicit operator sign-off to erase `33205814`'s disposable state, reset FIDO2/PIV/OpenPGP (OTP/OATH are untouched; avoid bumping the touch sensor while unplugging) and set a **fresh FIDO PIN** (distinct from PIV PIN; record it offline):

```bash
"$MIGRATION_HELPERS/reset-secondary-applets.sh" 33205814
ykman --device 33205814 fido access change-pin
```

## 6. Full plan and apply

Configure `fido-askpass.sh` (`DISPLAY=cryptid-terminal` is a required OpenSSH placeholder; never trace or log askpass stdout, and never export the FIDO PIN):

```bash
export SSH_ASKPASS="$MIGRATION_HELPERS/fido-askpass.sh"
export SSH_ASKPASS_REQUIRE=force
export DISPLAY=cryptid-terminal
test -x "$SSH_ASKPASS"

cryptid plan "${targets[@]}"
cryptid apply "${targets[@]}"
```

**Expect:** Cryptid resets PIV and OpenPGP once more during provisioning before setting limits/PINs and landing keys. FIDO enrollment and its signing proof may each ask for the FIDO PIN and a separate touch; cancel rather than guess if a prompt domain is unclear.
**Stop if:** `apply` stops partway — inspect state and `.pending/` (see [operation.md](operation.md#interrupted-applet-provisioning)); never blindly rerun whole-schema `apply`.

## 7. Cutover checks and retirement

Run full verbose proof and observation (see [operation.md](operation.md) — `proof` may unlock a closed vault):

```bash
cryptid -v proof
cryptid -v verify
```

Confirm every item before leaving the air-gapped session:
- `Alaestor/pgp-primary` retains its inventoried fingerprint with zero old subkeys and a single generation; `pgp-primary-{sig,enc}` hold fresh subkeys loaded on `33205814`'s OpenPGP slots.
- PIV slot `82` holds `Alaestor/age-resident`; PIV slot `9c` holds `Alaestor/ssh-agent-ca` with a valid X.509 certificate and passes signing proof; FIDO2 holds discoverable `ssh:Alaestor` matching Cryptid's public record.
- `may-decrypt-my-files` contains only the new `tagpq` + `mlkem768x25519` recipients and decrypts through both; `may-login-to-hosts` contains the new FIDO2 + `mldsa44-ed25519` keys.
- All applicable proofs pass; `verify` has 0 problems (match any PIN-gated observation warnings to passing proofs or direct readback; record any other warning as unresolved).
- Close and reopen the LUKS vault, confirm `cryptid -v verify` stays clean, then close both vaults and verify neither is mounted.

**Rollback boundary:** Until you alter any ciphertext or remote `authorized_keys`, you can abandon `$CRYPTID_HOME` with zero loss of access. Reconnect `27413718` for overlap (never adding it to the schema):
1. **age:** Decrypt each ciphertext with `27413718`, re-encrypt to `may-decrypt-my-files`, and prove decryption with *both* `33205814` and `Alaestor/age-resident-bg` before replacing originals.
2. **SSH:** Deploy public keys during a connected rollout and verify real logins before removing old keys (pre-10.6 `sshd` ignores `ssh-mldsa44-ed25519` lines while accepting the FIDO2 `ed25519` key); verify CA trust separately with a real signed certificate.
3. **Retire `27413718`** only once zero unconverted age ciphertexts remain, all SSH hosts accept the new keys, historical PGP decryption material is preserved, and independent recovery from `RECOVERY.md` has been rehearsed.

## Offline run log

Record offline: checkpoint reached, Cryptid revision, schema hash, selected PGP filenames/fingerprints, generation names, `33205814` serial and slot readback, `proof`/`verify` outcomes, any partial resets/warnings, rollout counts, and vault closed states. Never assume an earlier command finished without checking its log.
