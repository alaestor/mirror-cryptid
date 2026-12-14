#!/usr/bin/env bash
set -euo pipefail

: "${CRYPTID_RUN:?}"
[[ ${CRYPTID_SIMULATION_SYNTHETIC:-} == 1 ]] || exit 1

sq_inspect() {
  sq --home none --key-store none --cert-store none inspect "$1"
}

pgp_primary=${CRYPTID_MIGRATION_PGP_PRIMARY:-Alaestor/pgp-primary}
pgp_subkeys=${CRYPTID_MIGRATION_PGP_SUBKEYS:-Alaestor/pgp-primary-enc Alaestor/pgp-primary-sig}
ssh_bg=${CRYPTID_MIGRATION_SSH_BG:-Alaestor/ssh-resident-bg}

certificate=$("$CRYPTID_RUN" path "${pgp_primary}.public")
inspection=$(sq_inspect "$certificate")
expected=$(<"$HOME/expected-pgp-fingerprint")
old_subkey=$(<"$HOME/old-pgp-subkey-fingerprint")
[[ -n $expected && -n $old_subkey ]] || {
  echo 'missing expected PGP fingerprints' >&2
  exit 1
}
[[ $inspection == *"$expected"* ]] || {
  echo 'imported PGP primary fingerprint changed' >&2
  exit 1
}
[[ $inspection != *"$old_subkey"* ]] || {
  echo 'old PGP subkey entered the new certificate' >&2
  exit 1
}
[[ $inspection != *Subkey:* ]] || {
  echo 'imported PGP primary unexpectedly contains subkeys' >&2
  exit 1
}
read -r -a subkey_targets <<<"$pgp_subkeys"
for subkey_target in "${subkey_targets[@]}"; do
  subkey_cert=$("$CRYPTID_RUN" path "${subkey_target}.public")
  subkey_inspection=$(sq_inspect "$subkey_cert")
  [[ $subkey_inspection == *"$expected"* && $subkey_inspection != *"$old_subkey"* ]] || {
    echo "new $subkey_target certificate changed the primary or retained the old subkey" >&2
    exit 1
  }
  [[ $(grep -c 'Subkey:' <<<"$subkey_inspection") == 1 ]] || {
    echo "expected exactly one new $subkey_target subkey" >&2
    exit 1
  }
done
ssh_generations=$("$CRYPTID_RUN" path "${ssh_bg}.private" --generations)
[[ $(wc -l <<<"$ssh_generations") == 1 ]] || {
  echo 'SSH break-glass key has unexpected generation count' >&2
  exit 1
}
ssh_pub_path=$("$CRYPTID_RUN" path "${ssh_bg}.public")
ssh_pub_key=$(awk '{ print $1 " " $2 }' "$ssh_pub_path")
if [[ ${CRYPTID_MIGRATION_IMPORT_SSH_BG:-0} == 1 ]]; then
  expected_ssh=$(<"$HOME/expected-ssh-bg-pubkey")
  [[ -n $expected_ssh && $ssh_pub_key == "$expected_ssh" && $ssh_pub_key == "ssh-ed25519 "* ]] || {
    echo "imported SSH break-glass public key mismatch (got: $ssh_pub_key)" >&2
    exit 1
  }
  echo 'Imported PGP primary preserved; old subkey absent; imported ed25519 SSH break-glass preserved.'
else
  [[ $ssh_pub_key == "ssh-mldsa44-ed25519 "* ]] || {
    echo "expected freshly minted ssh-mldsa44-ed25519 break-glass key, got: $ssh_pub_key" >&2
    exit 1
  }
  echo 'Imported PGP primary preserved; old subkey absent; fresh ssh-mldsa44-ed25519 break-glass minted.'
fi
