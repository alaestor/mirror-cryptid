#!/usr/bin/env bash
set -euo pipefail

: "${CRYPTID_RUN:?}"
[[ ${CRYPTID_SIMULATION_SYNTHETIC:-} == 1 ]] || exit 1

sq_inspect() {
  sq --home none --key-store none --cert-store none inspect "$1"
}

certificate=$("$CRYPTID_RUN" path Alaestor/pgp-primary.public)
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
for purpose in enc sig; do
  subkey_cert=$("$CRYPTID_RUN" path "Alaestor/pgp-primary-$purpose.public")
  subkey_inspection=$(sq_inspect "$subkey_cert")
  [[ $subkey_inspection == *"$expected"* && $subkey_inspection != *"$old_subkey"* ]] || {
    echo "new $purpose certificate changed the primary or retained the old subkey" >&2
    exit 1
  }
  [[ $(grep -c 'Subkey:' <<<"$subkey_inspection") == 1 ]] || {
    echo "expected exactly one new $purpose subkey" >&2
    exit 1
  }
done
ssh_generations=$("$CRYPTID_RUN" path Alaestor/ssh-resident-bg.private --generations)
[[ $(wc -l <<<"$ssh_generations") == 1 ]] || {
  echo 'imported SSH break-glass key was regenerated' >&2
  exit 1
}
echo 'Imported PGP primary preserved; old subkey absent; SSH break-glass not regenerated.'
