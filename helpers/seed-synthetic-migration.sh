#!/usr/bin/env bash
# Runs only inside schema-simulated's isolated, disposable home.
set -euo pipefail

: "${CRYPTID_HOME:?}"
: "${CRYPTID_MIGRATION_IMPORTER:?}"
[[ ${CRYPTID_SIMULATION_SYNTHETIC:-} == 1 ]] || {
  echo 'synthetic migration seed refused outside the simulator' >&2
  exit 1
}
if [[ -n ${CRYPTID_MIGRATION_MOUNTPOINT_BIN:-} ]]; then
  export PATH="$CRYPTID_MIGRATION_MOUNTPOINT_BIN:$PATH"
fi

pgp_uid=${CRYPTID_MIGRATION_PGP_UID:-Alaestor Weissman <Alaestor@0x04.cc>}

source_root=$(mktemp -d "$HOME/legacy.XXXXXXXX")
trap 'GNUPGHOME="$source_root/gnupg" gpgconf --kill gpg-agent >/dev/null 2>&1 || true' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 700 "$source_root/gnupg"
printf '%s\n' disable-scdaemon >"$source_root/gnupg/gpg-agent.conf"
mkdir -p "$source_root/vault/pgp" "$source_root/vault/breakglass"
mkdir -p "$source_root/persist/pgp-cert" "$source_root/persist/breakglass"
export GNUPGHOME="$source_root/gnupg"
for socket_name in agent-socket agent-extra-socket agent-browser-socket; do
  socket=$(gpgconf --list-dirs "$socket_name")
  if (($(LC_ALL=C printf '%s' "$socket" | wc -c) >= 108)); then
    echo 'GPG agent socket path exceeds 107 bytes; choose a shorter HOME' >&2
    exit 1
  fi
done

gpg --quiet --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "$pgp_uid" ed25519 cert 0
fingerprint=$(gpg --batch --with-colons --list-secret-keys 2>/dev/null |
  awk -F: '$1 == "fpr" && !seen++ { print $10 }')
[[ -n $fingerprint ]] || exit 1
gpg --quiet --batch --pinentry-mode loopback --passphrase '' \
  --quick-add-key "$fingerprint" ed25519 sign 1y
old_subkey=$(gpg --batch --with-colons --list-secret-keys 2>/dev/null |
  awk -F: '$1 == "ssb" { subkey = 1; next } subkey && $1 == "fpr" { print $10; exit }')
[[ -n $old_subkey ]] || exit 1
gpg --batch --armor --export-secret-keys "$fingerprint" \
  >"$source_root/vault/pgp/pgp.key.asc.20260101T000000"
gpg --batch --armor --export "$fingerprint" \
  >"$source_root/persist/pgp-cert/pgp.certificate.asc.20260101T000000"

"$CRYPTID_MIGRATION_IMPORTER" import-pgp-primary "$CRYPTID_HOME" \
  "$source_root/vault" "$source_root/persist"
if [[ ${CRYPTID_MIGRATION_IMPORT_SSH_BG:-0} == 1 ]]; then
  ssh-keygen -q -t ed25519 -N '' \
    -f "$source_root/vault/breakglass/breakglass-ssh.20260101T000000"
  mv -- "$source_root/vault/breakglass/breakglass-ssh.20260101T000000.pub" \
    "$source_root/persist/breakglass/breakglass-ssh.pub.20260101T000000"
  awk '{ print $1 " " $2 }' "$source_root/persist/breakglass/breakglass-ssh.pub.20260101T000000" \
    >"$HOME/expected-ssh-bg-pubkey"
  "$CRYPTID_MIGRATION_IMPORTER" import-ssh-breakglass "$CRYPTID_HOME" \
    "$source_root/vault" "$source_root/persist"
fi
printf '%s\n' "$fingerprint" >"$HOME/expected-pgp-fingerprint"
printf '%s\n' "$old_subkey" >"$HOME/old-pgp-subkey-fingerprint"
echo "Synthetic legacy primary: $fingerprint"
