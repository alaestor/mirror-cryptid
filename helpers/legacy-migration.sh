#!/usr/bin/env bash
# Offline, one-off migration helpers. Never invokes Cryptid apply or touches a token.
set -euo pipefail

usage() {
  echo "usage: $0 {import-pgp-primary|import-ssh-breakglass} HOME LEGACY_VAULT LEGACY_PERSIST" >&2
  exit 2
}

[[ $# == 4 ]] || usage
operation=$1
[[ $operation == import-pgp-primary || $operation == import-ssh-breakglass ]] || usage
home=$2
legacy_vault=$3
legacy_persist=$4
for arg in "$home" "$legacy_vault" "$legacy_persist"; do
  if [[ $(realpath -m -- "$arg") == / ]]; then
    echo 'refusing a filesystem-root argument' >&2
    exit 1
  fi
done

[[ -d $home && -d $home/private && ! -L $home/private ]] || {
  echo 'Cryptid home must have an open vault' >&2
  exit 1
}
[[ ! -L $home/public && (! -e $home/public || -d $home/public) ]] || {
  echo 'Cryptid public path must be a directory' >&2
  exit 1
}
mountpoint -q -- "$home/private" || {
  echo 'Cryptid private directory is not a mounted vault; refusing to write secrets' >&2
  exit 1
}
latest() {
  local prefix=$1 candidate='' selected='' LC_ALL=C
  shopt -s nullglob
  for candidate in "$prefix".*; do
    [[ ${candidate##*.} =~ ^[0-9]{8}T[0-9]{6}$ ]] || continue
    [[ -f $candidate && ! -L $candidate ]] || continue
    if [[ -z $selected || $candidate > $selected ]]; then
      selected=$candidate
    fi
  done
  [[ -n $selected ]] || {
    echo "no timestamped source for $prefix" >&2
    return 1
  }
  printf '%s\n' "$selected"
}

prepare() {
  local kind=$1
  name=$2
  secret_dir=$home/private/$kind/$name
  public_dir=$home/public/$kind/$name
  [[ ! -e $secret_dir && ! -L $secret_dir && ! -e $public_dir && ! -L $public_dir ]] || {
    echo "destination $name already exists; refusing to overwrite or add a generation" >&2
    exit 1
  }
  umask 077
  mkdir -p -- "${secret_dir%/*}"
  mkdir -- "$secret_dir"
  created_secret_dir=$secret_dir
  (
    umask 022
    mkdir -p -- "${public_dir%/*}"
    mkdir -- "$public_dir"
  )
  created_public_dir=$public_dir
  secret_stage=$(mktemp -d "$secret_dir/.staging.XXXXXXXX")
  public_stage=$(mktemp -d "$public_dir/.staging.XXXXXXXX")
}

cleanup() {
  if [[ -n ${gpg_home:-} && -d $gpg_home ]]; then
    GNUPGHOME=$gpg_home gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  fi
  [[ -z ${secret_stage:-} || ! -d $secret_stage ]] || rm -rf -- "$secret_stage" || true
  [[ -z ${public_stage:-} || ! -d $public_stage ]] || rm -rf -- "$public_stage" || true
  # A published or pre-existing generation must never be removed by cleanup.
  if [[ -n ${created_secret_dir:-} ]]; then
    rmdir -- "$created_secret_dir" 2>/dev/null || true
  fi
  if [[ -n ${created_public_dir:-} ]]; then
    rmdir -- "$created_public_dir" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

commit_pair() {
  local written generation
  written=$(date -u +%Y%m%dT%H%M%S)
  printf 'created: %s\n' "$written" >"$secret_stage/metadata"
  printf 'created: %s\n' "$written" >"$public_stage/metadata"
  generation="$written@1"
  [[ ! -e $secret_dir/$generation && ! -e $public_dir/$generation ]] || {
    echo 'generation name collision' >&2
    exit 1
  }
  # A crash between moves leaves a visible orphan for manual repair, not a rewrite.
  chmod 644 "$public_stage/metadata"
  chmod 755 "$public_stage"
  mv -- "$secret_stage" "$secret_dir/$generation"
  mv -- "$public_stage" "$public_dir/$generation"
  created_secret_dir=
  created_public_dir=
  echo "Imported $name as generation $generation"
}

import_ssh() {
  local private_source public_source derived derived_type derived_blob source_type='' source_blob=''
  local target_name=${CRYPTID_MIGRATION_SSH_BG:-Alaestor/ssh-resident-bg}
  private_source=$(latest "$legacy_vault/breakglass/breakglass-ssh")
  public_source=$(latest "$legacy_persist/breakglass/breakglass-ssh.pub")
  echo "Selected SSH private source: $private_source"
  echo "Selected SSH public source:  $public_source"
  prepare ssh "$target_name"
  cp -- "$private_source" "$secret_stage/key"
  chmod 600 "$secret_stage/key"
  derived=$(ssh-keygen -y -P '' -f "$secret_stage/key") || {
    echo 'legacy SSH private key cannot produce a public key without a passphrase' >&2
    exit 1
  }
  read -r derived_type derived_blob _ <<<"$derived"
  read -r source_type source_blob _ <"$public_source" || true
  [[ $derived_type == ssh-ed25519 && $derived_type == "$source_type" &&
    -n $derived_blob && $derived_blob == "$source_blob" ]] || {
      echo 'legacy SSH public file does not match its private key' >&2
      exit 1
    }
  printf '%s\n' "$derived" >"$public_stage/key.pub"
  chmod 644 "$public_stage/key.pub"
  commit_pair
}

sq_inspect() {
  sq --home none --key-store none --cert-store none inspect "$1"
}

pgp_fingerprint() {
  sq_inspect "$1" | awk '$1 == "Fingerprint:" && !seen++ { print $2 }'
}

import_pgp() {
  local private_source public_source count stubbed fingerprint source_fp imported_fp inspection
  local target_name=${CRYPTID_MIGRATION_PGP_PRIMARY:-Alaestor/pgp-primary}
  private_source=$(latest "$legacy_vault/pgp/pgp.key.asc")
  public_source=$(latest "$legacy_persist/pgp-cert/pgp.certificate.asc")
  echo "Selected PGP private source: $private_source"
  echo "Selected PGP public source:  $public_source"
  prepare pgp "$target_name"
  gpg_home=$secret_stage/gnupg
  mkdir -m 700 "$gpg_home"
  # Never let this disposable agent probe a connected hardware token.
  printf '%s\n' disable-scdaemon >"$gpg_home/gpg-agent.conf"
  local socket_name socket
  for socket_name in agent-socket agent-extra-socket agent-browser-socket; do
    socket=$(GNUPGHOME=$gpg_home gpgconf --list-dirs "$socket_name")
    # Linux sockaddr_un.sun_path includes its terminating NUL. Measure bytes.
    if (($(LC_ALL=C printf '%s' "$socket" | wc -c) >= 108)); then
      echo 'GPG agent socket path exceeds 107 bytes; no key imported. Choose a shorter mounted vault home; never move private staging outside the vault.' >&2
      exit 1
    fi
  done
  GNUPGHOME=$gpg_home gpgconf --launch gpg-agent || {
    echo 'GPG agent preflight failed; no key imported' >&2
    exit 1
  }
  local import_err
  if ! import_err=$(GNUPGHOME=$gpg_home gpg --quiet --batch --pinentry-mode loopback --passphrase '' \
    --import "$private_source" 2>&1); then
    if grep -Eiq 'bad passphrase|decryption failed|need passphrase|inappropriate ioctl' <<<"$import_err"; then
      echo 'legacy PGP private export appears to be passphrase-protected; unlock/strip the export passphrase inside the open vault first' >&2
    else
      printf '%s\n' "$import_err" >&2
    fi
    exit 1
  fi
  local listing
  listing=$(GNUPGHOME=$gpg_home gpg --batch --with-colons --list-secret-keys 2>/dev/null)
  count=$(awk -F: '$1 == "sec" && $15 == "+" { n++ } END { print n+0 }' <<<"$listing")
  stubbed=$(awk -F: '$1 == "sec" && $15 != "+" { n++ } END { print n+0 }' <<<"$listing")
  [[ $count == 1 && $stubbed == 0 ]] || {
    echo 'legacy PGP export must contain exactly one non-stubbed primary secret key (if passphrase-protected, remove the passphrase inside the open vault first)' >&2
    exit 1
  }
  fingerprint=$(awk -F: '$1 == "fpr" && !seen++ { print $10 }' <<<"$listing")
  source_fp=$(pgp_fingerprint "$public_source")
  [[ -n $fingerprint && $fingerprint == "$source_fp" ]] || {
    echo 'legacy PGP public certificate does not match the secret primary' >&2
    exit 1
  }

  # Old signing/decryption subkeys remain in the legacy backup and on the old token.
  # The new primary artifact must contain no old subkeys: Cryptid's new subkey
  # landing identifies a key by purpose, and an old one would be ambiguous.
  local export_err
  if ! export_err=$(GNUPGHOME=$gpg_home gpg --batch --armor --pinentry-mode loopback --passphrase '' \
    --export-filter 'drop-subkey=fpr -n' --export-secret-keys "$fingerprint" \
    2>&1 >"$secret_stage/key.pgp"); then
    if grep -Eiq 'bad passphrase|decryption failed|need passphrase' <<<"$export_err"; then
      echo 'legacy PGP secret key is passphrase-protected; remove its passphrase inside the open vault before importing' >&2
    else
      printf '%s\n' "$export_err" >&2
    fi
    exit 1
  fi
  [[ -s $secret_stage/key.pgp ]] || {
    echo 'filtered PGP primary export is empty' >&2
    exit 1
  }
  inspection=$(sq_inspect "$secret_stage/key.pgp")
  if [[ $inspection == *Subkey:* ]] ||
    ! grep -Eq '^[[:space:]]*Key flags: certification[[:space:]]*$' <<<"$inspection"; then
    echo 'filtered PGP key is not a certification-only primary' >&2
    exit 1
  fi
  sq --home none --key-store none --cert-store none key delete \
    --cert-file "$secret_stage/key.pgp" --output "$public_stage/cert.pgp"
  if sq --home none --key-store none --cert-store none packet dump "$public_stage/cert.pgp" |
    grep -Eq 'Secret-Key|Secret-Subkey'; then
    echo 'derived PGP public certificate unexpectedly contains secret key material' >&2
    exit 1
  fi
  imported_fp=$(pgp_fingerprint "$public_stage/cert.pgp")
  [[ $imported_fp == "$fingerprint" ]] || {
    echo 'filtered PGP primary changed fingerprint' >&2
    exit 1
  }
  inspection=$(sq_inspect "$public_stage/cert.pgp")
  if [[ $inspection == *Subkey:* ]]; then
    echo 'filtered PGP primary still contains a subkey' >&2
    exit 1
  fi
  GNUPGHOME=$gpg_home gpgconf --kill gpg-agent
  rm -rf -- "$gpg_home"
  chmod 644 "$public_stage/cert.pgp"
  commit_pair
  echo "Preserved PGP primary fingerprint $fingerprint; old subkeys remain only in legacy material"
}

case $operation in
import-ssh-breakglass) import_ssh ;;
import-pgp-primary) import_pgp ;;
esac
