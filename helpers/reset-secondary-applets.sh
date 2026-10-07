#!/usr/bin/env bash
# Destructive, operator-run step for promoting the disposable test token.
set -euo pipefail

expected_serial=33205814
[[ $# == 1 && $1 == "$expected_serial" ]] || {
  echo "usage: $0 $expected_serial" >&2
  exit 2
}

mapfile -t attached < <(ykman list --serials)
[[ ${#attached[@]} == 1 && ${attached[0]} == "$expected_serial" ]] || {
  echo "refusing reset: only YubiKey $expected_serial may be attached" >&2
  exit 1
}

echo "This destroys FIDO2/U2F, PIV, and OpenPGP state on YubiKey $expected_serial."
echo 'It does not reset OTP, OATH, or other applets.'
read -r -p "Type RESET $expected_serial to proceed: " confirmation
[[ $confirmation == "RESET $expected_serial" ]] || {
  echo 'reset cancelled' >&2
  exit 1
}

# FIDO reset may require unplug/reinsert and touch. Abort on any failure: a partial
# reset needs inspection before resuming, never an automatic retry of later applets.
ykman --device "$expected_serial" fido reset
ykman --device "$expected_serial" piv reset --force
ykman --device "$expected_serial" openpgp reset --force
echo "Reset FIDO2/U2F, PIV, and OpenPGP on $expected_serial"
