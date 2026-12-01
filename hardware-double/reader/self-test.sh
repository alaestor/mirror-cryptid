#!/usr/bin/env bash
# Opt-in, explicitly non-gating (plan/07-hardware-simulation/06-the-virtual-reader.md task
# 3): drives the real pinned `oct` and `ykman` -- unmodified -- against the double's own
# virtual reader, inside 04's isolation namespace, and asserts the three claims tier one
# cannot make end to end through the real tools rather than only against 05's responder
# interface. Never wired into checks.unit; its absence from CI is a recorded skip (exit
# 77, same as the harness's own run.sh), not a silent pass.
#
# HARNESS_RUN names the isolation harness (04); READER_RUN names the vpcd wire client
# (this task). Both are set by the Nix wrapper.
set -euo pipefail

: "${HARNESS_RUN:?HARNESS_RUN must be set by the Nix wrapper}"
: "${READER_RUN:?READER_RUN must be set by the Nix wrapper}"

# "Yubico YubiKey OTP+FIDO+CCID 00 00", specifically: 04's `pcscd` always exposes two
# vpcd slots (00 and 01), only the first of which this double's reader client actually
# serves (see client.py's own module docstring on why only port 35963/slot 0 is used) --
# a bare "Yubico YubiKey OTP+FIDO+CCID" substring matches both and `ykman -r`/`--card`
# reject an ambiguous match. The name itself (not "Virtual PCD") is
# `flake-module.nix`'s `readerConfDir`, per
# plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr.md.
READER_NAME="Yubico YubiKey OTP+FIDO+CCID 00 00"

report_skip() {
  printf 'SKIP: %s\n' "$1"
  exit 77
}

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

# Runs COMMAND inside the harness, with the reader already connected in front of it. Each
# call to `run` is its own isolation namespace, its own `pcscd`, and its own `Card()` --
# 05's applet state does not survive from one `run` call to the next -- so every claim
# below that depends on state changing across multiple real-tool invocations (a PIN
# changed and then verified, a retry counter walked down to blocked, a reset that only
# succeeds once both counters are blocked) is driven as one shell script inside a single
# `run` call, not as several `run` calls in sequence. Both tools are pointed at the reader
# by name (`-r`/`--card`) rather than relying on either's own device-discovery heuristics,
# even though `ykman`'s own heuristic (matching the reader's name against "yubico
# yubikey", not the ATR -- see client.py's own docstring) now would find this double too,
# since plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr.md: naming a
# specific reader stays deterministic where discovery would depend on nothing else being
# plugged in.
run() {
  "$HARNESS_RUN" -- "$READER_RUN" -- "$@"
}

probe_status=0
probe_output=$(run true 2>&1) || probe_status=$?
if [ "$probe_status" -eq 77 ]; then
  report_skip "unprivileged user namespaces are unavailable ($probe_output)"
elif [ "$probe_status" -ne 0 ]; then
  fail "the harness itself failed to come up: $probe_output"
fi

logs=$(mktemp -d)
trap 'rm -rf -- "$logs"' EXIT

# Claim, discovery: `ykman list --serials` -- addressing no reader by name at all, unlike
# every other claim in this file -- reports the declared serial, proving `ykman`'s own
# reader-name-based discovery
# (plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr.md) actually finds this
# double, not merely that a reader named for it can be driven directly.
serials_log=$logs/ykman-serials.log
if ! run ykman list --serials >"$serials_log" 2>&1; then
  cat "$serials_log" >&2
  fail "ykman list --serials failed against the double"
fi
if ! grep -q '^12345678$' "$serials_log"; then
  cat "$serials_log" >&2
  fail "ykman list --serials did not report the double's declared serial"
fi
printf 'PASS: ykman'\''s own reader-name discovery finds the double and reports its serial\n'

# Verify that ykman reads the Management applet's DeviceInfo, not just the serial.
info_log=$logs/ykman-info.log
if ! run ykman --device 12345678 info >"$info_log" 2>&1; then
  cat "$info_log" >&2
  fail "ykman info failed against double"
fi
if ! grep -qxF 'Firmware version: 5.4.3' "$info_log"; then
  cat "$info_log" >&2
  fail "ykman info did not read the double's firmware from DeviceInfo"
fi
printf 'PASS: DeviceInfo discovery reports firmware\n'

# Claim, OpenPGP: a VERIFY/CHANGE REFERENCE DATA sequence through the real `oct` leaves
# the applet's admin PIN changed, and a subsequent factory-reset puts it back -- the
# "reset destroys key material" claim's PIN-half, driven by the real tool rather than the
# responder's own interface (05 already covers that half). Changing the PIN a second time
# (only possible if the first change actually stuck) is what proves persistence, not just
# that `oct` accepted the first command.
openpgp_log=$logs/oct-openpgp.log
if ! run bash -c '
  set -euo pipefail
  ident=$(oct list --idents-only | head -n1)
  [ -n "$ident" ] || { echo "no OpenPGP applet found"; exit 1; }
  oct pin --card "$ident" set-admin \
    --admin-pin-old <(printf "12345678") --admin-pin-new <(printf "99999999")
  oct pin --card "$ident" set-admin \
    --admin-pin-old <(printf "99999999") --admin-pin-new <(printf "11111111")
  oct system factory-reset --card "$ident"
  oct pin --card "$ident" set-admin \
    --admin-pin-old <(printf "12345678") --admin-pin-new <(printf "11111111")
' >"$openpgp_log" 2>&1; then
  cat "$openpgp_log" >&2
  fail "the OpenPGP admin-PIN-change/factory-reset sequence did not hold through the real tool"
fi
printf 'PASS: oct pin set-admin changed the double'\''s admin PIN through the real tool, and factory-reset restored the default\n'

# Claim, PIV: VERIFY with a wrong PIN through the real `ykman` decrements and eventually
# blocks the retry counter, and reset (which requires both the PIN's and the PUK's retry
# counters blocked) then restores the default PIN -- the "retry counters have no oct path,
# stay on ykman" and "reset destroys key material" claims 03/06 both flag as open empirical
# questions, exercised here through the real tool rather than asserted against the
# responder directly.
piv_log=$logs/ykman-piv.log
if ! run bash -c '
  set -euo pipefail
  pin_blocked=0
  for _ in 1 2 3 4; do
    out=$(ykman -r "'"$READER_NAME"'" piv access change-pin \
        --pin 000000 --new-pin 000000 2>&1) || true
    printf "%s\n" "$out"
    if printf "%s\n" "$out" | grep -qi blocked; then
      pin_blocked=1
      break
    fi
  done
  [ "$pin_blocked" -eq 1 ] || { echo "PIN never reported blocked"; exit 1; }

  puk_blocked=0
  for _ in 1 2 3 4; do
    out=$(ykman -r "'"$READER_NAME"'" piv access unblock-pin \
        --puk 00000000 --new-pin 000000 2>&1) || true
    printf "%s\n" "$out"
    if printf "%s\n" "$out" | grep -qi blocked; then
      puk_blocked=1
      break
    fi
  done
  [ "$puk_blocked" -eq 1 ] || { echo "PUK never reported blocked"; exit 1; }

  ykman -r "'"$READER_NAME"'" piv reset -f
  ykman -r "'"$READER_NAME"'" piv access change-pin --pin 123456 --new-pin 654321

  # Both the factory 3DES key and the replacement AES-192 key are fixture values.
  default=010203040506070801020304050607080102030405060708
  aes=121012101210121012101210121012101210121012101210
  ykman -r "'"$READER_NAME"'" piv access change-management-key \
    --algorithm AES192 --management-key "$default" --new-management-key "$aes"
  ykman -r "'"$READER_NAME"'" piv keys generate \
    --algorithm ECCP256 --management-key "$aes" 9a -
' >"$piv_log" 2>&1; then
  cat "$piv_log" >&2
  fail "the PIV retry-counter-block/reset sequence did not hold through the real tool"
fi
if ! grep -qi blocked "$piv_log"; then
  cat "$piv_log" >&2
  fail "the PIV sequence succeeded but never actually reported a blocked counter -- check the log"
fi
printf 'PASS: repeated wrong PINs/PUKs through ykman blocked the double'\''s PIV retry counters, and reset restored the defaults\n'
printf 'PASS: ykman authenticated with the replacement AES-192 management key\n'

printf 'PASS: the three claims tier one cannot make hold end to end through oct/ykman\n'
