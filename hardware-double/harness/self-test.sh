#!/usr/bin/env bash
# Proves the isolation harness rather than asserting it. Every claim here is
# the one 04's task list actually asks for:
#
#   - a token-enumerating command finds nothing while the double is not
#     running (host pcscd is unreachable, and nothing has replaced it yet)
#   - once the double is running, the only reader present is its own
#     virtual one
#
# HARNESS_RUN names the runner (hardware-double-harness) to test against.
set -euo pipefail

: "${HARNESS_RUN:?HARNESS_RUN must be set by the Nix wrapper}"

report_skip() {
  printf 'SKIP: %s\n' "$1"
  exit 77
}

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

probe_status=0
host_network=$(readlink /proc/self/ns/net)
# shellcheck disable=SC2016
probe_output=$(HARNESS_START_PCSCD=0 "$HARNESS_RUN" -- bash -euc '
  test "$PPID" -eq 1
  test ! -e /dev/bus/usb
  test ! -e /dev/usb
  if compgen -G "/dev/hidraw*" > /dev/null; then exit 1; fi
  test ! -e /sys/bus/usb
  test ! -e /sys/class/hidraw
  test ! -S /run/pcscd/pcscd.comm
  test "$(readlink /proc/self/ns/net)" != "$1"
' bash "$host_network" 2>&1) || probe_status=$?
if [ "$probe_status" -eq 77 ]; then
  report_skip "unprivileged user namespaces are unavailable ($probe_output)"
elif [ "$probe_status" -ne 0 ]; then
  fail "the harness itself failed to come up: $probe_output"
fi

# Claim one: nothing is reachable while the double is not running. There is no
# daemon on the other end of /run/pcscd/pcscd.comm at all, so the client sees
# an empty reader list rather than an error -- the absence of any reader,
# host's included, is exactly the property under test.
without_output=$(HARNESS_START_PCSCD=0 "$HARNESS_RUN" -- opensc-tool --list-readers 2>&1) ||
  true
if printf '%s' "$without_output" | grep -qi 'Yubico YubiKey'; then
  fail "a virtual reader was visible with the double not running: $without_output"
fi
if ! printf '%s' "$without_output" | grep -qi 'No smart card readers found'; then
  fail "expected no readers with the double not running, got: $without_output"
fi

# Claim two: once the double is running, the only reader present is its own.
# `opensc-tool --list-readers` prints a two-line header and then one numbered
# row per PC/SC slot; vpcd's own config exposes two slots ("Yubico YubiKey
# OTP+FIDO+CCID 00 00" and "00 01") of the *same* reader (`FRIENDLYNAME` overridden by
# `flake-module.nix`'s `readerConfDir`, not vpcd's own default "Virtual PCD" --
# plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr.md), so the claim is that
# every row names it, not that there is exactly one row.
with_output=$("$HARNESS_RUN" -- opensc-tool --list-readers)
reader_rows=$(printf '%s\n' "$with_output" | grep -E '^[0-9]+ ')
if [ -z "$reader_rows" ]; then
  fail "expected at least one reader with the double running, found none: $with_output"
fi
if printf '%s\n' "$reader_rows" | grep -qvi 'Yubico YubiKey'; then
  fail "a reader other than the double's own virtual one was present: $with_output"
fi

printf 'PASS: host unreachable without the double, only the virtual reader with it\n'
