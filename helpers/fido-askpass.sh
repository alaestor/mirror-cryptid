#!/usr/bin/env bash
# OpenSSH captures stdout. Prompts go only to the controlling terminal.
set -euo pipefail
case ${1:-} in
*'PIN for '*) ;;
*)
  echo 'FIDO askpass refuses a non-PIN request; inspect the active operation' >&2
  exit 1
  ;;
esac
if ! { exec 3<>/dev/tty; } 2>/dev/null; then
  echo 'FIDO PIN requires a controlling terminal; cancel and run the ceremony in a terminal' >&2
  exit 1
fi
terminal_state=$(stty -g <&3)
trap 'stty "$terminal_state" <&3' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Disable echo before announcing readiness: input can arrive as soon as the
# operator sees the prompt, before read itself starts.
stty -echo <&3
printf '%s\n' 'Current FIDO PIN (not PIV). Wrong values spend retries; cancel rather than guess.' >&3
printf '%s' 'FIDO PIN: ' >&3
if ! IFS= read -r -u 3 pin; then
  printf '\n%s\n' 'FIDO PIN entry cancelled' >&3
  exit 1
fi
printf '\n' >&3
[[ -n $pin ]] || exit 1
printf '%s\n' "$pin"
unset pin
