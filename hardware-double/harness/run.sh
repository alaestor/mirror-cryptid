#!/usr/bin/env bash
# The one way into tier two. Isolates mounts, networking, and processes in an
# unprivileged user namespace, brings up the double's
# own pcscd holding only a vpcd reader, then runs COMMAND inside it.
#
# HARNESS_READER_CONF_DIR and HARNESS_EMPTY_DROPDIR are baked in at build
# time by the flake-parts module that wraps this script; HARNESS_ISOLATE names
# the isolate.sh this script runs against.
#
# Usage: hardware-double-harness -- COMMAND [ARGS...]
#
# Exit 77 means unprivileged user namespaces are unavailable on this
# machine -- report it as a recorded skip, never as a pass or a failure.
set -euo pipefail

usage() {
  printf '%s\n' 'usage: hardware-double-harness -- COMMAND [ARGS...]' >&2
}

if [ "$#" -eq 0 ]; then
  usage
  exit 2
fi
if [ "$1" = "--" ]; then
  shift
fi
if [ "$#" -eq 0 ]; then
  usage
  exit 2
fi

: "${HARNESS_READER_CONF_DIR:?HARNESS_READER_CONF_DIR must be set by the Nix wrapper}"
: "${HARNESS_EMPTY_DROPDIR:?HARNESS_EMPTY_DROPDIR must be set by the Nix wrapper}"
: "${HARNESS_ISOLATE:?HARNESS_ISOLATE must be set by the Nix wrapper}"
# Set to 0 only by the self-test, to prove a command finds nothing while the
# double itself is not running. Every other caller wants the default.
: "${HARNESS_START_PCSCD:=1}"

if ! unshare --user --map-root-user true >/dev/null 2>&1; then
  printf '%s\n' \
    'hardware-double-harness: unprivileged user namespaces are unavailable; skip' >&2
  exit 77
fi

exec unshare --user --map-root-user --mount --propagation private --net \
  --pid --fork --mount-proc --forward-signals --kill-child -- \
  "$HARNESS_ISOLATE" "$HARNESS_READER_CONF_DIR" "$HARNESS_EMPTY_DROPDIR" \
  "$HARNESS_START_PCSCD" "$@"
