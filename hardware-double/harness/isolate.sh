#!/usr/bin/env bash
# Runs inside the freshly unshared user+mount namespace. Establishes the
# double's private /run and /dev before starting the double's own pcscd, then
# runs the caller's command and tears the daemon down again. Never invoked
# directly -- see run.sh, which is the actual entry point.
set -euo pipefail

if [ "$#" -lt 4 ]; then
  printf '%s\n' \
    'isolate.sh: expected READER_CONF_DIR EMPTY_DROPDIR START_PCSCD COMMAND...' >&2
  exit 2
fi

reader_conf_dir=$1
empty_dropdir=$2
start_pcscd=$3
shift 3

# /run/current-system has to be resolved before it is shadowed -- once the
# tmpfs is mounted there is nothing left at that path to resolve.
current_system=""
if [ -e /run/current-system ]; then
  current_system=$(readlink -f /run/current-system)
fi

mount -t tmpfs -o mode=0755 none /run
mkdir -p /run/pcscd "/run/user/$(id -u)"
if [ -n "$current_system" ]; then
  ln -s "$current_system" /run/current-system
fi

# Conditional on the path existing: a machine with no USB passthrough has
# neither of these, and that is the harness having less to hide.
if [ -e /dev/bus/usb ]; then
  mount -t tmpfs none /dev/bus/usb
fi
for hidraw in /dev/hidraw*; do
  [ -e "$hidraw" ] || continue
  mount --bind /dev/null "$hidraw"
done

pcscd_pid=""
if [ "$start_pcscd" = "1" ]; then
  PCSCLITE_HP_DROPDIR=$empty_dropdir pcscd -f -i --disable-polkit -c "$reader_conf_dir" \
    >/dev/null 2>&1 &
  pcscd_pid=$!

  socket_ready=0
  for _ in $(seq 1 50); do
    if [ -S /run/pcscd/pcscd.comm ]; then
      socket_ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$socket_ready" -ne 1 ]; then
    kill "$pcscd_pid" 2>/dev/null || true
    wait "$pcscd_pid" 2>/dev/null || true
    printf '%s\n' 'isolate.sh: the double'\''s pcscd never opened its socket' >&2
    exit 1
  fi
fi

set +e
"$@"
status=$?
set -e

if [ -n "$pcscd_pid" ]; then
  kill "$pcscd_pid" 2>/dev/null || true
  wait "$pcscd_pid" 2>/dev/null || true
fi
exit "$status"
