#!/usr/bin/env bash
# Runs inside the freshly unshared namespaces. Establishes the double's
# private device tree and loopback before starting the double's own pcscd, then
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

case "$start_pcscd" in
0 | 1) ;;
*)
  printf 'isolate.sh: START_PCSCD must be 0 or 1, got %s\n' "$start_pcscd" >&2
  exit 2
  ;;
esac

# /run/current-system has to be resolved before it is shadowed -- once the
# tmpfs is mounted there is nothing left at that path to resolve.
current_system=""
if [ -e /run/current-system ]; then
  current_system=$(readlink -f /run/current-system)
fi

mount -t tmpfs -o mode=0755 none /run
uid=$(id -u)
mkdir -p /run/pcscd /run/user
mkdir -m 0700 "/run/user/$uid"
XDG_RUNTIME_DIR="/run/user/$uid"
export XDG_RUNTIME_DIR
if [ -n "$current_system" ]; then
  ln -s "$current_system" /run/current-system
fi

# Preserve only basic character devices, never host hardware or PTYs. Bind
# them rather than using mknod, which is forbidden in a user namespace.
mkdir /run/base-devices
for device in null zero full random urandom tty; do
  touch "/run/base-devices/$device"
  mount --bind "/dev/$device" "/run/base-devices/$device"
done
mount -t tmpfs -o mode=0755 none /dev
for device in null zero full random urandom tty; do
  touch "/dev/$device"
  mount --bind "/run/base-devices/$device" "/dev/$device"
  umount "/run/base-devices/$device"
  rm "/run/base-devices/$device"
done
rmdir /run/base-devices
mkdir /dev/pts
mkdir -m 1777 /dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=0600 none /dev/pts
ln -s pts/ptmx /dev/ptmx
ln -s /proc/self/fd /dev/fd
ln -s fd/0 /dev/stdin
ln -s fd/1 /dev/stdout
ln -s fd/2 /dev/stderr
# A private device tree and sysfs cover future hotplug, not just devices
# that happened to be present at startup. Nix's build sandbox omits /sys.
if [ -d /sys ]; then
  mount -t tmpfs -o mode=0555,ro none /sys
fi
ip link set dev lo up
export PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm

pcscd_pid=""
child_pid=""
cleanup() {
  if [ -n "$child_pid" ] && kill -0 "$child_pid" 2>/dev/null; then
    kill "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
  fi
  if [ -n "$pcscd_pid" ] && kill -0 "$pcscd_pid" 2>/dev/null; then
    kill "$pcscd_pid" 2>/dev/null || true
    for ((i = 0; i < 20; i++)); do
      kill -0 "$pcscd_pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$pcscd_pid" 2>/dev/null; then
      kill -KILL "$pcscd_pid" 2>/dev/null || true
    fi
    wait "$pcscd_pid" 2>/dev/null || true
  fi
}
forward_signal() {
  local sig=$1 code=$2
  if [ -n "$child_pid" ]; then
    kill -s "$sig" "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'forward_signal HUP 129' HUP
trap 'forward_signal INT 130' INT
trap 'forward_signal TERM 143' TERM

if [ "$start_pcscd" = "1" ]; then
  PCSCLITE_HP_DROPDIR=$empty_dropdir pcscd -f -i --disable-polkit -c "$reader_conf_dir" \
    >/run/pcscd/log 2>&1 &
  pcscd_pid=$!

  socket_ready=0
  for ((i = 0; i < 50; i++)); do
    if [ -S /run/pcscd/pcscd.comm ]; then
      socket_ready=1
      break
    fi
    kill -0 "$pcscd_pid" 2>/dev/null || break
    sleep 0.1
  done
  if [ "$socket_ready" -ne 1 ]; then
    printf '%s\n' 'isolate.sh: the double'\''s pcscd never opened its socket' >&2
    cat /run/pcscd/log >&2
    exit 1
  fi
fi

# Wait as the namespace's init so signal traps run without waiting for the
# foreground program to return. Reset INT/QUIT disposition before exec so the
# child does not inherit SIG_IGN from `&`, and keep its stdin for interactive PINs.
(
  trap - INT QUIT
  exec "$@"
) <&0 &
child_pid=$!
wait "$child_pid"
