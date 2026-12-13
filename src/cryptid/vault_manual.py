"""Standalone, fail-stopping native vault recipes. No Python at recovery time."""

from pathlib import Path

from .manual import Command

LOCK = """\
umask 077
root=$1
private=$root/private
exec 9>"$root/.mutation.lock"
flock -n 9
"""

STAGE = """\
vault=$root/vault
mkdir -p -- "$vault"
stage=$(mktemp -d "$vault/.manual.XXXXXX")
retained=$stage
trap 'if [ "$?" -ne 0 ]; then
    printf "Recovery stopped; inspect working data retained at %s before retrying\\n" "$retained" >&2
fi' 0
"""

PUBLISH = """\
number=0
for entry in "$vault"/*@*; do
    [ -d "$entry" ] || continue
    sequence=${entry##*@}
    case $sequence in ''|*[!0-9]*) continue ;; esac
    if [ "$sequence" -gt "$number" ]; then number=$sequence; fi
done
number=$((number + 1))
written=$(date -u +%Y%m%dT%H%M%S)
destination=$vault/$written@$number
test ! -e "$destination"
printf 'created: %s\\n' "$written" >"$stage/metadata"
mv -T -- "$stage" "$destination"
test ! -e "$stage"
retained=$destination
test -s "$destination/$filename"
test -s "$destination/metadata"
sync -f -- "$vault"
printf 'Published %s\\n' "$destination"
"""

LUKS_PRIVILEGE = """\
as_root() {
    if [ "$(id -u)" = 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}
"""


def command(
    script: str, root: Path, *arguments: str, pipefail: bool = False
) -> Command:
    shell = ("bash", "-euo", "pipefail", "-c") if pipefail else ("sh", "-eu", "-c")
    return Command((*shell, LOCK + script, "vault-recovery", str(root), *arguments))


def age_open(root: Path, container: Path) -> Command:
    return command(
        """\
test ! -e "$private"
test ! -L "$private"
stage=$(mktemp -d "$root/.vault-open.XXXXXX")
trap 'if [ "$?" -ne 0 ]; then
    printf "Recovery stopped; working data retained at %s\\n" "$stage" >&2
fi' 0
mkdir -m 700 -- "$stage/private"
age --decrypt "$2" | tar --ignore-zeros --no-same-owner -xpf - -C "$stage/private"
chmod -R go-rwx -- "$stage/private"
chmod 700 -- "$stage/private"
mv -T -- "$stage/private" "$private"
rmdir -- "$stage"
""",
        root,
        str(container),
        pipefail=True,
    )


def age_close(root: Path) -> Command:
    return command(
        """\
test -d "$private"
test ! -L "$private"
"""
        + STAGE
        + """\
filename=vault.age
# Keep age's terminal input separate from the archive pipe.
exec 3<&0
tar -cf - -C "$private" . | age --passphrase -o "$stage/$filename" /proc/self/fd/4 4<&0 0<&3
exec 3<&-
age --decrypt "$stage/$filename" >/dev/null
"""
        + PUBLISH
        + """\
rm -rf -- "$private"
""",
        root,
        pipefail=True,
    )


def luks_open(root: Path, container: Path, mapper: str) -> Command:
    return command(
        LUKS_PRIVILEGE
        + """\
working=$root/.vault-work/vault.img
test ! -e "$working"
test ! -L "$working"
test ! -e "$private"
test ! -L "$private"
test ! -e "/dev/mapper/$3"
mkdir -p -- "$root/.vault-work"
cp --reflink=auto -- "$2" "$working"
chmod 600 -- "$working"
cmp -- "$2" "$working"
as_root cryptsetup open "$working" "$3"
mkdir -m 700 -- "$private"
as_root mount "/dev/mapper/$3" "$private"
as_root chmod 700 -- "$private"
""",
        root,
        str(container),
        mapper,
    )


def luks_close(root: Path, mapper: str) -> Command:
    return command(
        LUKS_PRIVILEGE
        + """\
working=$root/.vault-work/vault.img
mapper=$2
test -f "$working"
test ! -L "$working"
if [ -e "/dev/mapper/$mapper" ]; then
    backing=$(as_root env LC_ALL=C cryptsetup status "$mapper" | awk '$1 == "device:" {print $2}')
    attached=$(as_root losetup -j "$working" --noheadings --raw --output NAME)
    if [ -z "$backing" ] || [ "$backing" != "$attached" ]; then
        printf '%s\\n' "Mapper backing mismatch: cryptsetup reports $backing, working image uses $attached" >&2
        exit 1
    fi
fi
if mountpoint -q "$private"; then
    if [ ! -e "/dev/mapper/$mapper" ]; then
        printf '%s\\n' "Vault mount mismatch: $private is mounted, but /dev/mapper/$mapper does not exist" >&2
        exit 1
    fi
    mounted=$(findmnt -rn -M "$private" -o MAJ:MIN)
    expected=$(lsblk -dnr -o MAJ:MIN "/dev/mapper/$mapper")
    if [ -z "$mounted" ] || [ "$mounted" != "$expected" ]; then
        printf '%s\\n' "Vault mount mismatch: mounted device is $mounted, mapper is $expected" >&2
        exit 1
    fi
    as_root umount "$private"
fi
if [ -e "/dev/mapper/$mapper" ]; then as_root cryptsetup close "$mapper"; fi
as_root cryptsetup isLuks "$working"
"""
        + STAGE
        + """\
filename=vault.img
cp --reflink=auto -- "$working" "$stage/$filename"
cmp -- "$working" "$stage/$filename"
"""
        + PUBLISH
        + """\
cmp -- "$working" "$destination/$filename"
rm -f -- "$working"
rmdir -- "$root/.vault-work"
if [ -d "$private" ]; then rmdir -- "$private"; fi
""",
        root,
        mapper,
    )
