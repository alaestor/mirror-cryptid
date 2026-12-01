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
trap 'if [ "$?" -ne 0 ]; then
    printf "Recovery stopped; working data retained at %s\\n" "$stage" >&2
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
test -s "$destination/$filename"
test -s "$destination/metadata"
printf 'Published %s\\n' "$destination"
"""


def command(script: str, root: Path, *arguments: str) -> Command:
    return Command(
        ("sh", "-eu", "-c", LOCK + script, "vault-recovery", str(root), *arguments)
    )


def age_open(root: Path, container: Path) -> Command:
    return command(
        """\
test ! -e "$private"
stage=$(mktemp -d "$root/.vault-open.XXXXXX")
trap 'if [ "$?" -ne 0 ]; then
    printf "Recovery stopped; working data retained at %s\\n" "$stage" >&2
fi' 0
age --decrypt -o "$stage/vault.tar" "$2"
mkdir -m 700 -- "$stage/private"
tar -xpf "$stage/vault.tar" -C "$stage/private"
chmod -R go-rwx -- "$stage/private"
mv -T -- "$stage/private" "$private"
rm -f -- "$stage/vault.tar"
rmdir -- "$stage"
""",
        root,
        str(container),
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
tar -cf "$stage/vault.tar" -C "$private" .
age --passphrase -o "$stage/$filename" "$stage/vault.tar"
age --decrypt -o "$stage/check.tar" "$stage/$filename"
cmp -- "$stage/vault.tar" "$stage/check.tar"
rm -f -- "$stage/vault.tar" "$stage/check.tar"
"""
        + PUBLISH
        + """\
rm -rf -- "$private"
""",
        root,
    )


def luks_open(root: Path, container: Path, mapper: str) -> Command:
    return command(
        """\
working=$root/.vault-work/vault.img
test ! -e "$working"
test ! -e "$private"
test ! -e "/dev/mapper/$3"
mkdir -p -- "$root/.vault-work"
cp --reflink=auto -- "$2" "$working"
chmod 600 -- "$working"
cmp -- "$2" "$working"
sudo cryptsetup open "$working" "$3"
mkdir -m 700 -- "$private"
sudo mount "/dev/mapper/$3" "$private"
""",
        root,
        str(container),
        mapper,
    )


def luks_close(root: Path, mapper: str) -> Command:
    return command(
        """\
working=$root/.vault-work/vault.img
mapper=$2
test -f "$working"
test ! -L "$working"
if [ -e "/dev/mapper/$mapper" ]; then
    backing=$(sudo env LC_ALL=C cryptsetup status "$mapper" | awk '$1 == "device:" {print $2}')
    attached=$(sudo losetup -j "$working" --noheadings --raw --output NAME)
    if [ -z "$backing" ] || [ "$backing" != "$attached" ]; then
        printf '%s\\n' "Mapper backing mismatch: cryptsetup reports $backing, working image uses $attached" >&2
        exit 1
    fi
fi
if mountpoint -q "$private"; then
    mounted=$(findmnt -rn -M "$private" -o MAJ:MIN)
    expected=$(lsblk -dnr -o MAJ:MIN "/dev/mapper/$mapper")
    if [ -z "$mounted" ] || [ "$mounted" != "$expected" ]; then
        printf '%s\\n' "Vault mount mismatch: mounted device is $mounted, mapper is $expected" >&2
        exit 1
    fi
    sudo umount "$private"
fi
if [ -e "/dev/mapper/$mapper" ]; then sudo cryptsetup close "$mapper"; fi
sudo cryptsetup isLuks "$working"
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
