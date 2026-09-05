"""Proof: the sign-and-verify round trips this plugin's `proof` verb rests on.

An SSH authentication key proves nothing by encrypting — it has no encryption mode. What
it does is sign a challenge a server names, and `ssh-keygen -Y sign` / `-Y verify` is that
operation reachable without a server (research cluster 3). So a lone credential's proof is:
sign fresh random bytes with the private half, verify the signature against the public half
alone, and refuse to believe a pair that cannot do it.

Where this stops resembling `plugin_age.roundtrip` is the *group* case, and the difference
is not incidental. An `authorized_keys` file is a disjunction of grants: each line lets one
key in on its own, and no operation exists that involves two of them at once. There is no
joint proof to run, only every member's own proof re-run against the line the merged file
actually carries — which is a real and useful question ("is every grant in this file live"),
but it is not age's "one ciphertext, every identity" and pretending otherwise would be a
proof that proves nothing.
"""

import secrets as _secrets
from pathlib import Path

from .. import generations
from ..home import Home
from . import scope, tool
from .constants import NAMESPACE, PAYLOAD_SIZE, PRINCIPAL, PRIVATE
from .errors import Refused


def allowed_signers(line: str) -> bytes:
    """The one-line allowed-signers list a verification is checked against.

    Patterned after `authorized_keys` but not the same format: a principal comes first,
    then the key's own type and blob. The comment is dropped deliberately — it is not part
    of the key and `ssh-keygen` would read it as another field here.
    """
    split = scope.fields(line)

    if split is None:
        raise Refused(f"not a public key line this plugin recognizes: {line.strip()!r}")

    key_type, blob, _comment = split

    return f"{PRINCIPAL} {key_type} {blob}\n".encode()


def sign(private: Path, payload: bytes) -> bytes:
    """Sign `payload` with the private half, reading it from a pipe and never a file.

    `-f` is a path because `ssh-keygen -Y sign` reads the private key twice and a pipe
    cannot answer twice — that path is the key already sitting in the open vault, so it
    costs nothing here. The payload itself never lands anywhere: `-` reads it from stdin
    and writes the signature to stdout.
    """
    return tool.run(
        ["ssh-keygen", "-Y", "sign", "-q", "-f", str(private), "-n", NAMESPACE, "-"],
        stdin=payload,
    )


def verify(line: str, payload: bytes, signature: bytes) -> None:
    """Check `signature` over `payload` against one public key line. Raises if it fails.

    Both of the paths `ssh-keygen -Y verify` demands are pipes under `/dev/fd`
    (`tool.as_paths`), so a proof leaves nothing on any filesystem, which is what
    docs/plugins.md asks of one.
    """
    with tool.as_paths(allowed_signers(line), signature) as (paths, fds):
        allowed, sig = paths
        tool.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                allowed,
                "-I",
                PRINCIPAL,
                "-n",
                NAMESPACE,
                "-s",
                sig,
            ],
            stdin=payload,
            pass_fds=fds,
        )


def round_trip(private: Path, line: str) -> tuple[bool, str]:
    """Sign fresh random bytes with the private half, verify them against the public one.

    The payload is drawn here, held in memory, and never written anywhere: a constant
    payload would make a passing proof forgeable by a stale signature lying around
    (docs/plugins.md#where-the-plaintext-goes).
    """
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        verify(line, payload, sign(private, payload))
    except Refused as error:
        return False, str(error)

    return True, "signed and verified a fresh random challenge with its own key"


def round_trip_members(
    lines: dict[str, str], home: Home, producers: dict[str, str] | None = None
) -> tuple[bool, str]:
    """Prove every member's grant, against the line the merged file itself carries.

    Deliberately not one shared operation: see this module's own docstring. Each member
    signs its own fresh challenge, because there is nothing for them to share.
    """
    for member, line in lines.items():
        producer = (producers or {}).get(member, member)
        secret = generations.current(scope.secret_artifact(home, producer))

        if secret is None or not (secret.path / PRIVATE).is_file():
            return False, f"member '{member}' has no private key to sign with"

        proved, reason = round_trip(secret.path / PRIVATE, line)

        if not proved:
            return False, f"member '{member}' could not prove its own line: {reason}"

    return True, f"every grant in the file signed and verified ({len(lines)})"
