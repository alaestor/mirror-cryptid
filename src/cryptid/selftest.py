"""Exercise the pinned tool surface against synthetic material.

`selftest` answers one question: do the binaries this build pinned still behave the way
cryptid's code assumes? It never touches a real credential — every key it generates is
throwaway and dies with the temporary directory. `verify` asks whether a real artifact
matches what was declared, and `proof` asks whether a real credential works; both are
different questions.

Each check reports pass, fail, or unreachable, and only a `fail` fails the run. A check
that needs a token reports unreachable when none is attached, which is an operational
condition rather than a CI mode: one set of checks runs everywhere and the environment
decides what is reachable.
"""

import json
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from . import cards, fd_paths

# The `oct` JSON output version requested via `--output-version` and parsed by cryptid.
OCT_OUTPUT_VERSION = cards.OCT_OUTPUT_VERSION

FINGERPRINT = re.compile(r"\bFingerprint:\s*([0-9A-F]{40})\b")

MESSAGE = b"cryptid selftest\n"


class Status(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNREACHABLE = "unreachable"


class Unreachable(Exception):
    """The check cannot run here — no token, no reader, nothing to exercise."""


class Failed(Exception):
    """The pinned tool did not behave the way cryptid assumes."""


@dataclass(frozen=True)
class Result:
    name: str
    status: Status
    detail: str


def run(argv: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess:
    """Invoke a pinned tool. A tool that is missing or fails is a `fail`, not a crash."""
    try:
        completed = subprocess.run(argv, input=stdin, capture_output=True)
    except OSError as error:
        raise Failed(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        stderr = completed.stderr.decode(errors="replace").strip()
        raise Failed(f"{' '.join(argv)} exited {completed.returncode}: {stderr}")

    return completed


def sq(
    work: Path, *args: str, stdin: bytes | None = None
) -> subprocess.CompletedProcess:
    """`sq` with an explicit, ephemeral home — never a tool's implicit default state."""
    home = work / "sq-home"
    home.mkdir(exist_ok=True)
    return run(["sq", "--home", str(home), *args], stdin=stdin)


def sq_material(work: Path) -> tuple[Path, Path]:
    """A throwaway key and its certificate, generated once per run."""
    key, cert = work / "sq-key.pgp", work / "sq-cert.pgp"

    if not key.exists():
        sq(
            work,
            "key",
            "generate",
            "--without-password",
            "--own-key",
            "--name",
            "cryptid selftest",
            "--output",
            str(key),
            "--rev-cert",
            str(work / "sq-key.rev"),
        )
        sq(work, "key", "delete", f"--cert-file={key}", f"--output={cert}")

    return key, cert


def check_sq_key_generate(work: Path) -> str:
    key, cert = sq_material(work)
    revocation = work / "sq-key.rev"

    for path in (key, cert, revocation):
        if path.stat().st_size == 0:
            raise Failed(f"{path.name} is empty")

    if cert.read_bytes() == key.read_bytes():
        raise Failed("the extracted certificate still carries the secret key")

    return "generated a key, its certificate, and a revocation certificate"


def check_sq_inspect_fingerprint(work: Path) -> str:
    _, cert = sq_material(work)
    inspected = sq(work, "inspect", str(cert)).stdout.decode(errors="replace")

    # `sq` 1.4 has no machine-readable output, so the fingerprint is read out of prose.
    # That makes this check load-bearing rather than incidental.
    match = FINGERPRINT.search(inspected)
    if match is None:
        raise Failed("no fingerprint in `sq inspect` output")

    return f"fingerprint parsed from prose output: {match.group(1)}"


def check_sq_sign_verify(work: Path) -> str:
    key, cert = sq_material(work)
    message, signed = work / "message.txt", work / "message.signed"
    message.write_bytes(MESSAGE)

    sq(
        work,
        "sign",
        "--message",
        "--signer-file",
        str(key),
        "--output",
        str(signed),
        str(message),
    )
    verified = sq(
        work,
        "verify",
        "--message",
        "--signer-file",
        str(cert),
        "--output",
        "-",
        str(signed),
    )

    if verified.stdout != MESSAGE:
        raise Failed("verified message differs from what was signed")

    return "inline signature made and verified"


def check_sq_encrypt_decrypt(work: Path) -> str:
    key, cert = sq_material(work)
    message, encrypted = work / "message.txt", work / "message.enc"
    message.write_bytes(MESSAGE)

    # 1.4 refuses to encrypt without a signer or an explicit `--without-signature`.
    sq(
        work,
        "encrypt",
        "--for-file",
        str(cert),
        "--signer-file",
        str(key),
        "--output",
        str(encrypted),
        str(message),
    )
    decrypted = sq(
        work,
        "decrypt",
        "--recipient-file",
        str(key),
        "--signer-file",
        str(cert),
        "--output",
        "-",
        str(encrypted),
    )

    if decrypted.stdout != MESSAGE:
        raise Failed("decrypted message differs from what was encrypted")

    return "message encrypted and decrypted"


def sqop_material(work: Path) -> tuple[Path, Path]:
    """`sqop` is stateless by design, so its material needs no home to isolate."""
    key, cert = work / "sqop-key", work / "sqop-cert"

    if not key.exists():
        key.write_bytes(
            run(["sqop", "generate-key", "--no-armor", "cryptid selftest"]).stdout
        )
        cert.write_bytes(
            run(["sqop", "extract-cert", "--no-armor"], stdin=key.read_bytes()).stdout
        )

    return key, cert


def check_sqop_sign_verify(work: Path) -> str:
    key, cert = sqop_material(work)
    signature = work / "sqop-signature"
    signature.write_bytes(
        run(["sqop", "sign", "--no-armor", str(key)], stdin=MESSAGE).stdout
    )

    verification = run(
        ["sqop", "verify", str(signature), str(cert)], stdin=MESSAGE
    ).stdout.decode(errors="replace")

    # A VERIFICATIONS line ends in a JSON object: the one machine-readable shape the
    # OpenPGP toolchain offers cryptid, and the reason `sqop` is in the pinned set.
    _, _, trailing = verification.partition("{")
    try:
        signers = json.loads("{" + trailing)["signers"]
    except (json.JSONDecodeError, KeyError) as error:
        raise Failed(
            f"unparseable verification line: {verification.strip()}"
        ) from error

    if not signers:
        raise Failed("verification named no signer")

    return "detached signature verified, verification JSON parsed"


def check_sqop_encrypt_decrypt(work: Path) -> str:
    key, cert = sqop_material(work)
    ciphertext = run(["sqop", "encrypt", "--no-armor", str(cert)], stdin=MESSAGE).stdout
    plaintext = run(["sqop", "decrypt", str(key)], stdin=ciphertext).stdout

    if plaintext != MESSAGE:
        raise Failed("decrypted message differs from what was encrypted")

    return "message encrypted and decrypted"


def age_material(work: Path, *, postquantum: bool = False) -> tuple[Path, str]:
    """A throwaway age identity and its recipient, generated once per run."""
    identity = work / ("age-keygen-pq.txt" if postquantum else "age-keygen.txt")

    if not identity.exists():
        # age 1.4+ defaults to post-quantum unless `-pq=false` is passed explicitly.
        args = [
            "age-keygen",
            "-pq" if postquantum else "-pq=false",
            "-o",
            str(identity),
        ]
        run(args)

    recipient = run(["age-keygen", "-y", str(identity)]).stdout.decode().strip()
    return identity, recipient


def check_age_keygen(work: Path) -> str:
    identity, recipient = age_material(work)

    if identity.stat().st_size == 0:
        raise Failed("age-keygen wrote an empty identity file")

    if not recipient.startswith("age1") or recipient.startswith("age1pq1"):
        raise Failed(f"unexpected shape for an x25519 recipient: {recipient}")

    return f"generated an x25519 identity, derived its recipient: {recipient}"


def check_age_keygen_postquantum(work: Path) -> str:
    """The prefix `plugin_age.py`'s `probe` reads the algorithm off, made load-bearing.

    `age1pq1…` versus plain `age1…` is the whole of how this plugin tells a post-quantum
    recipient from a conventional one with the vault shut: a release that
    changes the prefix fails here instead of silently mis-reporting every group's algorithm.
    """
    identity, recipient = age_material(work, postquantum=True)

    if identity.stat().st_size == 0:
        raise Failed("age-keygen -pq wrote an empty identity file")

    if not recipient.startswith("age1pq1"):
        raise Failed(
            f"post-quantum recipient does not carry the 'age1pq1' prefix this "
            f"plugin's `probe` reads the algorithm from: {recipient}"
        )

    return "generated a post-quantum identity; recipient carries the expected prefix"


def check_age_encrypt_decrypt(work: Path) -> str:
    for postquantum in (False, True):
        identity, recipient = age_material(work, postquantum=postquantum)

        ciphertext = run(["age", "-r", recipient, "-o", "-"], stdin=MESSAGE).stdout
        plaintext = run(
            ["age", "-d", "-i", str(identity), "-o", "-"], stdin=ciphertext
        ).stdout

        if plaintext != MESSAGE:
            kind = "post-quantum" if postquantum else "x25519"
            raise Failed(f"decrypted {kind} message differs from what was encrypted")

    return "message encrypted and decrypted with throwaway x25519 and post-quantum identities"


def check_age_mlkem768_keygen(_: Path) -> str:
    """Confirm pinned OpenSSL still emits the exact ML-KEM-768 seed-only PKCS#8 and SPKI
    DER layouts `plugin_age.piv_hybrid` stores for `age-plugin-yubikey` `tagpq` slots."""
    from .plugin_age import p256, piv_hybrid

    priv_prefix = piv_hybrid.MLKEM768_PRIVATE_PREFIX
    pub_prefix = piv_hybrid.MLKEM768_PUBLIC_PREFIX
    priv_der = run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "ML-KEM-768",
            "-provparam",
            "ml-kem.output_formats=seed-only",
            "-outform",
            "DER",
        ]
    ).stdout
    if len(priv_der) != len(
        priv_prefix
    ) + piv_hybrid.MLKEM768_SEED_BYTES or not priv_der.startswith(priv_prefix):
        raise Failed(
            f"openssl ML-KEM-768 seed-only DER changed shape ({len(priv_der)} bytes)"
        )
    pub_der = run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        stdin=priv_der,
    ).stdout
    if len(pub_der) != len(
        pub_prefix
    ) + p256.MLKEM768_EK_BYTES or not pub_der.startswith(pub_prefix):
        raise Failed(
            f"openssl ML-KEM-768 SPKI DER changed shape ({len(pub_der)} bytes)"
        )
    return "generated an ML-KEM-768 seed-only key and derived its SPKI DER"


def check_age_plugin_yubikey(_: Path) -> str:
    """Confirm `age-plugin-yubikey` is installed and answers `--version`."""
    version = (
        run(["age-plugin-yubikey", "--version"]).stdout.decode(errors="replace").strip()
    )
    if not version:
        raise Failed("`age-plugin-yubikey --version` produced empty output")
    return version


def check_age_tag_recipients(_: Path) -> str:
    """Confirm pinned `age` encrypts to native `age1tag1` and `age1tagpq1` recipients."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from .plugin_age import p256, piv_hybrid

    key = ec.generate_private_key(ec.SECP256R1())
    uncompressed = key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )
    _, _, ek_pq = piv_hybrid.generate_mlkem768()
    tag = p256.recipient(p256.compress(uncompressed))
    tagpq = p256.tagpq_recipient(ek_pq, uncompressed)
    for label, recipient in (("tag", tag), ("tagpq", tagpq)):
        ciphertext = run(["age", "-r", recipient], stdin=MESSAGE).stdout
        if not ciphertext:
            raise Failed(f"age produced empty ciphertext for {label} recipient")
    return "age encrypted to synthetic tag and tagpq recipients"


def check_age_passphrase_exclusive(work: Path) -> str:
    """age's passphrase mode must stay exclusive of every other recipient.

    The vault's passphrase-only invariant rests on this refusal being the tool's, not
    cryptid's discipline: an scrypt recipient combined with an X25519 one would be a vault
    openable by a keyfile somebody could lose separately from the passphrase.
    """
    identity, message = work / "age-key.txt", work / "age-message"
    message.write_bytes(MESSAGE)
    run(["age-keygen", "-pq=false", "-o", str(identity)])
    recipient = run(["age-keygen", "-y", str(identity)]).stdout.decode().strip()

    # Empty stdin instead of the terminal: a regression here must fail rather than hang at a prompt.
    try:
        combined = subprocess.run(
            [
                "age",
                "--passphrase",
                "-r",
                recipient,
                "-o",
                str(work / "age-out"),
                str(message),
            ],
            input=b"",
            capture_output=True,
        )
    except OSError as error:
        raise Failed(f"age: {error}") from error
    stderr = combined.stderr.decode(errors="replace").strip()

    if combined.returncode == 0:
        raise Failed("`age` accepted a passphrase and a recipient together")

    if "can't be combined" not in stderr:
        raise Failed(f"`age` refused for some other reason: {stderr}")

    return "`age` refuses a passphrase combined with a recipient"


def ssh_material(work: Path) -> tuple[Path, str]:
    """A throwaway OpenSSH keypair and its public line, generated once per run."""
    private = work / "ssh-key"

    if not private.exists():
        run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "cryptid selftest",
                "-f",
                str(private),
            ]
        )

    line = run(["ssh-keygen", "-y", "-f", str(private)]).stdout.decode().strip()

    return private, line


def check_ssh_keygen(work: Path) -> str:
    private, line = ssh_material(work)

    if private.stat().st_size == 0:
        raise Failed("ssh-keygen wrote an empty private key")

    if not private.read_text().startswith("-----BEGIN OPENSSH PRIVATE KEY-----"):
        raise Failed(
            "ssh-keygen no longer writes the `openssh-key-v1` container this plugin's "
            "`recover` instructions describe"
        )

    if not line.startswith("ssh-ed25519 "):
        raise Failed(f"unexpected shape for an ed25519 public line: {line}")

    return "generated an ed25519 key, derived its public line"


def check_ssh_pubkey_derive(work: Path) -> str:
    """`-y` re-deriving the public half, made load-bearing.

    `plugin_ssh`'s `apply` writes the public line from what `-y` prints rather than from
    the sibling `ssh-keygen` drops beside the private key, and its `recover` instructions
    tell an operator the public half is always recoverable from the private one. Both stop
    being true if this stops working.
    """
    private, line = ssh_material(work)
    sibling = (private.parent / f"{private.name}.pub").read_text().strip()

    if line.split()[:2] != sibling.split()[:2]:
        raise Failed(
            f"`ssh-keygen -y` printed a different key than the .pub beside it: {line}"
        )

    return "`ssh-keygen -y` re-derives the public half from the private key"


def _ssh_sign_verify(private: Path, line: str, *, namespace: str, label: str) -> None:
    signature = run(
        ["ssh-keygen", "-Y", "sign", "-q", "-f", str(private), "-n", namespace, "-"],
        stdin=MESSAGE,
    ).stdout
    allowed = f"{namespace} {' '.join(line.split()[:2])}\n".encode()

    try:
        with fd_paths.paths(allowed, signature) as (paths, fds):
            verified = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    paths[0],
                    "-I",
                    namespace,
                    "-n",
                    namespace,
                    "-s",
                    paths[1],
                ],
                input=MESSAGE,
                capture_output=True,
                pass_fds=fds,
            )
    except OSError as error:
        raise Failed(f"`ssh-keygen -Y verify` ({label}): {error}") from error

    if verified.returncode != 0:
        raise Failed(
            f"`ssh-keygen -Y verify` rejected {label}: "
            f"{verified.stderr.decode(errors='replace').strip()}"
        )


def check_ssh_sign_verify(work: Path) -> str:
    """The whole of this plugin's proof, including the memory descriptors it hands `-Y verify`.

    A proof that needed the filesystem would be a proof leaving plaintext behind, so
    `plugin_ssh` passes both the allowed-signers list and the signature via `/dev/fd`
    memory descriptors. That `ssh-keygen` accepts them is a behaviour, not a promise, and
    this is where a release that changed it fails.
    """
    private, line = ssh_material(work)
    _ssh_sign_verify(
        private,
        line,
        namespace="cryptid-selftest",
        label="a good signature read from memory descriptors",
    )
    return "signed a message and verified it with no file on any filesystem"


def check_ssh_keygen_postquantum(work: Path) -> str:
    """Confirm pinned OpenSSH supports `mldsa44-ed25519`, emits the `ssh-mldsa44-ed25519`
    public type `plugin_ssh.scope.algorithm_of` reads, and signs/verifies via memory
    descriptors."""
    private = work / "ssh-key-pq"
    if not private.exists():
        run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "mldsa44-ed25519",
                "-N",
                "",
                "-C",
                "cryptid selftest pq",
                "-f",
                str(private),
            ]
        )
    line = run(["ssh-keygen", "-y", "-f", str(private)]).stdout.decode().strip()
    if not line.startswith("ssh-mldsa44-ed25519 "):
        raise Failed(
            f"unexpected shape for an mldsa44-ed25519 public line: {line[:80]}"
        )

    _ssh_sign_verify(
        private,
        line,
        namespace="cryptid-selftest-pq",
        label="an mldsa44-ed25519 signature",
    )
    return "generated an mldsa44-ed25519 key, derived its public line, and verified a signature"


def check_ssh_fido2_token(_: Path) -> str:
    completed = run(["fido2-token", "-V"])
    reported = (completed.stdout or completed.stderr).decode(errors="replace").strip()
    if not reported:
        raise Failed("`fido2-token -V` reported no version")
    return f"fido2-token {reported}"


def check_oct_output_version(_: Path) -> str:
    offered = run(["oct", "output-versions"]).stdout.decode(errors="replace")

    if OCT_OUTPUT_VERSION not in offered.split():
        raise Failed(
            f"`oct` no longer offers output version {OCT_OUTPUT_VERSION}: {offered.split()}"
        )

    return f"`oct` still offers JSON output version {OCT_OUTPUT_VERSION}"


def check_oct_card_list(_: Path) -> str:
    try:
        listed = run(
            [
                "oct",
                "--output-format",
                "json",
                "--output-version",
                OCT_OUTPUT_VERSION,
                "list",
            ]
        ).stdout
    except Failed as error:
        raise Unreachable(f"no card reader available: {error}") from error

    try:
        payload = json.loads(listed)
    except json.JSONDecodeError as error:
        raise Failed(f"unparseable `oct list` JSON: {listed!r}") from error

    cards = payload.get("idents") if isinstance(payload, dict) else None
    if not isinstance(cards, list) or any(
        not isinstance(card, str) or not card for card in cards
    ):
        raise Failed("`oct list` JSON has no valid 'idents' list")

    if not cards:
        raise Unreachable("no OpenPGP card attached")

    return f"{len(cards)} OpenPGP card(s) enumerated, JSON parsed"


def check_ykman_version(_: Path) -> str:
    reported = run(["ykman", "--version"]).stdout.decode(errors="replace").strip()
    return reported or "`ykman` reported no version"


def check_ykman_list(_: Path) -> str:
    try:
        serials = (
            run(["ykman", "list", "--serials"]).stdout.decode(errors="replace").split()
        )
    except Failed as error:
        raise Unreachable(f"no card reader available: {error}") from error

    if not serials:
        raise Unreachable("no YubiKey attached")

    return f"{len(serials)} YubiKey(s) enumerated"


CHECKS: dict[str, Callable[[Path], str]] = {
    "sq.key-generate": check_sq_key_generate,
    "sq.inspect-fingerprint": check_sq_inspect_fingerprint,
    "sq.sign-verify": check_sq_sign_verify,
    "sq.encrypt-decrypt": check_sq_encrypt_decrypt,
    "sqop.sign-verify": check_sqop_sign_verify,
    "sqop.encrypt-decrypt": check_sqop_encrypt_decrypt,
    "age.keygen": check_age_keygen,
    "age.keygen-postquantum": check_age_keygen_postquantum,
    "age.mlkem768-keygen": check_age_mlkem768_keygen,
    "age.plugin-yubikey": check_age_plugin_yubikey,
    "age.tag-recipients": check_age_tag_recipients,
    "age.encrypt-decrypt": check_age_encrypt_decrypt,
    "age.passphrase-exclusive": check_age_passphrase_exclusive,
    "ssh.keygen": check_ssh_keygen,
    "ssh.keygen-postquantum": check_ssh_keygen_postquantum,
    "ssh.pubkey-derive": check_ssh_pubkey_derive,
    "ssh.sign-verify": check_ssh_sign_verify,
    "ssh.fido2-token": check_ssh_fido2_token,
    "oct.output-version": check_oct_output_version,
    "oct.card-list": check_oct_card_list,
    "ykman.version": check_ykman_version,
    "ykman.card-list": check_ykman_list,
}


def run_checks(work: Path, only: str = "") -> list[Result]:
    """Every check, or the ones under one tool's prefix.

    The prefix lets a plugin about to do generative work ask whether *its* pinned tools
    still behave, without sitting through the whole set and answering a question it did
    not ask.
    """
    results = []

    for name, check in CHECKS.items():
        if not name.startswith(only):
            continue

        try:
            results.append(Result(name, Status.PASS, check(work)))
        except Unreachable as reason:
            results.append(Result(name, Status.UNREACHABLE, str(reason)))
        except Failed as reason:
            results.append(Result(name, Status.FAIL, str(reason)))

    return results


def exercise() -> list[Result]:
    with tempfile.TemporaryDirectory(prefix="cryptid-selftest.") as directory:
        return run_checks(Path(directory))


def require_pass() -> None:
    failed = [result for result in exercise() if result.status is Status.FAIL]
    if failed:
        details = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Failed(f"selftest failed; nothing was applied: {details}")


def main() -> int:
    results = exercise()

    width = max(len(result.name) for result in results)
    for result in results:
        # Tools are chatty and multi-line; one check is one line.
        detail = " ".join(result.detail.split())
        print(f"{result.status:<12} {result.name:<{width}}  {detail}")

    tally = {status: sum(1 for r in results if r.status is status) for status in Status}
    print(", ".join(f"{count} {status}" for status, count in tally.items()))

    return 1 if tally[Status.FAIL] else 0
