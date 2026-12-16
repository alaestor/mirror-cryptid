"""Native SSH recipes without authenticator enumeration or authentication."""

import shlex

from .. import artifact
from ..home import payload_filename
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, home_of, input_path, prepare
from . import landing, mint, piv, scope
from .constants import NAMESPACE, PAYLOAD_SIZE, PRINCIPAL, PRIVATE, PUBLIC
from .errors import Refused


def signing_proof(handle, public, scratch_root) -> Step:
    sign = shlex.join(
        ("ssh-keygen", "-Y", "sign", "-q", "-f", str(handle), "-n", NAMESPACE, "-")
    )
    # Build one shell block with an EXIT trap so proof scratch never stays in the vault generation.
    script = (
        f"scratch=$(mktemp -d {shlex.quote(str(scratch_root / 'ssh-proof.XXXXXX'))}); "
        "trap 'rm -rf -- \"$scratch\"' EXIT; "
        f'openssl rand -out "$scratch/challenge" {PAYLOAD_SIZE}; '
        f'awk \'{{print "{PRINCIPAL} " $1 " " $2}}\' {shlex.quote(str(public))} > "$scratch/allowed-signers"; '
        f'{sign} < "$scratch/challenge" > "$scratch/challenge.sig"; '
        f'ssh-keygen -Y verify -f "$scratch/allowed-signers" -I {shlex.quote(PRINCIPAL)} '
        f'-n {shlex.quote(NAMESPACE)} -s "$scratch/challenge.sig" < "$scratch/challenge"'
    )
    return Step(
        "Prove the saved handle with a separate signing challenge",
        "This can request the FIDO PIN and another touch. On failure preserve the handle and "
        "public line; do not repeat enrollment. Scratch files live in a temporary directory "
        "removed on exit, never inside the permanent generation. A signature proves possession, "
        "not touch policy or serial selection.",
        (Command(("sh", "-eu", "-c", script)),),
    )


def recipe(request: dict) -> dict:
    target, schema = request["target"], request["schema"]
    attrs = target["attributes"]
    if target["kind"] == "credentials":
        producer = artifact.generated_landing(schema, target["name"])
        if producer:
            return emitted(
                Step(
                    "Generated on card",
                    f"Explain landing {producer}; it owns this credential's recipe.",
                )
            )
        scoped = scope.check_scope(target)
        secret, public = destination(request, "secret"), destination(request, "public")
        generate, derive, discard = mint.mint(
            secret / PRIVATE, scoped["algorithm"], target["name"]
        )
        return emitted(
            prepare(secret, public),
            Step(
                "Mint an SSH key and derive its public line",
                f"Keep {secret / PRIVATE} secret; publish only {public / PUBLIC}.",
                (
                    Command(tuple(generate)),
                    Command(tuple(derive), capture=str(public / PUBLIC)),
                    Command(tuple(discard)),
                ),
            ),
        )
    if target["kind"] == "groups":
        output_name = payload_filename(attrs["output"])
        out = destination(request, attrs["class"])
        script = []
        for member in attrs["members"]:
            name = member["name"]
            script += [
                f"printf '%s\\n' {shlex.quote('# ' + name)}",
                f"cat {shlex.quote(str(input_path(request, name, PUBLIC)))}",
            ]
        return emitted(
            prepare(out),
            Step(
                "Merge public SSH lines",
                "The library writes a comment and public key per member, with no invented authorization options. This shell equivalent reads public files only. It does not prove grant usability: that requires each member to sign a challenge and verify it, with FIDO PIN and presence prompts as configured.",
                (
                    Command(
                        ("sh", "-eu", "-c", "; ".join(script)),
                        capture=str(out / output_name),
                    ),
                ),
            ),
        )
    if target["kind"] != "landings":
        raise Refused(f"'{target['kind']}' is not a target this plugin recipes")
    if attrs["recipe"] == piv.RECIPE:
        scoped = piv.check(target, schema)
        source = input_path(request, scoped["credential"] + ".private", PRIVATE)
        public = input_path(request, scoped["credential"] + ".public", PUBLIC)
        scratch_parent = home_of(request).private
        ykman_key_cmd = (
            shlex.join(
                (
                    "ykman",
                    "--device",
                    scoped["serial"],
                    "piv",
                    "keys",
                    "import",
                    "--pin-policy",
                    scoped["pin_policy"],
                    "--touch-policy",
                    scoped["touch_policy"],
                    scoped["slot"],
                )
            )
            + ' "$scratch/import.pem"'
        )
        # Shell quoting alone does not escape OpenSSL's /RDN+RDN grammar.
        common_name = piv.certificate_name(target["name"])
        escaped = "".join(("\\" if c in "\\/+" else "") + c for c in common_name)
        subject = f"/O=cryptid/CN={escaped}"
        ykman_cert_cmd = (
            shlex.join(
                (
                    "ykman",
                    "--device",
                    scoped["serial"],
                    "piv",
                    "certificates",
                    "import",
                    scoped["slot"],
                )
            )
            + ' "$scratch/cert.pem"'
        )
        import_script = (
            f"umask 077; scratch=$(mktemp -d {shlex.quote(str(scratch_parent / 'ssh-piv-import.XXXXXX'))}); "
            "trap 'rm -rf -- \"$scratch\"' EXIT; "
            f'cp {shlex.quote(str(source))} "$scratch/import.pem"; '
            'ssh-keygen -p -q -m PEM -P "" -N "" -f "$scratch/import.pem"; '
            f'openssl req -new -x509 -utf8 -sha256 -addext basicConstraints=critical,CA:FALSE -key "$scratch/import.pem" -subj {shlex.quote(subject)} '
            '-days 36500 -out "$scratch/cert.pem"; '
            f"{ykman_key_cmd}; "
            f"{ykman_cert_cmd}"
        )
        return emitted(
            authentication(request, scoped["device"], "piv"),
            Step(
                "Import the vault-backed SSH key and slot certificate into one PIV slot",
                f"Serial {scoped['serial']}, slot {scoped['slot']}. STOP unless both key metadata and certificate data are independently confirmed absent. A missing certificate alone is not evidence of an empty slot. Never retry after a partial import. Verify the source key pair first. "
                "Open the vault before running. The command below copies the OpenSSH private key into a "
                "temporary directory inside private/ (removed on exit, even on failure), converts only that "
                "disposable copy to PEM with ssh-keygen, generates a matching self-signed X.509 certificate "
                "(required for OpenSSH PKCS#11 discovery via libykcs11/opensc-pkcs11), and imports both the "
                "key and certificate with ykman. ykman prompts for the current PIV management key on the "
                "terminal. Preserve the vault source. After import, prove "
                f"slot {scoped['slot']} by signing a random challenge over PIV (e.g., via yubikit/PKCS#11) "
                f"and verifying the ECDSA P-256 signature against {public}.",
                (Command(("sh", "-eu", "-c", import_script)),),
            ),
        )
    scoped = landing.check_landing_scope(target, schema)
    secret, public = destination(request, "secret"), destination(request, "public")
    handle = secret / PRIVATE
    return emitted(
        prepare(secret, public),
        Step(
            "Bind and enroll one FIDO authenticator",
            f"Require exactly one attached authenticator, with serial {scoped['serial']}. "
            "fido2-token -L gives a path, not proof of its serial: read YubiKey management "
            "information over that exact FIDO HID path or PC/SC reader before substituting DEVICE. "
            "Enrollment and the separate signing proof can each ask for the FIDO PIN and touch, "
            "not the PIV PIN. Configure the reviewed SSH_ASKPASS helper for nonterminal OpenSSH prompts. "
            "A failed proof does not delete the credential. Preserve the handle and public line, "
            "inspect native resident inventory, and retry proof only. Never reset as rollback.",
            (
                Command(("fido2-token", "-L")),
                Command(
                    tuple(
                        landing.generate_command(
                            handle,
                            scoped["algorithm"],
                            target["name"],
                            scoped["application"],
                            scoped["discoverable"],
                            scoped["verify_required"],
                            scoped["touch_required"],
                            "DEVICE",
                        )
                    )
                ),
                Command(("mv", str(handle) + ".pub", str(public / PUBLIC))),
            ),
        ),
        signing_proof(handle, public / PUBLIC, home_of(request).private),
    )
