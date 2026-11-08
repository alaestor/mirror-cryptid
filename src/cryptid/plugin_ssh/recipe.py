"""Native SSH recipes without authenticator enumeration or authentication."""

import shlex

from .. import artifact
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, input_path, prepare
from . import landing, mint, piv, scope
from .constants import NAMESPACE, PAYLOAD_SIZE, PRINCIPAL, PRIVATE, PUBLIC


def signing_proof(handle, public, scratch) -> Step:
    challenge = scratch / "challenge"
    signature = scratch / "challenge.sig"
    allowed = scratch / "allowed-signers"
    sign = shlex.join(
        ("ssh-keygen", "-Y", "sign", "-q", "-f", str(handle), "-n", NAMESPACE, "-")
    )
    verify = shlex.join(
        (
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(allowed),
            "-I",
            PRINCIPAL,
            "-n",
            NAMESPACE,
            "-s",
            str(signature),
        )
    )
    return Step(
        "Prove the saved handle with a separate signing challenge",
        "This can request the FIDO PIN and another touch. On failure preserve the handle and "
        "public line; do not repeat enrollment. A signature proves possession, not touch policy or serial selection.",
        (
            Command(("openssl", "rand", "-out", str(challenge), str(PAYLOAD_SIZE))),
            Command(
                ("awk", f'{{print "{PRINCIPAL} " $1 " " $2}}', str(public)),
                capture=str(allowed),
            ),
            Command(
                (
                    "sh",
                    "-eu",
                    "-c",
                    f"{sign} < {shlex.quote(str(challenge))} > {shlex.quote(str(signature))}",
                )
            ),
            Command(("sh", "-eu", "-c", f"{verify} < {shlex.quote(str(challenge))}")),
        ),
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
                "The library writes a comment and public key per member, with no invented authorization options. This shell equivalent reads public files only.",
                (
                    Command(
                        ("sh", "-eu", "-c", "; ".join(script)),
                        capture=str(out / attrs["output"]),
                    ),
                ),
            ),
        )
    if attrs["recipe"] == piv.RECIPE:
        scoped = piv.check(target, schema)
        out = destination(request, "secret")
        source = input_path(request, scoped["credential"] + ".private", PRIVATE)
        converted = out / "import.pem"
        return emitted(
            authentication(request, scoped["device"], "piv"),
            prepare(out),
            Step(
                "Import the vault-backed SSH key into one PIV slot",
                f"Serial {scoped['serial']}, slot {scoped['slot']}. This replaces that slot, not the whole applet. "
                "The Python cryptography library converts OpenSSH to unencrypted PKCS8 PEM. "
                "The native equivalent below copies first, then converts only the private scratch copy to SEC1 PEM, also accepted by ykman. "
                "ykman asks for the current PIV management key on stdin. Preserve the vault source. "
                "For proof, sign a challenge using ykman piv keys sign with the current PIV PIN, "
                "then verify against the original SSH public line. Remove the converted private scratch after success.",
                (
                    Command(("cp", str(source), str(converted))),
                    Command(
                        (
                            "ssh-keygen",
                            "-p",
                            "-m",
                            "PEM",
                            "-P",
                            "",
                            "-N",
                            "",
                            "-f",
                            str(converted),
                        )
                    ),
                    Command(tuple(piv._command(scoped, converted))),
                    Command(("rm", str(converted))),
                ),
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
            "A failed proof does not delete the resident credential. Preserve the handle and public line, "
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
                Command(("cp", str(handle) + ".pub", str(public / PUBLIC))),
            ),
        ),
        signing_proof(handle, public / PUBLIC, secret),
    )
