"""Native age recipes. No device observations or secret producers run here."""

import shlex

from .. import artifact
from ..home import payload_filename
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, input_path, prepare
from . import landing, mint, scope, tool
from .constants import IDENTITY, RECIPIENT, SEALED
from .errors import Refused


def recipe(request: dict) -> dict:
    target = request["target"]
    attrs, schema = target["attributes"], request["schema"]
    match target["kind"]:
        case "credentials":
            producer = artifact.generated_landing(schema, target["name"])
            if producer:
                return emitted(
                    Step(
                        "Generated on card",
                        f"Explain landing {producer}; it owns this credential's recipe.",
                    )
                )
            scoped = scope.check_scope(target)
            secret, public = (
                destination(request, "secret"),
                destination(request, "public"),
            )
            return emitted(
                prepare(secret, public),
                Step(
                    "Mint and derive the public recipient",
                    f"Secret output {secret / IDENTITY}; public output {public / RECIPIENT}.",
                    tuple(
                        Command(tuple(argv))
                        for argv in mint.mint(
                            secret / IDENTITY, public / RECIPIENT, scoped["algorithm"]
                        )
                    ),
                ),
            )
        case "outputs":
            out = destination(request, attrs["class"])
            config = attrs["config"]
            material = input_path(request, config["material"], "PAYLOAD")
            recipients = input_path(request, config["recipients"], RECIPIENT)
            return emitted(
                prepare(out),
                Step(
                    "Seal the declared payload",
                    "age reads the material file and the public recipients file; it writes ciphertext only.",
                    (
                        Command(
                            (
                                "age",
                                "-R",
                                str(recipients),
                                "-o",
                                str(out / SEALED),
                                str(material),
                            )
                        ),
                    ),
                ),
            )
        case "groups":
            output_name = payload_filename(attrs["output"])
            out = destination(request, attrs["class"])
            script = []
            for member in attrs["members"]:
                name = member["name"]
                source = input_path(request, name, RECIPIENT)
                script += [
                    f"printf '%s\\n' {shlex.quote('# ' + name)}",
                    f"cat {shlex.quote(str(source))}",
                ]
            return emitted(
                prepare(out),
                Step(
                    "Merge public recipients",
                    "The library concatenates one comment and recipient per member in declaration order. This shell equivalent reads only public files.",
                    (
                        Command(
                            ("sh", "-eu", "-c", "; ".join(script)),
                            capture=str(out / output_name),
                        ),
                    ),
                ),
            )
        case "landings":
            scoped = landing.check_landing_scope(target, schema)
            serial, slot = scoped["serial"], scoped["slot"]
            secret, public = (
                destination(request, "secret"),
                destination(request, "public"),
            )
            if scoped["identity_type"] == "tagpq":
                return emitted(
                    prepare(secret, public),
                    Step(
                        "Generate a hybrid ML-KEM-768 + P-256 (tagpq) identity in a confirmed empty PIV slot",
                        f"Serial {serial}, slot {slot}. Inspect keys info first; an unreadable slot is not empty. "
                        "Confirmed absence also exits nonzero: inspect that diagnostic separately before running generation, not as one unchecked shell sequence. "
                        "Generation changes hardware and has no filesystem rollback. "
                        "`age-plugin-yubikey --generate --type tagpq` requires a factory-default or PIN-protected PIV management key and refuses Cryptid-provisioned custom unprotected management keys; "
                        "do NOT run `ykman piv access change-management-key --protect` on a Cryptid-managed token, as that invalidates the vault's stored management key (use `cryptid apply` for Cryptid-provisioned tokens). "
                        f"On a token with a compatible management key, save the printed identity stub and recipient as {secret / IDENTITY} and {public / RECIPIENT} respectively. "
                        "These are not FIDO PIN prompts.",
                        (
                            Command(
                                tuple(
                                    tool.ykman_invocation(
                                        "--device", serial, "piv", "keys", "info", slot
                                    )
                                )
                            ),
                            Command(
                                tuple(
                                    tool.age_plugin_yubikey_invocation(
                                        "--generate",
                                        "--type",
                                        "tagpq",
                                        "--serial",
                                        serial,
                                        "--slot",
                                        landing.slot_ui(slot),
                                        "--pin-policy",
                                        scoped["pin_policy"],
                                        "--touch-policy",
                                        scoped["touch_policy"],
                                        "--name",
                                        target["name"],
                                    )
                                )
                            ),
                            Command(tuple(landing.identity_command(serial, slot))),
                        ),
                    ),
                )
            pem = secret / "public.pem"
            return emitted(
                authentication(request, scoped["device"], "piv"),
                prepare(secret, public),
                Step(
                    "Generate only in a confirmed empty PIV slot",
                    f"Serial {serial}, slot {slot}. Inspect keys info first; an unreadable slot is not empty. "
                    "Confirmed absence also exits nonzero: inspect that diagnostic separately before running generation, not as one unchecked shell sequence. "
                    "Generation changes hardware and has no filesystem rollback. ykman asks for the current "
                    "PIV management key and PIN on stdin, in that order, when omitted from argv. "
                    "The certificate must be installed before identity discovery. The final command prints "
                    f"the nonsecret age identity stub and recipient; save them as {secret / IDENTITY} and {public / RECIPIENT} respectively. "
                    "The private key never leaves PIV. These are not FIDO PIN prompts.",
                    (
                        Command(
                            tuple(
                                tool.ykman_invocation(
                                    "--device", serial, "piv", "keys", "info", slot
                                )
                            )
                        ),
                        Command(
                            tuple(
                                landing.keys_command(
                                    serial,
                                    slot,
                                    scoped["pin_policy"],
                                    scoped["touch_policy"],
                                )
                            ),
                            capture=str(pem),
                        ),
                        Command(
                            tuple(
                                landing.certificates_command(
                                    serial,
                                    slot,
                                    landing.subject_for(target["name"]),
                                    pem,
                                )
                            )
                        ),
                        Command(
                            ("rm", "-f", str(pem)),
                            "remove temporary public key export",
                        ),
                        Command(tuple(landing.identity_command(serial, slot))),
                    ),
                ),
            )
        case _:
            raise Refused(f"unsupported target kind '{target['kind']}'")
