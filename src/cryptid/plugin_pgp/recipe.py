"""Native PGP recipes, independent of current plans and hardware observations."""

from .. import artifact
from ..home import payload_filename
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, home_of, input_path, prepare
from . import certify, group, landing, mint, revoke, scope, tool
from .constants import (
    CERT,
    CERTIFICATION,
    KEY,
    REVOCATION,
)
from .errors import Refused
from .landing_proof import Proof, proof_operations, write_plan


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
        work = secret / "sq-home"
        if scoped["purpose"] == "certification":
            argv = mint.mint(
                work,
                secret / KEY,
                work / CERT,
                work / "rev-cert.pgp",
                scoped,
                scoped["userids"],
            )
            body = (
                f"Keep {secret / KEY} private; publish only {public / CERT}, after "
                "checking that it contains no secret packets. Keep the scratch sq home "
                "inside the vault and remove it afterward; a revocation certificate is "
                "generated separately via a `pgp-revoke` output."
            )
        else:
            source = input_path(
                request,
                artifact.credential_name(scoped["certifiedBy"]) + ".private",
                KEY,
            )
            argv = mint.mint_subkey(work, source, secret / KEY, work / CERT, scoped)
            body = (
                "A subkey delivery file retains the public primary and bindings, "
                "but replaces the certification primary's secret half with a dummy stub. "
                f"Keep {secret / KEY} private; publish only {public / CERT}, after "
                "checking that it contains no secret packets. Keep the scratch sq home "
                "inside the vault and remove it afterward."
            )
        return emitted(
            prepare(secret, public),
            Step(
                "Mint key material and strip the public certificate",
                body,
                (
                    Command(("mkdir", "-m", "700", str(work))),
                    *(Command(tuple(words)) for words in argv),
                    Command(
                        tuple(mint.publish_public(work, work / CERT, public / CERT))
                    ),
                    Command(("rm", "-rf", "--", str(work))),
                ),
            ),
        )

    if target["kind"] == "groups":
        output_name = payload_filename(attrs["output"])
        out = destination(request, attrs["class"])
        work = out / "sq-home"
        sources = [
            input_path(request, member["name"], CERT) for member in attrs["members"]
        ]
        return emitted(
            prepare(out),
            Step(
                "Merge public certificates",
                "sq merges duplicate primary fingerprints into one certificate.",
                (
                    Command(("mkdir", "-m", "700", str(work))),
                    Command(tuple(group.merge(work, out / output_name, sources))),
                    Command(("rm", "-rf", "--", str(work))),
                ),
            ),
        )

    if target["kind"] == "outputs":
        out = destination(request, attrs["class"])
        work = home_of(request).private / ".pgp-output-sq-home"
        config = attrs["config"]
        mechanism = attrs["mechanism"]
        if mechanism == "pgp-revoke":
            revoke._check_material(request, config)
            source = input_path(
                request, artifact.credential_name(config["material"]) + ".private", KEY
            )
            command = revoke.command(work, source, out / REVOCATION)
            body = (
                "Creates a revocation certificate without changing the source key. "
                "Validate it by merging the original public certificate and this revocation "
                "with `sq keyring merge <cert.pgp> <revocation.pgp> --output revoked-cert.pgp`, "
                "importing `revoked-cert.pgp` into a fresh GnuPG home, and requiring revoked "
                "validity for the exact primary fingerprint."
            )
        elif mechanism == "pgp-certify":
            certifier = input_path(
                request, artifact.credential_name(config["certifier"]) + ".private", KEY
            )
            material = input_path(
                request, artifact.credential_name(config["material"]) + ".public", CERT
            )
            command = tool.invocation(
                work,
                "pki",
                "vouch",
                "add",
                f"--certifier-file={certifier}",
                f"--cert-file={material}",
                *(f"--userid={u}" for u in certify._userids(request, config)),
                f"--output={out / CERTIFICATION}",
            )
            body = "Reads the certifier's secret and material's public certificate; writes a public certification."
        else:
            raise Refused(
                f"'{target['name']}' names unknown mechanism '{mechanism}'; "
                "expected 'pgp-revoke' or 'pgp-certify'"
            )
        return emitted(
            prepare(out),
            Step(
                "Produce the declared output",
                body,
                (
                    Command(("mkdir", "-m", "700", str(work))),
                    Command(tuple(command)),
                    Command(("rm", "-rf", "--", str(work))),
                ),
            ),
        )

    scoped = landing.check_landing_scope(target, schema)

    checks = {
        Proof.READBACK: "Reconstruct the certificate with oct pubkey using the declared user IDs (SIG).",
        Proof.CERTIFY: "Verify a fresh certification signature over the declared user IDs (SIG).",
        Proof.SIGN: "Sign a sample and verify the detached signature against the certificate (SIG).",
        Proof.DECRYPT: "Encrypt a sample to the intended subkey and check the decrypted bytes (DEC).",
    }

    def manual_checks(operations: tuple[Proof, ...]) -> str:
        steps = [checks[op] for op in operations]
        if scoped["purpose"] == "authentication":
            steps.append("Binding only for AUT; no live AUT challenge.")
        return " ".join(steps)

    adoption = manual_checks(proof_operations(scoped))
    if scoped["recipe"] == "generate-on-card" and scoped["purpose"] != "certification":
        return emitted(
            Step(
                "Generated jointly with primary",
                (
                    f"This {scoped['purpose']} subkey is generated jointly by its "
                    f"certification primary {scoped['certified_by']}/{scoped['device']}; "
                    "explain that primary's landing instead. For subsequent adoption, "
                    "verify the subkey fingerprint and certificate binding. " + adoption
                ),
            )
        )

    public = destination(request, "public")
    identifier = "CARD-ID"
    plan = write_plan(scoped, schema)
    inspection = [
        Command(
            ("oct", "list"), "match CARD-ID to the declared serial before continuing"
        ),
        Command(
            ("oct", "status", "--card", identifier),
            "inspect destination slots, algorithms and policies",
        ),
    ]

    if scoped["recipe"] == "copy-to-card":
        body = (
            f"Device {scoped['device']}, serial {scoped['serial']}, OpenPGP applet. "
            "CARD-ID is the exact oct identifier obtained by matching that serial. "
            "Prepare private fd 3 containing the confirmed current admin PIN. "
            "/dev/fd paths are secret input channels, not PIN values. "
            "Recreate private pipes/fds before each oct invocation; they are consumed, not reusable PIN stores. "
            "Import changes card slots and has no filesystem rollback. "
        )
        source = input_path(request, scoped["credential"] + ".private", KEY)
        inspect_hint = (
            "read the primary fingerprint for the SIG slot"
            if scoped["purpose"] == "certification"
            else f"select the fingerprint of the {scoped['purpose']} subkey, not its primary"
        )
        inspection.append(Command(("sq", "inspect", str(source)), inspect_hint))
        write = landing.import_command(
            identifier, source, scoped["purpose"], "PURPOSE-FINGERPRINT"
        )
    else:
        body = (
            f"Device {scoped['device']}, serial {scoped['serial']}, OpenPGP applet. "
            "CARD-ID is the exact oct identifier obtained by matching that serial. "
            "Prepare private fds 3 and 4 containing the confirmed current admin and user PINs, "
            "respectively. /dev/fd paths are secret input channels, not PIN values. "
            "Recreate both private pipes/fds before each oct invocation; they are consumed, not reusable PIN stores. "
            "Generation changes card slots and has no filesystem rollback. "
        )
        write = landing.generate_command(
            identifier,
            public / CERT,
            scoped["userids"],
            scoped["algorithm"],
            "encryption" in plan.policies,
            "authentication" in plan.policies,
        )

    if plan.challenges:
        body += "Live challenges need the user PIN and may require touch. "
    verify = manual_checks(plan.challenges)
    if plan.joint_dec:
        verify += (
            " Before locking the jointly generated subkey, verify its binding. "
            + checks[Proof.DECRYPT]
        )

    channels = {"{admin}": "/dev/fd/3", "{user}": "/dev/fd/4"}
    mutation = Command(tuple(channels.get(word, word) for word in write))
    steps = [authentication(request, scoped["device"], "openpgp")]
    if scoped["recipe"] != "copy-to-card":
        steps.append(prepare(public))
    steps.append(
        Step(
            "Inspect before writing",
            body
            + "STOP if any destination slot is occupied or unreadable, or a recorded key is unexpectedly absent. "
            "Confirm the serial and, for import, the exact intended fingerprint before proceeding. "
            "For occupied slots, never run the write below. Check fingerprint, algorithm and policy; investigate any mismatch. "
            "An already recorded match needs no write. Adoption requires certificate binding and these manual checks: "
            + adoption,
            tuple(inspection),
        )
    )
    steps.append(
        Step(
            "Write the OpenPGP keyset",
            "Stop after this command. Do not repeat a partial write.",
            (mutation,),
        )
    )
    steps.append(
        Step(
            "Verify before changing touch policies",
            "Repeat oct status --card CARD-ID. Compare slot fingerprints with the intended certificate and verify bindings. Manual checks: "
            + verify
            + " Stop on any mismatch or failed proof. Policy commands are deliberately withheld; fixed policies cannot be undone without deleting keys. Declared policies: "
            + ", ".join(
                f"{purpose}: {policy}" for purpose, policy in plan.policies.items()
            ),
        )
    )

    return emitted(*steps)
