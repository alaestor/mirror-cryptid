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
    PURPOSES,
    REVOCATION,
)
from .errors import Refused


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

    if scoped["recipe"] == "generate-on-card" and scoped["purpose"] != "certification":
        return emitted(
            Step(
                "Generated jointly with primary",
                (
                    f"This {scoped['purpose']} subkey is generated jointly by its "
                    f"certification primary {scoped['certified_by']}/{scoped['device']}; "
                    "explain that primary's landing instead."
                ),
            )
        )

    public = destination(request, "public")
    identifier = "CARD-ID"
    commands = [
        Command(
            ("oct", "list"), "match CARD-ID to the declared serial before continuing"
        )
    ]

    if scoped["recipe"] == "copy-to-card":
        body = (
            f"Device {scoped['device']}, serial {scoped['serial']}, OpenPGP applet. "
            "CARD-ID is the exact oct identifier obtained by matching that serial. "
            "Prepare private fd 3 containing the confirmed current admin PIN. "
            "/dev/fd paths are secret input channels, not PIN values. "
            "Recreate private pipes/fds before each oct invocation; they are consumed, not reusable PIN stores. "
            "Import changes card slots and has no filesystem rollback. "
            "A separate certification/signing/decryption proof needs the current OpenPGP user PIN and may need a touch."
        )
        source = input_path(request, scoped["credential"] + ".private", KEY)
        inspect_hint = (
            "read the primary fingerprint for the SIG slot"
            if scoped["purpose"] == "certification"
            else f"select the fingerprint of the {scoped['purpose']} subkey, not its primary"
        )
        commands += [
            Command(("sq", "inspect", str(source)), inspect_hint),
            Command(
                tuple(
                    landing.import_command(
                        identifier, source, scoped["purpose"], "PURPOSE-FINGERPRINT"
                    )
                )
            ),
            Command(
                tuple(
                    landing.touch_command(
                        identifier,
                        PURPOSES[scoped["purpose"]].touch_slot,
                        scoped["touch_policy"],
                    )
                )
            ),
        ]
    else:
        body = (
            f"Device {scoped['device']}, serial {scoped['serial']}, OpenPGP applet. "
            "CARD-ID is the exact oct identifier obtained by matching that serial. "
            "Prepare private fds 3 and 4 containing the confirmed current admin and user PINs, "
            "respectively. /dev/fd paths are secret input channels, not PIN values. "
            "Recreate both private pipes/fds before each oct invocation; they are consumed, not reusable PIN stores. "
            "Generation changes card slots and has no filesystem rollback. "
            "A separate signing/decryption proof needs the current OpenPGP user PIN and may need another touch."
        )
        members = landing.keyset_members(schema, scoped["credential"], scoped["device"])
        commands += [
            Command(
                tuple(
                    landing.generate_command(
                        identifier,
                        public / CERT,
                        scoped["userids"],
                        scoped["algorithm"],
                        "encryption" in members,
                        "authentication" in members,
                    )
                )
            )
        ]
        for purpose, policy in landing.keyset_touch_policies(
            schema, scoped["credential"], scoped["device"]
        ).items():
            commands += [
                Command(
                    tuple(
                        landing.touch_command(
                            identifier, PURPOSES[purpose].touch_slot, policy
                        )
                    )
                )
            ]

    commands = [
        Command(
            tuple(
                {"{admin}": "/dev/fd/3", "{user}": "/dev/fd/4"}.get(word, word)
                for word in c.argv
            ),
            c.summary,
        )
        for c in commands
    ]
    steps = [authentication(request, scoped["device"], "openpgp")]
    if scoped["recipe"] != "copy-to-card":
        steps.append(prepare(public))
    steps.append(Step("Land the OpenPGP keyset", body, tuple(commands)))
    return emitted(*steps)
