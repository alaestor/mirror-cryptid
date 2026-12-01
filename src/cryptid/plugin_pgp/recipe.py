"""Native PGP recipes, independent of current plans and hardware observations."""

from .. import artifact
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, home_of, input_path, prepare
from . import certify, group, landing, mint, revoke, scope, tool
from .constants import (
    CERT,
    CERTIFICATION,
    KEY,
    PURPOSE_TOUCH_SLOT,
    REVOCATION,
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
        work = secret / "sq-home"
        if scoped["purpose"] == "certification":
            argv = mint.mint(
                work,
                secret / KEY,
                work / CERT,
                secret / REVOCATION,
                scoped,
                scoped["userids"],
            )
        else:
            source = input_path(
                request,
                artifact.credential_name(scoped["certifiedBy"]) + ".private",
                KEY,
            )
            argv = mint.mint_subkey(work, source, secret / KEY, work / CERT, scoped)
        return emitted(
            prepare(secret, public),
            Step(
                "Mint key material and strip the public certificate",
                "A subkey delivery file retains the public primary and bindings, "
                "but replaces the certification primary's secret half with a dummy stub. "
                f"Keep {secret / KEY} private; publish only {public / CERT}, after checking "
                "that it contains no secret packets. Keep the sq home in the vault.",
                (
                    Command(("mkdir", "-m", "700", str(work))),
                    *(Command(tuple(words)) for words in argv),
                    Command(
                        tuple(mint.publish_public(work, work / CERT, public / CERT))
                    ),
                ),
            ),
        )
    if target["kind"] == "groups":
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
                    Command(tuple(group.merge(work, out / attrs["output"], sources))),
                ),
            ),
        )
    if target["kind"] == "outputs":
        out = destination(request, attrs["class"])
        work = home_of(request).private / ".pgp-output-sq-home"
        config = attrs["config"]
        if attrs["mechanism"] == "pgp-revoke":
            source = input_path(
                request, artifact.credential_name(config["material"]) + ".private", KEY
            )
            command = revoke.command(work, source, out / REVOCATION)
            body = (
                "Creates a revocation certificate without changing the source key. "
                "Validate it by importing only the original public certificate and this revocation "
                "into a fresh GnuPG home, then require revoked validity for the exact primary fingerprint."
            )
        else:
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
    public = destination(request, "public")
    identifier = "CARD-ID"
    commands = [
        Command(
            ("oct", "list"), "match CARD-ID to the declared serial before continuing"
        )
    ]
    body = (
        f"Device {scoped['device']}, serial {scoped['serial']}, OpenPGP applet. "
        "CARD-ID is the exact oct identifier obtained by matching that serial. "
        "Prepare private fds 3 and 4 containing the confirmed current admin and user PINs, "
        "respectively. /dev/fd paths are secret input channels, not PIN values. "
        "Recreate both private pipes/fds before each oct invocation; they are consumed, not reusable PIN stores. "
        "Generation/import changes card slots and has no filesystem rollback. "
        "A separate signing/decryption proof needs the current OpenPGP user PIN and may need another touch. "
    )
    if scoped["recipe"] == "copy-to-card":
        source = input_path(request, scoped["credential"] + ".private", KEY)
        commands += [
            Command(
                ("sq", "inspect", str(source)),
                "select the fingerprint of the declared purpose's subkey, not its primary",
            )
        ]
        commands += [
            Command(
                tuple(
                    landing.import_command(
                        identifier, source, scoped["purpose"], "PURPOSE-FINGERPRINT"
                    )
                )
            )
        ]
    elif scoped["purpose"] == "certification":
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
                            identifier, PURPOSE_TOUCH_SLOT[purpose], policy
                        )
                    )
                )
            ]
    else:
        body += f"This subkey is generated jointly by its primary {scoped['certified_by']}; explain that primary's landing first. "
    if scoped["recipe"] == "copy-to-card":
        commands += [
            Command(
                tuple(
                    landing.touch_command(
                        identifier,
                        PURPOSE_TOUCH_SLOT[scoped["purpose"]],
                        scoped["touch_policy"],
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
    return emitted(
        authentication(request, scoped["device"], "openpgp"),
        prepare(public),
        Step("Land the OpenPGP keyset", body, tuple(commands)),
    )
