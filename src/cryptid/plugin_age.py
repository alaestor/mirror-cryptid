"""The age credential plugin: a bare X25519 or post-quantum hybrid keypair.

Scope is narrow the way `plugin_pgp.py`'s is, and for the same reason: this segment mints
an `offline`, `encryption`-purpose recipient/identity pair and nothing else. A
`hardware`-exposure age credential needs `age-plugin-yubikey` and arrives with
plan/09-hardware-credentials; refusing it here loudly is better than half-implementing it.

Written concretely, with no abstraction shared with `plugin_pgp.py`, on the same instruction
that governed that plugin: `docs/plugins.md`'s YAGNI warning puts contract extraction at
the third plugin (SSH, plan/06-ssh-and-the-plugin-contract), not the second. The duplication
between the two is the evidence that segment is meant to argue from.

Two things are reused from core rather than reimplemented, and neither is a plugin ABI:
`home` and `generations` are the layout and versioning core owns on every plugin's behalf
(state.md), and `selftest` is the toolchain gate ADR-0018 puts in front of generative work.

`proof` for a lone credential is a self round trip (docs/artifact-model.md#proof): encrypt
freshly drawn random bytes to the credential's own recipient, decrypt them with its own
identity, and compare. That is meaningful -- it proves the minted material actually works,
which `verify`'s structural check cannot -- and it is what `apply` gates its own commit on
(ADR-0044), inside the same `generations.stage()` window the mint itself runs in. The
payload never touches a file: it is drawn in this process's memory and reaches `age`
through a pipe (docs/plugins.md#where-the-plaintext-goes).

A group's *joint* proof is the same idea widened: encrypt once to the merged
`recipients.txt`, decrypt with every member's own identity, and compare each result
(plan/05-age-and-joint-operations/05-materialization-and-the-cascade.md). A group whose
`policy.mutually-encryptable` is set gates its own `apply` on this proof, the same way a
lone credential's mint gates on its self round trip (ADR-0044 widened to a derived output
by ADR-0046) -- asking the tool rather than re-implementing its stanza-label rules.
Materializing a group is otherwise never generative: it only reads members' public
recipients, and a rebuild producing byte-identical `recipients.txt` commits no new
generation (ADR-0045).

## The files this plugin owns

Inside its `<class>/age/<name>/<generation>/` box, fixed and documented rather than
computed:

- `identity.txt`  — the secret key, Bech32 text, `secret` class, vault-resident
- `recipient.txt` — the public key, Bech32 text, `public` class

The algorithm is intrinsic to the keypair and legible from the recipient's own prefix
(`age1…` is `x25519`, `age1pq1…` is `mlkem768x25519`), so `probe` reads it off a public
file with the vault shut, unlike `pgp` which has to ask `sq` to read prose out of a
certificate. `selftest`'s `age.keygen-postquantum` check is what makes that prefix
load-bearing rather than incidental: a release that changes it fails there instead of here.

No `expect`, anywhere: `age` and `age-keygen` take every input as a flag, a path, or a
pipe, and have no interactive menus. Every invocation is built once, by the function
`apply` runs and `plan` prints, so the two can never say different words (ADR-0031).
"""

import json
import secrets as _secrets
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import generations, selftest
from .home import Home
from .home import Refused as LayoutRefused
from .manual import Command, Step

# The credential shape this segment implements. Anything else is refused rather than
# approximated: a `hardware` age credential needs a card, and minting offline material for
# a credential declared never to have any would be worse than refusing.
PURPOSE = "encryption"
EXPOSURE = "offline"

IDENTITY = "identity.txt"
RECIPIENT = "recipient.txt"

# The schema's `algorithm` is age's own vocabulary (schema.md), so translating it into
# `age-keygen`'s flag is this plugin's job. `x25519` needs no flag at all.
KEYGEN_FLAG: dict[str, tuple[str, ...]] = {
    "x25519": (),
    "mlkem768x25519": ("-pq",),
}

# `age`'s own Bech32 prefixes, read straight off the recipient with the vault shut
# (task's "What age is, mechanically"). Order matters: `age1pq1…` also starts with `age1`,
# so the more specific prefix has to be tried first.
PREFIXES: tuple[tuple[str, str], ...] = (
    ("age1pq1", "mlkem768x25519"),
    ("age1", "x25519"),
)

# The random payload proved against is 32 bytes: enough to be meaningless as a message and
# cheap enough to draw fresh every call (docs/plugins.md#where-the-plaintext-goes).
PAYLOAD_SIZE = 32

# The operations this plugin can be asked to explain. One, so far, and it is the one that
# creates the key: rotation and the rest arrive with the segments that implement them.
OPERATIONS = ("apply",)


class Refused(Exception):
    """This plugin will not do what was asked, and has changed nothing."""


def run(argv: list[str], stdin: bytes | None = None) -> bytes:
    """Run one built invocation, and hand back what it printed on stdout."""
    try:
        completed = subprocess.run(argv, input=stdin, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` is this plugin's own, declared under the credential's `config` block
    (ADR-0037) rather than at its root, so it is folded back onto the attributes this
    function returns — the rest of this plugin reads it by name and has no reason to know
    it arrived nested.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}

    if attributes["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' is a {attributes['purpose']} credential; this plugin "
            f"implements only {PURPOSE} so far"
        )

    if attributes["exposure"] == "hardware":
        raise Refused(
            f"'{target['name']}' is hardware-resident; that needs `age-plugin-yubikey` "
            "and is not built yet (plan/09-hardware-credentials)"
        )

    if attributes["exposure"] != EXPOSURE:
        raise Refused(
            f"'{target['name']}' is {attributes['exposure']}-exposure; this plugin "
            f"implements only {EXPOSURE} so far"
        )

    if attributes["algorithm"] not in KEYGEN_FLAG:
        known = ", ".join(sorted(KEYGEN_FLAG))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which "
            f"this plugin cannot mint; it knows {known}"
        )

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "age", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "age", name)


def algorithm_of(recipient: str) -> str | None:
    """The algorithm legible from the recipient's own prefix, or `None` if unrecognized."""
    for prefix, algorithm in PREFIXES:
        if recipient.startswith(prefix):
            return algorithm

    return None


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `age.` checks, because `age` and `age-keygen` are the whole of this plugin's
    toolchain and a YubiKey's absence has nothing to say about minting a software keypair.
    """
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="age.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")


def mint(identity: Path, recipient: Path, algorithm: str) -> list[list[str]]:
    """The invocations that mint a keypair. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, so the two spellings
    of the same sequence cannot drift (ADR-0003/ADR-0031). Unlike `sq`, `age-keygen` carries
    no implicit state to isolate with a scratch home: it reads nothing and writes exactly
    the file it is told to.
    """
    return [
        ["age-keygen", *KEYGEN_FLAG[algorithm], "-o", str(identity)],
        # A second, explicit derivation rather than parsing the first command's stderr
        # prose: the public half becomes a real file the same way `sq key delete` makes
        # `pgp`'s certificate a real file instead of a remembered string.
        ["age-keygen", "-y", "-o", str(recipient), str(identity)],
    ]


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named."""
    secret = home.prospective("secret", "age", name)
    public = home.prospective("public", "age", name)
    written = generations.now()

    return (
        secret / f"{written}@{generations.next_number(secret)}",
        public / f"{written}@{generations.next_number(public)}",
    )


def mint_commands(
    home: Home, name: str, attributes: dict[str, Any]
) -> list[dict[str, Any]]:
    """The mint sequence as `plan` prints it: the real one, plus its scaffolding."""
    secret, public = prospective(home, name)
    generate, derive = mint(
        secret / IDENTITY, public / RECIPIENT, attributes["algorithm"]
    )

    return [
        {
            "argv": ["mkdir", "-p", str(secret), str(public)],
            "summary": "the directories this generation lands in",
        },
        {
            "argv": generate,
            "summary": f"mint a fresh {attributes['algorithm']} identity",
        },
        {"argv": derive, "summary": "derive its recipient"},
    ]


def group_recipients(home: Home, members: list[str]) -> list[str]:
    """Each member's current recipient, in declaration order.

    Reads only the always-public `recipient.txt` half of each member (the file an age
    credential produces regardless of its own exposure), so materializing a group never
    needs the vault open, unlike minting one.
    """
    recipients = []

    for member in members:
        public = generations.current(public_artifact(home, member))

        if public is None or not (public.path / RECIPIENT).is_file():
            raise Refused(
                f"group member '{member}' has no recipient to merge yet; mint it first"
            )

        recipients.append((public.path / RECIPIENT).read_text().strip())

    return recipients


def merged_text(members: list[str], recipients: list[str]) -> str:
    """The recipients file's own bytes: one recipient per line, a member name above it.

    `age -R` reads exactly this shape -- a `#`-prefixed line is a comment, everything else
    is a recipient -- so no tool call is needed to build it, unlike `pgp`'s certificate
    merge. The member names are not for `age`; they are for a person reading the file
    later, the same reason `recover`'s steps exist.
    """
    lines = []

    for member, recipient in zip(members, recipients, strict=True):
        lines.append(f"# {member}")
        lines.append(recipient)

    return "\n".join(lines) + "\n"


def group_box(home: Home, target: dict[str, Any]) -> Path:
    """Where this group's own materialization lives, printed rather than written to."""
    return home.prospective(target["attributes"]["class"], "age", target["name"])


def round_trip_group(output: Path, home: Home, members: list[str]) -> tuple[bool, str]:
    """Encrypt once to the merged file, decrypt with every member's own identity.

    Meaningful the same way a lone credential's self round trip is: it asks `age` rather
    than re-implementing its stanza-label rules (ADR-0046), and a mismatched pair fails
    here rather than encrypting silently to material half of it cannot read. The payload
    is drawn once and reused for every member's decryption, so this proves one shared
    ciphertext is readable by all of them rather than proving each in isolation.
    """
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = run(["age", "-R", str(output), "-o", "-"], stdin=payload)
    except Refused as error:
        return False, str(error)

    for member in members:
        secret = generations.current(secret_artifact(home, member))

        if secret is None or not (secret.path / IDENTITY).is_file():
            return False, f"member '{member}' has no identity to decrypt with"

        try:
            plaintext = run(
                ["age", "-d", "-i", str(secret.path / IDENTITY), "-o", "-"],
                stdin=ciphertext,
            )
        except Refused as error:
            return False, f"member '{member}' could not decrypt: {error}"

        if plaintext != payload:
            return False, f"member '{member}' decrypted a payload that differs"

    return True, f"encrypted once and decrypted by every member ({len(members)})"


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do.

    Unlike a credential's `plan`, this never has to declare the vault or guess at the
    generative case: merging reads only public recipients, so whether they exist is always
    readable from here, and the answer is always the same shape (ADR-0045 -- a group
    re-derives, it never mints). Byte-identical re-derivation is idempotent (state.md), so
    a merge that would change nothing reports no work rather than a merge it never runs.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = attributes["members"]

    recipients = group_recipients(home, members)
    content = merged_text(members, recipients)

    current = generations.current(group_box(home, target))
    if (
        current is not None
        and (current.path / attributes["output"]).is_file()
        and (current.path / attributes["output"]).read_text() == content
    ):
        return {"requires": [], "actions": []}

    gated = attributes["policy"]["mutually-encryptable"]

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} member recipient(s) into "
                    f"{attributes['output']}"
                    + (", proved by a round trip before it commits" if gated else "")
                ),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current recipient into one file.

    Never generative -- nothing here is minted, so it never spends a touch and never
    strictly needs the vault; `home.artifact()` still gates a `secret`-class group's own box
    on the vault being open, the same way it would for anything else written there. A
    `mutually-encryptable` group commits only if its own joint proof passes, inside the same
    `generations.stage()` window the merge runs in (ADR-0044 widened by ADR-0046) -- a
    failed proof leaves the previous generation exactly as it was.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    members = attributes["members"]

    recipients = group_recipients(home, members)
    content = merged_text(members, recipients)

    box = home.artifact(attributes["class"], "age", target["name"])
    existing = generations.current(box)

    if (
        existing is not None
        and (existing.path / attributes["output"]).is_file()
        and (existing.path / attributes["output"]).read_text() == content
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} is already current as {existing.name}",
        }

    gated = attributes["policy"]["mutually-encryptable"]

    with generations.stage(box) as staged:
        output = staged.path / attributes["output"]
        output.write_text(content)

        if gated:
            proved, reason = round_trip_group(output, home, members)
            if not proved:
                raise Refused(f"materialization failed its own proof: {reason}")

        committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(members)} member recipient(s) into "
                    f"{committed.name}/{attributes['output']}"
                    + (", proved by a round trip" if gated else "")
                ),
            }
        ],
    }


def group_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a group's materialization: does the file on disk still name
    exactly the members' current recipients.

    Reads only public halves -- the merged file and every member's recipient -- so this
    stays touchless the same way a credential's `probe` does. Core never parses the file
    itself; this is the plugin's `probe` doing that on core's behalf (plugins.md).
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(group_box(home, target))
    output = current.path / attributes["output"] if current else None

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recipients": None,
    }

    if output is not None and output.is_file():
        observed["recipients"] = [
            line
            for line in output.read_text().splitlines()
            if line and not line.startswith("#")
        ]

    findings: list[dict[str, str]] = []

    if observed["recipients"] is not None:
        try:
            expected = group_recipients(home, attributes["members"])
        except Refused as error:
            findings.append({"level": "problem", "message": str(error)})
        else:
            if expected != observed["recipients"]:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its declared "
                            "members; this needs a plan and an apply, and verify will "
                            "not heal it"
                        ),
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": f"{attributes['output']} matches its members",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": observed["recipients"] is not None},
        "findings": findings,
    }


def group_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a group's materialization: one shared ciphertext, every member's identity.

    Applicable to every group this plugin materializes, `mutually-encryptable` or not --
    the policy only decides whether `apply` gates on this same check, not whether the
    question is meaningful to ask (ADR-0043 asks applicability of the target, not the
    policy).
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(group_box(home, target))

    if current is None or not (current.path / attributes["output"]).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has not been materialized yet; there is "
            "nothing to prove",
        }

    output = current.path / attributes["output"]
    proved, reason = round_trip_group(output, home, attributes["members"])

    return {"result": "proved" if proved else "failed", "reason": reason}


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and how to read it.

    Core cannot write this, because the meaning of the file is this plugin's the same way
    a credential's is (ADR-0032). Nothing here names cryptid or any of its verbs.
    """
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    box = home.prospective(attributes["class"], "age", name)
    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been made yet",
                    body=(
                        "This group is declared but has never been materialized, so "
                        "there is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    output = current.path / attributes["output"]

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, newest last, "
            f"under {box}. It holds `{attributes['output']}`, a plain text recipients "
            "file with no secret material in it: every member's own recipient, one per "
            "line, each preceded by a comment naming which credential it is."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The file is a concatenation of the members' recipients. `cat` reads it; "
            "nothing needs importing anywhere."
        ),
        commands=(Command(("cat", str(output))),),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "`age -R` reads a recipients file directly: anything encrypted this way is "
            "decryptable by any one member's own identity, not all of them."
        ),
        commands=(
            Command(
                ("age", "-R", str(output), "-o", "CIPHERTEXT", "PLAINTEXT"),
                "encrypt to every current member",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use)]}


def round_trip(identity: Path, recipient: str) -> tuple[bool, str]:
    """Encrypt fresh random bytes to `recipient`, decrypt with `identity`, compare.

    The payload is drawn here, held in memory, and never written anywhere: a constant
    payload would make a passing proof forgeable by stale ciphertext lying around
    (docs/plugins.md#where-the-plaintext-goes).
    """
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = run(["age", "-r", recipient, "-o", "-"], stdin=payload)
        plaintext = run(["age", "-d", "-i", str(identity), "-o", "-"], stdin=ciphertext)
    except Refused as error:
        return False, str(error)

    if plaintext != payload:
        return False, "decrypted payload differs from what was encrypted"

    return True, "encrypted and decrypted a fresh random payload with its own identity"


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE],
        "algorithms": sorted(KEYGEN_FLAG),
        "attributes": ["algorithm", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [IDENTITY],
            "public": [RECIPIENT],
        },
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a lone credential by a self round trip; a group's joint proof is `group_proof`.

    Applicability is a property of the target, not of this plugin (ADR-0043): a group's
    *joint* proof — the merged file, decrypted by every member — is dispatched to
    `group_proof` below rather than answered `not-applicable`.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_proof(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    secret = generations.current(secret_artifact(home, name))
    public = generations.current(public_artifact(home, name))

    if secret is None or public is None:
        return {
            "result": "failed",
            "reason": f"'{name}' has not been minted yet; there is nothing to prove",
        }

    identity = secret.path / IDENTITY
    recipient_file = public.path / RECIPIENT

    if not identity.is_file() or not recipient_file.is_file():
        return {
            "result": "failed",
            "reason": (
                f"{secret.name}/{IDENTITY} or {public.name}/{RECIPIENT} is missing; "
                "there is nothing to prove"
            ),
        }

    recipient = recipient_file.read_text().strip()
    proved, reason = round_trip(identity, recipient)

    return {"result": "proved" if proved else "failed", "reason": reason}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock. `apply` re-checks with the
    vault open and does nothing if the key is already there.

    `apply`'s round-trip proof spends nothing beyond what minting already needed — it is
    software only, so it costs no touch and needs no requirement of its own here; ADR-0044
    still puts the obligation to account for it on this function, not on core.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_plan(request)

    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['algorithm']} identity and its recipient "
                        "for "
                        f"'{target['name']}' (the vault is closed, so whether one "
                        "already exists cannot be read from here)"
                    ),
                    "commands": mint_commands(home, target["name"], attributes),
                }
            ],
        }

    if generations.current(secret_artifact(home, target["name"])) is not None:
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"mint a {attributes['algorithm']} identity and its recipient for "
                    f"'{target['name']}', proved by a round trip before it commits"
                ),
                "commands": mint_commands(home, target["name"], attributes),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the keypair, prove it works, then commit — or report there is nothing to mint.

    The secret generation and the public one stage together and commit together, and proof
    runs inside that same staging window: a keypair that fails its own round trip is a
    keypair `apply` never lets exist (ADR-0044). Failure at any point leaves neither half
    behind (ADR-0011).
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_apply(request)

    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = secret_artifact(home, target["name"])
    public = public_artifact(home, target["name"])

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(prefix="cryptid-age.") as scratch:
        gate(Path(scratch))

        written = generations.now()

        with (
            generations.stage(secret, written=written) as staged_secret,
            generations.stage(public, written=written) as staged_public,
        ):
            identity = staged_secret.path / IDENTITY
            recipient_file = staged_public.path / RECIPIENT

            for argv in mint(identity, recipient_file, attributes["algorithm"]):
                run(argv)

            recipient = recipient_file.read_text().strip()

            proved, reason = round_trip(identity, recipient)
            if not proved:
                raise Refused(f"minted material failed its own proof: {reason}")

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted a {attributes['algorithm']} identity as {minted.name}, "
                    f"proved by a round trip, with its recipient as {published.name}"
                ),
            }
        ],
        "observed": {"recipient": recipient, "algorithm": attributes["algorithm"]},
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality, off the filesystem and the recipient's own prefix.

    Reads only the public recipient by preference, so this stays touchless and answerable
    with the vault closed — `verify` has to be cheap enough to run freely.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_probe(request)

    home = Home(Path(request["home"]["root"]))

    public = generations.current(public_artifact(home, target["name"]))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "recipient": None,
        "algorithm": None,
    }

    if public is not None and (public.path / RECIPIENT).is_file():
        recipient = (public.path / RECIPIENT).read_text().strip()
        observed["recipient"] = recipient
        observed["algorithm"] = algorithm_of(recipient)

    if home.vault_is_open:
        secret = generations.current(secret_artifact(home, target["name"]))
        observed["secret"] = secret.name if secret else None
        observed["identity"] = bool(secret and (secret.path / IDENTITY).is_file())
    else:
        # Not "no identity": the vault is shut and this verb declines to open it.
        observed["identity"] = None

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    exists = observed["recipient"] is not None

    findings = []

    if exists:
        findings += algorithm_agrees(declared.get("algorithm"), observed["algorithm"])

    if home.vault_is_open and exists and not observed["identity"]:
        # The recipient exists but the vault is open and `identity.txt` is not. Whose
        # judgment this is follows from scope (ADR-0038): the fact came from this plugin's
        # own box, so the plugin forms the opinion.
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"the recipient exists but {IDENTITY} does not; the secret key is "
                    "missing or was never produced here"
                ),
            }
        )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


def algorithm_agrees(
    declared: str | None, observed: str | None
) -> list[dict[str, str]]:
    """Declared versus observed, which is the disagreement that is only ever reported.

    Compared for equality and never interpreted (schema.md): the values are age's own
    vocabulary, and an algorithm this plugin thought it understood would be an algorithm it
    could be wrong about.
    """
    if observed is None:
        return [
            {
                "level": "warning",
                "message": (
                    f"declares algorithm '{declared}', which observation could not confirm"
                ),
            }
        ]

    if observed != declared:
        return [
            {
                "level": "problem",
                "message": (
                    f"declares algorithm '{declared}' but the recipient's own prefix "
                    f"reads '{observed}'; this needs a plan and an apply, and verify "
                    "will not heal it"
                ),
            }
        ]

    return [{"level": "ok", "message": f"algorithm is '{declared}', as declared"}]


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public recipient. Derived, touchless, and safe to hand anyone."""
    target = request["target"]
    home = Home(Path(request["home"]["root"]))

    public = generations.current(public_artifact(home, target["name"]))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    recipient = public.path / RECIPIENT

    if not recipient.is_file():
        raise Refused(f"{public.name} holds no {RECIPIENT}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {RECIPIENT} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(recipient),
        "recipient": recipient.read_text(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `age` does.

    Core cannot write this, because the tools are this plugin's and so is the meaning of
    the files in its box (ADR-0032). Nothing here names cryptid or any of its verbs — the
    audience is a person with a shell, the container already open, and no reason to know
    what produced any of it.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_recover(request)

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    secret_box = home.prospective("secret", "age", name)
    public_box = home.prospective("public", "age", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

    if public is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been made yet",
                    body=(
                        "This key is declared but has never been created, so there is "
                        "nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this key is a directory named `<when>@<n>`, newest last. "
            f"The identity is `{IDENTITY}`, under {secret_box}, which only exists while "
            f"the container is open. The recipient `{RECIPIENT}` is under {public_box} "
            "and is never encrypted; both are plain text, one Bech32 line."
        ),
        commands=(
            Command(("ls", "-1", str(secret_box)), "the versions of the identity"),
            Command(("ls", "-1", str(public_box)), "and of the recipient"),
        ),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            f"`{RECIPIENT}` is the public half: a single Bech32 line, `age1…` for a "
            "conventional recipient or `age1pq1…` for a post-quantum hybrid one. `cat` "
            "reads it; nothing needs importing anywhere."
        ),
        commands=(Command(("cat", str(public.path / RECIPIENT))),),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            f"`{IDENTITY}` is the secret half `age` decrypts with directly: a single "
            "line beginning `AGE-SECRET-KEY-1…`. Anything encrypted to the matching "
            "recipient — including a group's merged recipients file this credential is "
            "a member of — decrypts with it."
        ),
        commands=(
            (
                Command(
                    (
                        "age",
                        "-d",
                        "-i",
                        str(secret.path / IDENTITY),
                        "-o",
                        "PLAINTEXT",
                        "CIPHERTEXT",
                    ),
                    "decrypt CIPHERTEXT with this identity",
                ),
            )
            if secret is not None
            else ()
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use)]}


VERBS = {
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "probe": probe,
    "export": export,
    "recover": recover,
    "proof": proof,
}


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv

    if len(arguments) != 1 or arguments[0] not in VERBS:
        known = ", ".join(VERBS)
        print(f"cryptid-plugin-age: expected one of {known}", file=sys.stderr)
        return 2

    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        print(f"cryptid-plugin-age: unreadable request: {error}", file=sys.stderr)
        return 2

    try:
        answer = VERBS[arguments[0]](request)
    except (Refused, LayoutRefused, OSError) as failure:
        print(f"cryptid-plugin-age: {failure}", file=sys.stderr)
        return 1

    print(json.dumps(answer))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
