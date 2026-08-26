"""The PGP credential plugin: a certify-only primary, and its revocation certificate.

Scope is narrow on purpose. This mints an `offline`, `certification`-purpose primary key
and nothing else — no signing subkey, no card binding, no host material. Those need
hardware and arrive with a later segment, and refusing them here loudly is better than
half-implementing them.

Written concretely, with no abstraction, because that is plugins.md's explicit
instruction: the contract between core and a plugin gets *extracted* at the third plugin,
where SSH fights the shape, not invented at the first. Everything here that looks like it
wants to be a helper for some future plugin is deliberately left as PGP's own business.

Two things are reused from core rather than reimplemented, and neither is a plugin ABI:
`home` and `generations` are the layout and versioning core owns on every plugin's behalf
(state.md), and `selftest` is the toolchain gate ADR-0018 puts in front of generative work.

`proof` answers `not-applicable` for every target this plugin is ever handed (ADR-0043),
and the reason is scope rather than PGP. PGP's joint operation is a primary certifying its
subkeys, and each subkey performing the purpose it was declared for; a lone certify-only
primary has no such pairing to check, and a group here is a merge of certificates rather
than a pairing either. Proving one node against throwaway material would only be asking
whether `sq` works, which is `selftest`'s question. The capability lands with card subkeys
(ADR-0030); until then the plugin says so in the answer rather than declining to ship the
verb.

## The files this plugin owns

Inside its `<class>/pgp/<name>/<generation>/` box, fixed and documented rather than
computed:

- `key.pgp`     — the transferable secret key, `secret` class, vault-resident
- `cert.pgp`    — the certificate, `public` class
- `revocation.pgp` — the pre-generated revocation certificate, `public` class

The revocation certificate being public is deliberate: it is useless to an attacker, who
can only use it to turn the key off, and priceless if the vault is ever destroyed. One
credential therefore produces artifacts on *both* sides of the vault boundary, which is the
concrete test that the class/type placement rules work in both directions.

No `expect`, anywhere. Sequoia takes every input on the command line and has no interactive
menus; if this plugin ever reaches for a pseudo-terminal, the operation is being done the
wrong way. Every `sq` invocation points at an explicit, ephemeral home (tooling.md).
"""

import json
import re
import shlex
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import generations, selftest
from .home import Home
from .home import Refused as LayoutRefused
from .manual import Command, Step

# The credential shapes this segment implements. Anything else is refused rather than
# approximated: a `hardware` PGP credential needs a card, and pretending otherwise would
# mint offline key material for a credential declared never to have any.
PURPOSE = "certification"
EXPOSURE = "offline"

# How close an expiry may come before this plugin says so. `verify`'s own operational
# constant moved here with the check it belongs to (ADR-0038): `algorithm` and `expiry`
# are this plugin's vocabulary, and a threshold for judging one is no less so.
WARNING_WINDOW = timedelta(days=30)

# The schema's `algorithm` is the plugin's own vocabulary (schema.md), so translating it
# into `sq`'s cipher suite is this plugin's job and nobody else's.
CIPHER_SUITES = {
    "ed25519": "cv25519",
    "rsa4096": "rsa4k",
}

# `sq inspect` names an algorithm family where the schema names a curve. Inverting the
# cipher-suite mapping would not do it: several suites report the same family.
ALGORITHMS = {
    "EdDSA": "ed25519",
    "RSA": "rsa4096",
}

KEY = "key.pgp"
CERT = "cert.pgp"
REVOCATION = "revocation.pgp"

# `sq` 1.4 has no machine-readable output, so `probe` reads the prose. `selftest`'s
# `sq.inspect-fingerprint` check is what makes that load-bearing rather than incidental:
# a release that reformats these lines fails there instead of here.
FIELDS = {
    "fingerprint": re.compile(r"^\s*Fingerprint:\s*(\S+)\s*$", re.MULTILINE),
    "algorithm": re.compile(r"^\s*Public-key algo:\s*(.+?)\s*$", re.MULTILINE),
    "created": re.compile(r"^\s*Creation time:\s*(.+?)\s*$", re.MULTILINE),
    "expires": re.compile(r"^\s*Expiration time:\s*(.+?)\s*$", re.MULTILINE),
    "flags": re.compile(r"^\s*Key flags:\s*(.+?)\s*$", re.MULTILINE),
}

USERID = re.compile(r"^\s*UserID:\s*(.+?)\s*$", re.MULTILINE)

# `sq keyring list` prints one line per certificate: "<n>. <fingerprint> <primary
# userid>". A group's `probe` reads a keyring rather than a lone certificate, so it needs
# this instead of `FIELDS`.
FINGERPRINT = re.compile(r"^\d+\.\s+([0-9A-Fa-f]{40})\s", re.MULTILINE)

# Where the printed sequence tells a person to put `sq`'s scratch home. `apply` uses a
# temporary directory whose name nobody could predict, and a printed command has to be one
# somebody can actually type, so this is the single word that differs between the sequence
# `plan` shows and the one `apply` runs. Everything else is the same words.
PRINTED_HOME = Path("/tmp/pgp-work/sq-home")

# The operations this plugin can be asked to explain. One, so far, and it is the one that
# creates the key: `rotate` and the rest arrive with the segments that implement them,
# rather than being listed here as something `explain` would have to invent an answer for.
OPERATIONS = ("apply",)

# `sq` reports an expiry as a local-looking timestamp with a parenthetical duration after
# it. This plugin judges it, so the date is normalized here rather than leaving that
# judgment to learn one tool's prose.
EXPIRES = re.compile(r"\A(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC")


class Refused(Exception):
    """This plugin will not do what was asked, and has changed nothing."""


def invocation(home: Path, *args: str) -> list[str]:
    """One `sq` argv, with an explicit, ephemeral home — never the implicit default state.

    The danger is not the live ISO, where tool state vanishes at reboot anyway. It is code
    that quietly comes to depend on a cert store during one session and then behaves
    differently on a machine where that store is empty.

    Built rather than run, because `plan` prints these and `apply` executes them, and they
    have to be the same words (ADR-0031).
    """
    return ["sq", "--home", str(home), *args]


def sq(home: Path, *args: str) -> str:
    return run(invocation(home, *args))


def run(argv: list[str]) -> str:
    """Run one built invocation, and hand back what it printed."""
    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"sq: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` and `expiry` are this plugin's own, declared under the credential's
    `config` block (ADR-0037) rather than at its root, so they are folded back onto the
    attributes this function returns — the rest of this plugin reads them by name and has
    no reason to know they arrived nested.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}

    if attributes["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' is a {attributes['purpose']} credential; this plugin "
            f"implements only the {PURPOSE} primary so far"
        )

    if attributes["exposure"] != EXPOSURE:
        raise Refused(
            f"'{target['name']}' is {attributes['exposure']}-exposure; card subkeys and "
            "host material need hardware and are not built yet"
        )

    if attributes["algorithm"] not in CIPHER_SUITES:
        known = ", ".join(sorted(CIPHER_SUITES))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which this "
            f"plugin cannot mint; it knows {known}"
        )

    if not attributes["userids"]:
        raise Refused(f"'{target['name']}' declares no user IDs to mint under")

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "pgp", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "pgp", name)


def inspect(work: Path, material: Path) -> dict[str, Any]:
    """What `sq` says about one file, as fields rather than prose."""
    prose = sq(work, "inspect", str(material))

    observed: dict[str, Any] = {
        field: (match.group(1) if (match := pattern.search(prose)) else None)
        for field, pattern in FIELDS.items()
    }
    observed["userids"] = USERID.findall(prose)

    return observed


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `sq` checks, because `sq` is the whole of this plugin's toolchain and a
    YubiKey's absence has nothing to say about minting an offline key.
    """
    # `selftest` builds its own tool home under whatever directory it is given, so it gets
    # one of its own: sharing would collide with this plugin's.
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="sq.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")


def mint(
    tool_home: Path,
    key: Path,
    certificate: Path,
    revocation: Path,
    attributes: dict[str, Any],
    identities: list[str],
) -> list[list[str]]:
    """The `sq` invocations that mint a certify-only primary. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, because two
    spellings of the same sequence is exactly the drift ADR-0004 is about. There is no
    branch in it: the same state produces the same words every time, which is what makes
    the printed sequence a promise rather than an illustration (ADR-0003).
    """
    generate = [
        "key",
        "generate",
        "--own-key",
        "--without-password",
        # A certify-only primary: no subkeys at all. `sq` adds signing, authentication,
        # and encryption subkeys unless each is refused by name.
        "--cannot-sign",
        "--cannot-authenticate",
        "--cannot-encrypt",
        "--cipher-suite",
        CIPHER_SUITES[attributes["algorithm"]],
        "--output",
        str(key),
        # Written straight into the public directory: the revocation certificate is never
        # secret and never needs to pass through the vault.
        "--rev-cert",
        str(revocation),
    ]

    for identity in identities:
        generate += ["--userid", identity]

    if attributes.get("expiry") is not None:
        generate += ["--expiration", attributes["expiry"]]

    return [
        invocation(tool_home, *generate),
        # `key delete` is how `sq` 1.4 strips secret material: it removes the secret halves
        # and writes what remains, which is the certificate.
        invocation(
            tool_home,
            "key",
            "delete",
            f"--cert-file={key}",
            f"--output={certificate}",
        ),
    ]


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named.

    `apply` builds its generation in a `.staging` directory and renames it into place, and
    that suffix is absent here on purpose: staging is cryptid's atomic-commit mechanism
    (ADR-0011), not a step in the procedure. A person following the printed commands writes
    straight to the final directory, because for them there is no half-finished state a
    later invocation could trip over.
    """
    secret = home.prospective("secret", "pgp", name)
    public = home.prospective("public", "pgp", name)
    written = generations.now()

    return (
        secret / f"{written}@{generations.next_number(secret)}",
        public / f"{written}@{generations.next_number(public)}",
    )


def mint_commands(
    home: Home, name: str, attributes: dict[str, Any], identities: list[str]
) -> list[dict[str, Any]]:
    """The mint sequence as `plan` prints it: the real one, plus its scaffolding.

    The two `sq` invocations come from `mint`, unchanged, so they are the words `apply`
    runs. Around them sit the directory creation and the cleanup that cryptid does in
    Python and a person does in the shell — and `sq`'s scratch home is the one thing that
    differs, since `apply`'s is a temporary directory nobody could type.
    """
    secret, public = prospective(home, name)
    generate, strip = mint(
        PRINTED_HOME,
        secret / KEY,
        public / CERT,
        public / REVOCATION,
        attributes,
        identities,
    )

    return [
        {
            "argv": ["mkdir", "-p", str(PRINTED_HOME), str(secret), str(public)],
            "summary": "a scratch home for sq, and the directories the material lands in",
        },
        {
            "argv": generate,
            "summary": "mint the primary and its revocation certificate",
        },
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]


def group_certificates(home: Home, members: list[str]) -> list[Path]:
    """Each member's current certificate, in declaration order.

    Merging reads only the always-public `cert.pgp` half of each member (the file a PGP
    credential produces regardless of its own exposure), so materializing a group never
    needs the vault open, unlike minting one.
    """
    certificates = []

    for member in members:
        public = generations.current(public_artifact(home, member))

        if public is None or not (public.path / CERT).is_file():
            raise Refused(
                f"group member '{member}' has no certificate to merge yet; mint it first"
            )

        certificates.append(public.path / CERT)

    return certificates


def merge(tool_home: Path, output: Path, certificates: list[Path]) -> list[str]:
    """The `sq` invocation that materializes a group. Written once, here.

    `apply` runs this and `plan` prints it, from this one function, for the reason `mint`
    is (ADR-0003/ADR-0031): two spellings of the same sequence is exactly the drift that
    would let them disagree.
    """
    return invocation(
        tool_home,
        "keyring",
        "merge",
        *(str(certificate) for certificate in certificates),
        "--output",
        str(output),
    )


def group_box(home: Home, target: dict[str, Any]) -> Path:
    """Where this group's own materialization lives, printed rather than written to."""
    return home.prospective(target["attributes"]["class"], "pgp", target["name"])


def merge_commands(
    home: Home, target: dict[str, Any], certificates: list[Path]
) -> list[dict[str, Any]]:
    """The merge sequence as `plan` prints it: the real one, plus its scaffolding."""
    box = group_box(home, target)
    written = generations.now()
    staged = box / f"{written}@{generations.next_number(box)}"
    output_name = target["attributes"]["output"]

    return [
        {
            "argv": ["mkdir", "-p", str(PRINTED_HOME), str(staged)],
            "summary": "a scratch home for sq, and the directory this generation lands in",
        },
        {
            "argv": merge(PRINTED_HOME, staged / output_name, certificates),
            "summary": f"merge {len(certificates)} member certificate(s) into {output_name}",
        },
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home; it does not survive",
        },
    ]


def group_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this group would do.

    Unlike a credential's `plan`, this never has to declare the vault or guess at the
    generative case: merging reads only public certificates, so whether they exist is
    always readable from here, and the answer is always the same shape (ADR-0045 — a
    group re-derives, it never mints).
    """
    target = request["target"]
    home = Home(Path(request["home"]["root"]))
    certificates = group_certificates(home, target["attributes"]["members"])

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(certificates)} member certificate(s) into "
                    f"{target['attributes']['output']}"
                ),
                "commands": merge_commands(home, target, certificates),
            }
        ],
    }


def group_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the group: merge every member's current certificate into one file.

    Never generative — nothing here is minted, so it never spends a touch and never
    strictly needs the vault; `home.artifact()` still gates a `secret`-class group's own
    box on the vault being open, the same way it would for anything else written there.
    """
    target = request["target"]
    attributes = target["attributes"]
    home = Home(Path(request["home"]["root"]))
    certificates = group_certificates(home, attributes["members"])

    box = home.artifact(attributes["class"], "pgp", target["name"])

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        tool_home = Path(scratch) / "sq-home"
        tool_home.mkdir()

        with generations.stage(box) as staged:
            output = staged.path / attributes["output"]
            run(merge(tool_home, output, certificates))
            committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merged {len(certificates)} member certificate(s) into "
                    f"{committed.name}/{attributes['output']}"
                ),
            }
        ],
    }


def group_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a group's materialization: does the file on disk still name
    exactly the members' current certificates.

    Reads only public halves — the merged file and every member's certificate — so this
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
        "fingerprints": None,
    }

    if output is not None and output.is_file():
        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            observed["fingerprints"] = sorted(
                FINGERPRINT.findall(sq(work, "keyring", "list", str(output)))
            )

    findings: list[dict[str, str]] = []

    if observed["fingerprints"] is not None:
        try:
            certificates = group_certificates(home, attributes["members"])
        except Refused as error:
            findings.append({"level": "problem", "message": str(error)})
        else:
            with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
                work = Path(scratch) / "sq-home"
                work.mkdir()
                expected = sorted(
                    inspect(work, certificate)["fingerprint"]
                    for certificate in certificates
                )

            if expected != observed["fingerprints"]:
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
        "facts": {"exists": observed["fingerprints"] is not None},
        "findings": findings,
    }


def group_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this group's file with cryptid gone: what it is, and how to read it.

    Core cannot write this, because the meaning of the file is this plugin's the same way
    a credential's is (ADR-0032). Nothing here names cryptid or any of its verbs.
    """
    target = request["target"]
    attributes = target["attributes"]
    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    box = home.prospective(attributes["class"], "pgp", name)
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
            f"under {box}. It holds `{attributes['output']}`, a plain OpenPGP keyring "
            "with no secret material in it: every member's own certificate, concatenated."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this file"),),
    )

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The file is a concatenation of the members' certificates. `sq` lists every "
            "one it holds without importing anything anywhere."
        ),
        commands=(Command(("sq", "keyring", "list", str(output))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE],
        "algorithms": sorted(CIPHER_SUITES),
        "attributes": ["algorithm", "expiry", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [KEY],
            "public": [CERT, REVOCATION],
        },
    }


def proof(_request: dict[str, Any]) -> dict[str, Any]:
    """This plugin's answer is always `not-applicable`: see the module docstring.

    A lone certify-only primary has no subkey pairing to check, and a group here is a merge
    of certificates rather than a joint operation to re-verify. Card subkeys are where this
    capability lands (ADR-0030); until then every target gets the same answer, which is what
    makes it an honest answer rather than a stub.
    """
    return {
        "result": "not-applicable",
        "reason": (
            "this plugin mints a certify-only primary with no subkey pairing to check, "
            "and a group is a merge of certificates rather than a joint operation; proof "
            "lands with card subkeys (ADR-0030)"
        ),
    }


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock. `apply` re-checks with the
    vault open and does nothing if the key is already there, which is why guessing high
    here costs a prompt rather than a key.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_plan(request)

    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))
    identities = attributes["userids"]

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a certify-only {attributes['algorithm']} primary for "
                        f"{', '.join(identities)} (the vault is closed, so whether one "
                        "already exists cannot be read from here)"
                    ),
                    "commands": mint_commands(
                        home, target["name"], attributes, identities
                    ),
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
                    f"mint a certify-only {attributes['algorithm']} primary for "
                    f"{', '.join(identities)}, with its revocation certificate"
                ),
                "commands": mint_commands(home, target["name"], attributes, identities),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the primary, or report that there is nothing to mint.

    The secret generation commits first and the public one second. Both are staged before
    either commits, so a failure leaves neither; and in the window between the two renames
    the app home holds a key with no published certificate, which is recoverable, rather
    than a published certificate with no key, which is a lie.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_apply(request)

    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))
    identities = attributes["userids"]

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

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        work = Path(scratch)
        gate(work)

        # An ephemeral home per invocation, inside a directory that is removed on the way
        # out. `sq` writes nothing outside it, so there is no cert store to leak into.
        tool_home = work / "sq-home"
        tool_home.mkdir()

        written = generations.now()

        with (
            generations.stage(secret, written=written) as staged_secret,
            generations.stage(public, written=written) as staged_public,
        ):
            key = staged_secret.path / KEY
            revocation = staged_public.path / REVOCATION
            certificate = staged_public.path / CERT

            for argv in mint(
                tool_home, key, certificate, revocation, attributes, identities
            ):
                run(argv)

            if certificate.read_bytes() == key.read_bytes():
                raise Refused("the extracted certificate still carries the secret key")

            observed = inspect(tool_home, certificate)

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted {observed['fingerprint']} as {minted.name}, with its "
                    f"certificate and revocation certificate as {published.name}"
                ),
            }
        ],
        "observed": observed,
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality, off the filesystem and the certificate itself.

    This is what makes the record a cache rather than an authority, so it reports what is
    *there* and never what was declared. It reads the public certificate by preference, so
    that it stays touchless and answerable with the vault closed — `verify` has to be cheap
    enough to run freely, and a probe that demanded an unlock would not be.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_probe(request)

    home = Home(Path(request["home"]["root"]))

    public = generations.current(public_artifact(home, target["name"]))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "certificate": None,
    }

    if home.vault_is_open:
        secret = generations.current(secret_artifact(home, target["name"]))
        observed["secret"] = secret.name if secret else None
        observed["key"] = bool(secret and (secret.path / KEY).is_file())
    else:
        # Not "no key": the vault is shut and this verb declines to open it.
        observed["key"] = None

    if public is not None and (public.path / CERT).is_file():
        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            observed["certificate"] = inspect(work, public.path / CERT)

        observed["revocation"] = (public.path / REVOCATION).is_file()

    declared = {**target["attributes"], **target["attributes"].get("config", {})}
    known = facts(observed)

    findings = []

    if known["exists"]:
        findings += algorithm_agrees(declared.get("algorithm"), known["algorithm"])
        findings += expiry_is_not_imminent(known["expires"])

    if home.vault_is_open and known["exists"] and not observed["key"]:
        # The certificate exists but the vault is open and `key.pgp` is not there. Whose
        # judgment this is follows from scope (ADR-0038): the fact came from this plugin's
        # own box, so the plugin forms the opinion rather than handing the fact to core
        # and letting it go unread (artifact-model.md#known-gaps-and-a-future-rework-of-verify).
        findings.append(
            {
                "level": "problem",
                "message": (
                    f"the certificate exists but {KEY} does not; the secret key is "
                    "missing or was never produced here"
                ),
            }
        )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": known["exists"]},
        "findings": findings,
    }


def facts(observed: dict[str, Any]) -> dict[str, Any]:
    """This plugin's own detail, reduced to the fields it judges its own `Finding`s from.

    `verify` is a three-way diff and it has to work for every plugin, so `probe` answers
    twice: `observed` is this plugin's own detail, and this is the intermediate shape
    `probe` uses to build `findings` and the one shared fact — `exists` — core still reads
    directly (ADR-0038; `algorithm` and `expiry` are this plugin's own to judge, not
    core's).
    """
    certificate = observed.get("certificate")

    if certificate is None:
        return {"exists": False, "algorithm": None, "expires": None}

    return {
        "exists": True,
        # `sq inspect` names the algorithm family; the schema names the curve. They are the
        # same claim in two vocabularies, so this reports the one the schema uses.
        "algorithm": ALGORITHMS.get(certificate["algorithm"]),
        "expires": expires(certificate["expires"]),
        "fingerprint": certificate["fingerprint"],
    }


def now() -> datetime:
    return datetime.now(UTC)


def algorithm_agrees(
    declared: str | None, observed: str | None
) -> list[dict[str, str]]:
    """Declared versus observed, which is the disagreement that is only ever reported.

    This plugin compares these for equality and never interprets them (schema.md): the
    strings are its own vocabulary, and an algorithm this plugin thought it understood
    would be an algorithm it could be wrong about.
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
                    f"declares algorithm '{declared}' but observation reports "
                    f"'{observed}'; this needs a plan and an apply, and verify will not "
                    "heal it"
                ),
            }
        ]

    return [{"level": "ok", "message": f"algorithm is '{declared}', as declared"}]


def expiry_is_not_imminent(expires: str | None) -> list[dict[str, str]]:
    """No expiry closer than its warning threshold."""
    if expires is None:
        return []

    remaining = datetime.fromisoformat(expires) - now()

    if remaining <= timedelta(0):
        return [{"level": "problem", "message": f"expired on {expires}"}]

    if remaining <= WARNING_WINDOW:
        return [
            {
                "level": "warning",
                "message": f"expires on {expires}, in {remaining.days} day(s)",
            }
        ]

    return [{"level": "ok", "message": f"expires on {expires}"}]


def expires(reported: str | None) -> str | None:
    """`sq`'s expiry prose as an ISO 8601 instant, or `None` for a key that never expires."""
    if reported is None or reported.strip() == "never":
        return None

    match = EXPIRES.match(reported)

    if match is None:
        raise Refused(f"`sq` reported an expiry this plugin cannot read: {reported!r}")

    return match.group(1).replace(" ", "T") + "Z"


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public certificate. Derived, touchless, and safe to hand anyone."""
    target = request["target"]
    home = Home(Path(request["home"]["root"]))

    public = generations.current(public_artifact(home, target["name"]))

    if public is None:
        raise Refused(f"'{target['name']}' has no public generation to export")

    certificate = public.path / CERT

    if not certificate.is_file():
        raise Refused(f"{public.name} holds no {CERT}")

    return {
        "requires": [],
        "actions": [
            {"kind": "derived", "summary": f"exported {CERT} from {public.name}"}
        ],
        "generation": public.name,
        "path": str(certificate),
        "certificate": certificate.read_text(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this key with cryptid gone: where it is, and what `sq` and `gpg` do.

    Core cannot write this, because the tools are this plugin's and so is the meaning of
    the files in its box (ADR-0032). Nothing here names cryptid or any of its verbs — the
    audience is a person with a shell, the container already open, and no reason to know
    what produced any of it.

    The secret half is named exactly when the vault is open, and described by its directory
    when it is not. In practice it is exact: `RECOVERY.md` regenerates after `apply`, and
    minting a key needs the vault open anyway.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group_recover(request)

    name = target["name"]
    home = Home(Path(request["home"]["root"]))

    secret_box = home.prospective("secret", "pgp", name)
    public_box = home.prospective("public", "pgp", name)
    public = generations.current(public_box)
    secret = generations.current(secret_box) if home.vault_is_open else None

    where = Step(
        title=f"{name}: where the material is",
        body=(
            f"Every version of this key is a directory named `<when>@<n>`, newest last. "
            f"The secret key is `{KEY}`, under {secret_box}, which only exists while the "
            f"container is open. The certificate `{CERT}` and the pre-made revocation "
            f"certificate `{REVOCATION}` are under {public_box} and are never encrypted."
        ),
        commands=(
            Command(("ls", "-1", str(secret_box)), "the versions of the secret key"),
            Command(("ls", "-1", str(public_box)), "and of the public material"),
        ),
    )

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

    certificate = public.path / CERT
    revocation = public.path / REVOCATION

    read = Step(
        title=f"{name}: read what it is",
        body=(
            "The certificate is the public half: fingerprint, algorithm, user IDs, and "
            "expiry. It is a file, and `sq` reads it without importing anything anywhere."
        ),
        commands=(Command(("sq", "inspect", str(certificate))),),
    )

    use = Step(
        title=f"{name}: use it",
        body=(
            "The secret key file is a transferable secret key in the standard OpenPGP "
            "format, so any implementation takes it. This one certifies — it signs other "
            "keys and user IDs, and it is not a key for signing documents or encrypting."
        ),
        commands=(
            (Command(("gpg", "--import", str(secret.path / KEY)), "into GnuPG"),)
            if secret is not None
            else ()
        ),
    )

    revoke = Step(
        title=f"{name}: turn it off",
        body=(
            "The revocation certificate was made at the same time as the key and needs "
            "neither the key nor the container. Importing it and publishing the result "
            "retires the key permanently; there is no undo, which is why it lives beside "
            "the certificate rather than inside the container."
        ),
        commands=(
            Command(("gpg", "--import", str(revocation)), "revoke it, irreversibly"),
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use, revoke)]}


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
        print(f"cryptid-plugin-pgp: expected one of {known}", file=sys.stderr)
        return 2

    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        print(f"cryptid-plugin-pgp: unreadable request: {error}", file=sys.stderr)
        return 2

    try:
        answer = VERBS[arguments[0]](request)
    except (Refused, LayoutRefused, OSError) as failure:
        print(f"cryptid-plugin-pgp: {failure}", file=sys.stderr)
        return 1

    print(json.dumps(answer))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
