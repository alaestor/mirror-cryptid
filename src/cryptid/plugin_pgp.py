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

`proof` is not implemented *yet*, and the reason is scope rather than PGP. PGP's joint
operation is a primary certifying its subkeys, and each subkey performing the purpose it
was declared for; a lone certify-only primary has no such pairing to check, and proving one
node against throwaway material would only be asking whether `sq` works, which is
`selftest`'s question. The capability lands with card subkeys (ADR-0030). Until then its
absence is how core knows it does not apply — there is no opt-out flag.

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
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import generations, selftest
from .home import Home
from .home import Refused as LayoutRefused

# The credential shapes this segment implements. Anything else is refused rather than
# approximated: a `hardware` PGP credential needs a card, and pretending otherwise would
# mint offline key material for a credential declared never to have any.
PURPOSE = "certification"
EXPOSURE = "offline"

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

# `sq` reports an expiry as a local-looking timestamp with a parenthetical duration after
# it. Core diffs `facts`, so the date is normalized here rather than leaving core to learn
# one tool's prose.
EXPIRES = re.compile(r"\A(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC")


class Refused(Exception):
    """This plugin will not do what was asked, and has changed nothing."""


def sq(home: Path, *args: str) -> str:
    """`sq` with an explicit, ephemeral home — never the tool's implicit default state.

    The danger is not the live ISO, where tool state vanishes at reboot anyway. It is code
    that quietly comes to depend on a cert store during one session and then behaves
    differently on a machine where that store is empty.
    """
    argv = ["sq", "--home", str(home), *args]

    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"sq: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{' '.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")


def userids(schema: dict[str, Any], name: str) -> list[str]:
    """The user IDs this credential is the primary for.

    They live in the schema's top-level `identity` block rather than on the credential,
    because "a person, and the key that speaks for them" is PGP's own hard relation and has
    no meaning outside this plugin. That block is why the whole manifest travels in the
    request: nothing on the credential itself would have told us who this key is for.
    """
    found = [
        identity["userids"]
        for identity in schema.get("identity", {}).values()
        if identity.get("primary") == name
    ]

    if not found:
        raise Refused(f"no identity in the schema names '{name}' as its primary")

    if len(found) > 1:
        raise Refused(f"more than one identity names '{name}' as its primary")

    return found[0]


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens."""
    attributes = target["attributes"]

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


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE],
        "algorithms": sorted(CIPHER_SUITES),
        "attributes": ["algorithm", "expiry", "purpose", "exposure"],
        "verbs": ["describe", "plan", "apply", "probe", "export"],
        "artifacts": {
            "secret": [KEY],
            "public": [CERT, REVOCATION],
        },
    }


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock. `apply` re-checks with the
    vault open and does nothing if the key is already there, which is why guessing high
    here costs a prompt rather than a key.
    """
    target = request["target"]
    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))

    # Fails now if the schema does not name this credential as somebody's primary, rather
    # than after the operator has typed the vault passphrase.
    identities = userids(request["schema"], target["name"])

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
    attributes = check_scope(target)
    home = Home(Path(request["home"]["root"]))
    identities = userids(request["schema"], target["name"])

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

            arguments = [
                "key",
                "generate",
                "--own-key",
                "--without-password",
                # A certify-only primary: no subkeys at all. `sq` adds signing,
                # authentication, and encryption subkeys unless each is refused by name.
                "--cannot-sign",
                "--cannot-authenticate",
                "--cannot-encrypt",
                "--cipher-suite",
                CIPHER_SUITES[attributes["algorithm"]],
                "--output",
                str(key),
                # Written straight into the public staging directory: the revocation
                # certificate is never secret and never needs to pass through the vault.
                "--rev-cert",
                str(revocation),
            ]

            for identity in identities:
                arguments += ["--userid", identity]

            if attributes.get("expiry") is not None:
                arguments += ["--expiration", attributes["expiry"]]

            sq(tool_home, *arguments)

            # `key delete` is how `sq` 1.4 strips secret material: it removes the secret
            # halves and writes what remains, which is the certificate.
            sq(
                tool_home,
                "key",
                "delete",
                f"--cert-file={key}",
                f"--output={certificate}",
            )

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

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": facts(observed),
    }


def facts(observed: dict[str, Any]) -> dict[str, Any]:
    """The shared-base fields core diffs, lifted out of PGP's own vocabulary.

    `verify` is a three-way diff and it has to work for every plugin, so `probe` answers
    twice: `observed` is this plugin's own detail, and `facts` is the small set of fields
    the shared credential base already declares (ADR-0012). Core compares `algorithm` for
    equality and never interprets it, which is exactly what schema.md says it does with the
    declared one.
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


VERBS = {
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "probe": probe,
    "export": export,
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
