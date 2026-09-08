"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import generations, plugins
from ..home import Home
from ..manual import Command, Step
from . import group, landing, mechanism, mint, scope, tool
from .constants import (
    ALGORITHMS,
    APPLET,
    CERT,
    CIPHER_SUITES,
    EXPIRES,
    EXPOSURE,
    KEY,
    OPERATIONS,
    PURPOSE,
    SUBKEY_PURPOSES,
    WARNING_WINDOW,
)
from .errors import Refused


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything.

    `requires` is a per-verb ceiling (ADR-0049): the most that verb could ever need, over
    any target. `plan` and `apply` can mint, so both may need the vault. `proof` answers
    `not-applicable` for a lone credential or a group (ADR-0043, ADR-0030) but for a
    landing spends the User PIN to read the card's own live certificate back and, for
    SIG/DEC, run a real function check (`landing.landing_proof`) — so it needs the vault
    too, the same ceiling `plan`/`apply` already declare. `describe`, `probe`, `export`,
    and `recover` are all touchless.

    `applet` names where a landing of this plugin's material lands (ADR-0055): a card
    subkey lives on the OpenPGP applet, so `plugins.applet` — and the reset annotation
    `endangered.py` builds from it — has something to read. Missing this key would make a
    landed SIG/DEC/AUT subkey invisible to a PIV or FIDO2 applet reset's blast radius, the
    exact silent gap ADR-0055 exists to close.
    """
    return {
        "purposes": [PURPOSE, *SUBKEY_PURPOSES],
        "exposures": [EXPOSURE, "hardware", "host-resident"],
        "contract": plugins.CONTRACT_VERSION,
        "algorithms": sorted(CIPHER_SUITES),
        "attributes": [
            "algorithm",
            "expiry",
            "purpose",
            "exposure",
            "userids",
            "certifiedBy",
        ],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [KEY],
            "public": [CERT],
        },
        # `plan`/`apply`/`proof` share one ceiling across both `credentials` and
        # `landings` targets (ADR-0049: the most a verb could ever need, over any target),
        # rather than a ceiling per target kind — a lone credential's `plan`/`apply` never
        # exceeds `vault-unlocked`, but a landing's does: `oct admin generate`/`import`
        # spend both the Admin and User PIN, and `landing.landing_proof` spends the User
        # PIN to read the card back. The `pin` entry covers any role or device
        # (`Requirement.kind` alone is what a ceiling check compares against, never its
        # detail), so it names the requirement kind once rather than enumerating every
        # `{device}.{applet}.{role}` a schema could ever produce.
        # `probe` is touchless for a lone credential (reads only what a shut vault already
        # exposes), but `landing.landing_probe` always calls `oct status` for real -- a
        # landing's own reality has no other source (module docstring, "PIN-less, like the
        # credential plugin's own `probe`"). `card-present` names that: no PIN, no touch,
        # but a real reader has to answer, which a fake-tier run has none of.
        "requires": {
            "plan": ["vault-unlocked", {"pin": True}],
            "apply": ["vault-unlocked", {"pin": True}],
            "proof": ["vault-unlocked", {"pin": True}],
            "probe": [{"card-present": True}],
        },
        "applet": APPLET,
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """A landing dispatches to `landing.landing_proof` (ADR-0030), an `outputs` target to
    `mechanism.mechanism_proof` (ADR-0080); everything else this plugin can be handed
    answers `not-applicable`.

    A lone certify-only primary has no subkey pairing to check, and a group here is a merge
    of certificates rather than a joint operation to re-verify -- card subkeys and
    `pgp-revoke` outputs are the two shapes with a real proof to run, so they are the ones
    this dispatches rather than answering the same way as everything else.
    """
    target = request["target"]

    if target["kind"] == "landings":
        return landing.landing_proof(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_proof(request)

    return {
        "result": "not-applicable",
        "reason": (
            "this plugin mints a certify-only primary with no subkey pairing to check, "
            "and a group is a merge of certificates rather than a joint operation; proof "
            "runs only for card subkeys landed on an applet (ADR-0030)"
        ),
    }


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock: `plan` may overstate the work
    and never understate it
    (docs/plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong). `apply`
    re-checks with the vault open and does nothing if the key is already there, which is why
    guessing high here costs a prompt rather than a key. Core says once, in its own voice,
    that the plan was computed with the vault shut.

    A `hardware`-exposure primary (ADR-0070) has nothing for this to mint at all: its
    material comes only from a landing's `oct admin generate`, so this reports no action
    rather than reaching for `sq` at a card it has no way to touch.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_plan(request)

    if target["kind"] == "landings":
        return landing.landing_plan(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_plan(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if attributes["purpose"] == PURPOSE:
        return _plan_primary(home, target, attributes)

    return _plan_subkey(home, target, attributes)


def _plan_primary(
    home: Home, target: dict[str, Any], attributes: dict[str, Any]
) -> dict[str, Any]:
    if attributes["exposure"] == "hardware":
        return {"requires": [], "actions": []}

    identities = attributes["userids"]

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a certify-only {attributes['algorithm']} primary for "
                        f"{', '.join(identities)}"
                    ),
                    "commands": mint.mint_commands(
                        home, target["name"], attributes, identities
                    ),
                }
            ],
        }

    if generations.current(scope.secret_artifact(home, target["name"])) is not None:
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"mint a certify-only {attributes['algorithm']} primary for "
                    f"{', '.join(identities)}"
                ),
                "commands": mint.mint_commands(
                    home, target["name"], attributes, identities
                ),
            }
        ],
    }


def _plan_subkey(
    home: Home, target: dict[str, Any], attributes: dict[str, Any]
) -> dict[str, Any]:
    """The `offline` half of ADR-0070: minting a sign/encrypt/authenticate subkey under a
    named, already-vault-resident `certifiedBy` primary. Unlike a primary, the commands
    themselves depend on that primary's current key, which the vault holds — so with the
    vault shut this can still overstate honestly (`plan` may), but it cannot print the
    words `apply` will run, only say what it will do once it can read them.

    A `hardware`-exposure subkey (ADR-0070) is landed straight onto a token by
    `landing.py`'s own `generate-on-card`/`copy-to-card` origins; there is nothing for this
    to mint, mirroring `_plan_primary`'s own hardware branch above."""
    if attributes["exposure"] == "hardware":
        return {"requires": [], "actions": []}

    certified_by = attributes["certifiedBy"]

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['purpose']} subkey under '{certified_by}', "
                        "once the vault is open to read it"
                    ),
                }
            ],
        }

    if generations.current(scope.secret_artifact(home, target["name"])) is not None:
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"mint a {attributes['algorithm']} {attributes['purpose']} subkey "
                    f"under '{certified_by}'"
                ),
                "commands": mint.mint_subkey_commands(
                    home, target["name"], attributes, certified_by
                ),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the primary or subkey, or report that there is nothing to mint.

    The secret generation commits first and the public one second. Both are staged before
    either commits, so a failure leaves neither; and in the window between the two renames
    the app home holds a key with no published certificate, which is recoverable, rather
    than a published certificate with no key, which is a lie.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_apply(request)

    if target["kind"] == "landings":
        return landing.landing_apply(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_apply(request)

    attributes = scope.check_scope(target)
    home = Home(Path(request["home"]["root"]))

    if attributes["purpose"] == PURPOSE:
        return _apply_primary(home, target, attributes)

    return _apply_subkey(home, target, attributes)


def _recover_certificate(
    orphan: generations.Generation, public: Path
) -> dict[str, Any]:
    """`apply`'s repair path for both primary and subkey: `orphan` was minted and stripped
    to a certificate once already; only that certificate never committed. Rerun `key
    delete` against the key still on disk in `orphan` and commit only the certificate --
    never `key generate`/`key subkey add` again, which would mint a second key."""
    key = orphan.path / KEY

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        work = Path(scratch)
        scope.gate(work)

        tool_home = work / "sq-home"
        tool_home.mkdir()

        with generations.stage(public, written=orphan.written) as staged_public:
            certificate = staged_public.path / CERT
            tool.run(mint.strip_secret(tool_home, key, certificate))

            if certificate.read_bytes() == key.read_bytes():
                raise Refused("the extracted certificate still carries the secret key")

            observed = scope.inspect(tool_home, certificate)
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"{orphan.name} was minted but its certificate never committed; "
                    f"extracted it now as {published.name}, without reminting"
                ),
            }
        ],
        "observed": observed,
    }


def _apply_primary(
    home: Home, target: dict[str, Any], attributes: dict[str, Any]
) -> dict[str, Any]:
    if attributes["exposure"] == "hardware":
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is hardware-exposure; its landing mints the key, "
                "not this apply"
            ),
        }

    identities = attributes["userids"]

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_certificate(orphan, public)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        work = Path(scratch)
        scope.gate(work)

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
            certificate = staged_public.path / CERT

            for argv in mint.mint(
                tool_home,
                key,
                certificate,
                tool_home / "rev-cert.pgp",
                attributes,
                identities,
            ):
                tool.run(argv)

            if certificate.read_bytes() == key.read_bytes():
                raise Refused("the extracted certificate still carries the secret key")

            observed = scope.inspect(tool_home, certificate)

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted {observed['fingerprint']} as {minted.name}, with its "
                    f"certificate as {published.name}"
                ),
            }
        ],
        "observed": observed,
    }


def _apply_subkey(
    home: Home, target: dict[str, Any], attributes: dict[str, Any]
) -> dict[str, Any]:
    """Mint an `offline` sign/encrypt/authenticate subkey under `certifiedBy`'s current
    secret key. No revocation certificate — unlike a primary, a subkey is retired by
    revoking or expiring itself, never by the primary's own."""
    if attributes["exposure"] == "hardware":
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is hardware-exposure; its landing mints the key, "
                "not this apply"
            ),
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    certified_by = attributes["certifiedBy"]
    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_certificate(orphan, public)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    primary_key = mint.primary_key(home, target["name"], certified_by)

    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        work = Path(scratch)
        scope.gate(work)

        tool_home = work / "sq-home"
        tool_home.mkdir()

        written = generations.now()

        with (
            generations.stage(secret, written=written) as staged_secret,
            generations.stage(public, written=written) as staged_public,
        ):
            key = staged_secret.path / KEY
            certificate = staged_public.path / CERT

            for argv in mint.mint_subkey(
                tool_home, primary_key, key, certificate, attributes
            ):
                tool.run(argv)

            if certificate.read_bytes() == key.read_bytes():
                raise Refused("the extracted certificate still carries the secret key")

            observed = scope.inspect(tool_home, certificate)

            minted = staged_secret.commit()
            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"minted a {attributes['purpose']} subkey under '{certified_by}' as "
                    f"{minted.name}, with its certificate as {published.name}"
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
        return group.group_probe(request)

    if target["kind"] == "landings":
        return landing.landing_probe(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_probe(request)

    home = Home(Path(request["home"]["root"]))

    public = generations.current(scope.public_artifact(home, target["name"]))

    observed: dict[str, Any] = {
        "public": public.name if public else None,
        "secret": None,
        "certificate": None,
    }

    if home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, target["name"]))
        observed["secret"] = secret.name if secret else None
        observed["key"] = bool(secret and (secret.path / KEY).is_file())
    else:
        # Not "no key": the vault is shut and this verb declines to open it.
        observed["key"] = None

    if public is not None and (public.path / CERT).is_file():
        with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
            work = Path(scratch) / "sq-home"
            work.mkdir()
            observed["certificate"] = scope.inspect(work, public.path / CERT)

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
                "name": "pgp-secret-material-missing",
            }
        )

    findings += sole_certifier(target, request["schema"])

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": known["exists"]},
        "findings": findings,
    }


def sole_certifier(
    target: dict[str, Any], schema: dict[str, Any]
) -> list[dict[str, str]]:
    """A `hardware`-exposure certification primary (ADR-0070) landed on one token only.

    Not a refusal (`pgp.nix`'s SIG-collision assertion already refuses the one shape that
    is genuinely unrepresentable): a single landing is a legitimate, if fragile, choice --
    the only copy of the primary lives on whichever token holds it, and losing that token
    loses certification. `verify` says so; the operator decides whether that is the
    deployment they meant (ADR-0073's whole point), rather than cryptid refusing a
    declaration that is not wrong, only exposed.
    """
    if target["attributes"].get("exposure") != "hardware":
        return []

    landed_on = [
        landing
        for landing in schema.get("landings", {}).values()
        if landing.get("credential") == target["name"]
    ]

    if len(landed_on) > 1:
        return []

    return [
        {
            "level": "warning",
            "message": (
                "this hardware-exposure certification primary is landed on "
                f"{'no device' if not landed_on else 'only one device'}; losing "
                "that token loses the only copy of the certifier"
            ),
            "name": "sole-certifier",
        }
    ]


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
                "name": "pgp-algorithm-agrees",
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
                "name": "pgp-algorithm-agrees",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"algorithm is '{declared}', as declared",
            "name": "pgp-algorithm-agrees",
        }
    ]


def expiry_is_not_imminent(expires: str | None) -> list[dict[str, str]]:
    """No expiry closer than its warning threshold."""
    if expires is None:
        return []

    remaining = datetime.fromisoformat(expires) - now()

    if remaining <= timedelta(0):
        return [
            {
                "level": "problem",
                "message": f"expired on {expires}",
                "name": "pgp-expiry-imminent",
            }
        ]

    if remaining <= WARNING_WINDOW:
        return [
            {
                "level": "warning",
                "message": f"expires on {expires}, in {remaining.days} day(s)",
                "name": "pgp-expiry-imminent",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"expires on {expires}",
            "name": "pgp-expiry-imminent",
        }
    ]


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

    if target["kind"] == "outputs":
        return mechanism.mechanism_export(request)

    home = Home(Path(request["home"]["root"]))

    public = generations.current(scope.public_artifact(home, target["name"]))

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
        return group.group_recover(request)

    if target["kind"] == "landings":
        return landing.landing_recover(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_recover(request)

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
            f"container is open. The certificate `{CERT}` is under {public_box} and is "
            "never encrypted. A revocation certificate, if one has been declared for this "
            "credential, is a separate `pgp-revoke` output with its own recovery -- ask "
            "for that output's name instead of this credential's own."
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
