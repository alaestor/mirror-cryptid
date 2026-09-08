"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface."""

import tempfile
from pathlib import Path
from typing import Any

from .. import generations, plugins
from ..home import Home
from ..manual import Command, Step
from . import group, landing, mechanism, mint, roundtrip, scope, tool
from .constants import (
    APPLET,
    EXPOSURE,
    IDENTITY,
    KEYGEN_FLAG,
    OPERATIONS,
    PURPOSE,
    RECIPIENT,
)
from .errors import Refused


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything.

    `requires` is a per-verb ceiling (ADR-0049): the most that verb could ever need, over
    any target. `plan` and `apply` can mint, so both may need the vault; `proof` reads a
    secret identity for both a lone credential's own round trip and a group's joint one,
    so it needs the vault too. `describe`, `probe`, `export`, and `recover` are all
    touchless and read only what a closed vault already exposes.

    `applet` names where a landing of this plugin's material lands (ADR-0055), the same
    reason `plugin_pgp.verbs.describe` carries one: an identity landed on the PIV applet
    has to be visible to a PIV or FIDO2 applet reset's blast radius, or `endangered.py`
    would have no way to know it exists.
    """
    return {
        "contract": plugins.CONTRACT_VERSION,
        "purposes": [PURPOSE],
        "exposures": [EXPOSURE, "hardware"],
        "algorithms": sorted(KEYGEN_FLAG),
        "attributes": ["algorithm", "purpose", "exposure"],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [IDENTITY],
            "public": [RECIPIENT],
        },
        # See plugin_pgp.verbs.describe's identical note: one ceiling per verb, over both
        # `credentials` and `landings` targets (ADR-0049) — a landing's `plan`/`apply`
        # spends the management key and the PIV PIN (`landing.landing_plan`/
        # `landing_apply`), and `proof` spends the PIN too, so `pin` has to be in the
        # ceiling alongside `vault-unlocked`, not just the lone-credential case.
        # `probe` is touchless for a lone credential, but `landing.landing_probe` always
        # calls `age-plugin-yubikey --identity` for real -- the same "card-present" note
        # `plugin_pgp.verbs.describe` carries for its own landing probe.
        # `export` gains its own entry alongside the three that already needed one:
        # `age-encrypt`'s `export` (ADR-0071/ADR-0078) fingerprints `material`, which is
        # always `secret`-class, so it needs the vault open where a lone credential's own
        # `export` -- the public recipient -- never did. Over-declaring the ceiling for
        # the targets that do not need it is exactly what ADR-0049 allows.
        "requires": {
            "plan": ["vault-unlocked", {"pin": True}],
            "apply": ["vault-unlocked", {"pin": True}],
            "proof": ["vault-unlocked", {"pin": True}],
            "probe": [{"card-present": True}],
            "export": ["vault-unlocked"],
        },
        "applet": APPLET,
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove a lone credential by a self round trip; a group's joint proof is `group_proof`.

    Applicability is a property of the target, not of this plugin (ADR-0043): a group's
    *joint* proof — the merged file, decrypted by every member — is dispatched to
    `group_proof` below rather than answered `not-applicable`.
    """
    target = request["target"]

    if target["kind"] == "groups":
        return group.group_proof(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_proof(request)

    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    secret = generations.current(scope.secret_artifact(home, name))
    public = generations.current(scope.public_artifact(home, name))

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
    proved, reason = roundtrip.round_trip(identity, recipient)

    return {"result": "proved" if proved else "failed", "reason": reason}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out.

    With the vault closed there is no honest way to tell whether the key already exists, so
    this reports the generative case and declares the unlock: `plan` may overstate the work
    and never understate it (docs/plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong).
    `apply` re-checks with the vault open and does nothing if the key is already there, and
    core says once, in its own voice, that the plan was computed with the vault shut.

    `apply`'s round-trip proof spends nothing beyond what minting already needed — it is
    software only, so it costs no touch and needs no requirement of its own here; ADR-0044
    still puts the obligation to account for it on this function, not on core.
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

    # A `hardware`-exposure credential has nothing for this to mint at all: its material
    # comes only from a landing's `age-plugin-yubikey`, so this reports no action rather
    # than reaching for a software `age-keygen` it has no business running (mirrors
    # `plugin_pgp.verbs._plan_primary`'s own hardware branch).
    if attributes["exposure"] == "hardware":
        return {"requires": [], "actions": []}

    if not home.vault_is_open:
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"mint a {attributes['algorithm']} identity and its recipient "
                        f"for '{target['name']}'"
                    ),
                    "commands": mint.mint_commands(home, target["name"], attributes),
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
                    f"mint a {attributes['algorithm']} identity and its recipient for "
                    f"'{target['name']}', proved by a round trip before it commits"
                ),
                "commands": mint.mint_commands(home, target["name"], attributes),
            }
        ],
    }


def _recover_recipient(
    orphan: generations.Generation, public: Path, attributes: dict[str, Any]
) -> dict[str, Any]:
    """`apply`'s repair path: `orphan` minted and proved once already; only its recipient
    never got committed. Re-derive that recipient from the still-vault-resident identity
    and re-prove the pair, but never run `age-keygen`'s own generate step again -- the
    identity this derives from is not new."""
    identity = orphan.path / IDENTITY

    with tempfile.TemporaryDirectory(prefix="cryptid-age.") as scratch:
        scope.gate(Path(scratch))

        with generations.stage(public, written=orphan.written) as staged_public:
            recipient_file = staged_public.path / RECIPIENT
            tool.run(mint.mint(identity, recipient_file, attributes["algorithm"])[1])

            recipient = recipient_file.read_text().strip()

            proved, reason = roundtrip.round_trip(identity, recipient)
            if not proved:
                raise Refused(f"recovered recipient failed its own proof: {reason}")

            published = staged_public.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"{orphan.name} was minted but its recipient never committed; "
                    f"derived it now as {published.name}, without reminting"
                ),
            }
        ],
        "observed": {"recipient": recipient, "algorithm": attributes["algorithm"]},
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint the keypair, prove it works, then commit — or report there is nothing to mint.

    The secret generation and the public one stage together and commit together, and proof
    runs inside that same staging window: a keypair that fails its own round trip is a
    keypair `apply` never lets exist (ADR-0044). Failure at any point leaves neither half
    behind (ADR-0011) -- except a crash between the two `commit()` calls themselves
    (T17/`generations.orphaned`), which this checks for and repairs by deriving the
    missing recipient from the identity already minted, never by minting a second one.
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

    if attributes["exposure"] == "hardware":
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} is hardware-exposure; its landing mints the "
                "identity, not this apply"
            ),
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; secret material has nowhere to go")

    secret = scope.secret_artifact(home, target["name"])
    public = scope.public_artifact(home, target["name"])

    if (orphan := generations.orphaned(secret, public)) is not None:
        return _recover_recipient(orphan, public, attributes)

    if (existing := generations.current(secret)) is not None:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already exists as {existing.name}",
        }

    with tempfile.TemporaryDirectory(prefix="cryptid-age.") as scratch:
        scope.gate(Path(scratch))

        written = generations.now()

        with (
            generations.stage(secret, written=written) as staged_secret,
            generations.stage(public, written=written) as staged_public,
        ):
            identity = staged_secret.path / IDENTITY
            recipient_file = staged_public.path / RECIPIENT

            for argv in mint.mint(identity, recipient_file, attributes["algorithm"]):
                tool.run(argv)

            recipient = recipient_file.read_text().strip()

            proved, reason = roundtrip.round_trip(identity, recipient)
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
        "recipient": None,
        "algorithm": None,
    }

    if public is not None and (public.path / RECIPIENT).is_file():
        recipient = (public.path / RECIPIENT).read_text().strip()
        observed["recipient"] = recipient
        observed["algorithm"] = scope.algorithm_of(recipient)

    if home.vault_is_open:
        secret = generations.current(scope.secret_artifact(home, target["name"]))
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
                "name": "age-secret-material-missing",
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
                "name": "age-algorithm-agrees",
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
                "name": "age-algorithm-agrees",
            }
        ]

    return [
        {
            "level": "ok",
            "message": f"algorithm is '{declared}', as declared",
            "name": "age-algorithm-agrees",
        }
    ]


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public recipient. Derived, touchless, and safe to hand anyone."""
    target = request["target"]

    if target["kind"] == "outputs":
        return mechanism.mechanism_export(request)

    home = Home(Path(request["home"]["root"]))

    public = generations.current(scope.public_artifact(home, target["name"]))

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
        return group.group_recover(request)

    if target["kind"] == "landings":
        return landing.landing_recover(request)

    if target["kind"] == "outputs":
        return mechanism.mechanism_recover(request)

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
