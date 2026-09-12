"""The three-way diff: declared, recorded, observed."""

import dataclasses
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from . import generations, plugins
from .home import Home, Refused
from .manifest import Manifest, Target


class Level(StrEnum):
    OK = "ok"
    HEALED = "healed"
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    PROBLEM = "problem"


# The levels an operator can name. Never `ok`/`healed`: an override says how loudly a
# diagnostic speaks when it finds something, not what counts as having found it.
DIAGNOSTIC_LEVELS = {
    "debug": Level.DEBUG,
    "info": Level.INFO,
    "warn": Level.WARNING,
    "error": Level.PROBLEM,
}


@dataclass(frozen=True)
class Finding:
    """One thing `verify` has to say about one target."""

    level: Level
    target: str
    message: str
    name: str

    def describe(self) -> str:
        return f"{self.level:<8} {self.target}: {self.message}"


NAMES = frozenset(
    {
        "metadata-healed",
        "landing-not-observable",
        "vault-closed-unreadable",
        "declared-exists",
        "vault-closed-secret-unread",
        "secret-outside-vault",
        "stale-landing",
        "probe-requires-interaction",
        "rotation-overdue",
        "age-group-materialization",
        "age-landing-unrecorded",
        "age-landing-vanished",
        "age-landing-mismatch",
        "age-landing-matches",
        "age-attestation-unavailable",
        "age-pin-policy-drift",
        "age-touch-policy-drift",
        "age-secret-material-missing",
        "age-algorithm-agrees",
        "pgp-group-materialization",
        "pgp-landing-unrecorded",
        "pgp-landing-mismatch",
        "pgp-landing-matches",
        "pgp-touch-policy-drift",
        "pgp-secret-material-missing",
        "pgp-algorithm-agrees",
        "pgp-expiry-imminent",
        "sole-certifier",
        "undeclared-on-card-key",
        "ssh-group-materialization",
        "ssh-landing-nothing-recorded",
        "ssh-landing-unconfirmable",
        "ssh-landing-application-mismatch",
        "ssh-landing-algorithm-mismatch",
        "ssh-secret-material-missing",
        "ssh-algorithm-agrees",
        "yubikey-vault-closed-unreadable",
        "yubikey-provision-matches",
        "yubikey-materialization-unprovisioned",
        "yubikey-materialization",
    }
)


def heal(target: Target, home: Home) -> list[Finding]:
    """Rebuild any record that can be rebuilt from what the directory already says.

    Only the metadata file, and only from the generation's own name. That is the whole of
    what "the record is a cache" licenses here: the write timestamp is in the directory
    name, so a lost metadata file costs nothing but the rewrite. Anything a directory does
    not already know is not healed, because inventing it would be inventing history.
    """
    findings = []

    for artifact_class in ("secret", "public"):
        try:
            artifact = home.artifact(artifact_class, target.type, target.name)
        except Refused:
            # `secret` with the vault closed. Not a failure: the closed half is reported
            continue

        for generation in generations.read(artifact):
            try:
                generation.metadata()
                continue
            except Refused:
                pass

            (generation.path / generations.METADATA).write_text(
                generations.Metadata(created=generation.written).render()
            )
            findings.append(
                Finding(
                    Level.HEALED,
                    target.name,
                    f"rebuilt the metadata of {artifact_class}/{generation.name} from its "
                    "directory name",
                    "metadata-healed",
                )
            )

    return findings


def declared_exists(target: Target, facts: dict, home: Home) -> list[Finding]:
    """Every declared artifact exists, and the secret half is reported rather than assumed."""
    if target.attributes.get("exposure") == "hardware":
        # The material was never meant to be here: its landing produces both halves
        # (artifact.py), and that landing is verified in its own right. Probing the
        # credential can only ever report an absence, which is not a finding.
        return [
            Finding(
                Level.OK,
                target.name,
                "hardware-exposure, so its landing is what holds the material",
                "declared-exists",
            )
        ]

    exists = facts.get("exists")

    if exists is None:
        if target.kind == "landings":
            # Two different reasons a landing answers `exists: null`, neither the vault
            return [
                Finding(
                    Level.WARNING,
                    target.name,
                    "unable to look: the token is not present, or its applet needs a "
                    "PIN cryptid does not hold; this run could not observe whether it "
                    "exists",
                    "landing-not-observable",
                )
            ]

        return [
            Finding(
                Level.WARNING,
                target.name,
                "the vault is closed, and this target has no public half to read; this "
                "run could not observe whether it exists",
                "vault-closed-unreadable",
            )
        ]

    if not exists:
        return [
            Finding(
                Level.PROBLEM,
                target.name,
                "declared, but nothing was observed; it has never been applied, or "
                "something removed it",
                "declared-exists",
            )
        ]

    findings = [
        Finding(Level.OK, target.name, "exists, as declared", "declared-exists")
    ]

    if target.attributes.get("class") == "secret" and not home.vault_is_open:
        findings.append(
            Finding(
                Level.WARNING,
                target.name,
                "the vault is closed, so the secret half was not read; this run checked "
                "only what is public",
                "vault-closed-secret-unread",
            )
        )

    return findings


def plugin_findings(target: Target, answered: dict) -> list[Finding]:
    """A plugin's own opinions, carried over `probe`'s `findings`."""
    return [
        Finding(Level(entry["level"]), target.name, entry["message"], entry["name"])
        for entry in answered.get("findings", [])
    ]


def no_secret_outside_the_vault(
    target: Target, home: Home, secret_files: list
) -> list[Finding]:
    """No `secret` artifact exists outside the vault."""
    if not secret_files:
        return []

    try:
        public = home.artifact("public", target.type, target.name)
    except Refused:
        return []

    leaked = [
        path
        for generation in generations.read(public)
        for path in generation.files()
        if path.name in secret_files
    ]

    if leaked:
        return [
            Finding(
                Level.PROBLEM,
                target.name,
                "secret material is outside the vault: "
                + ", ".join(str(path) for path in leaked),
                "secret-outside-vault",
            )
        ]

    return [
        Finding(
            Level.OK,
            target.name,
            "nothing secret is outside the vault",
            "secret-outside-vault",
        )
    ]


def stale_landing(target: Target, facts: dict, home: Home) -> list[Finding]:
    """A landing behind its own current generation is a PROBLEM, never drift that heals."""
    if target.kind != "landings":
        return []

    observed = facts.get("generation")
    if not observed:
        return []

    current = None
    for artifact_class in ("public", "secret"):
        try:
            artifact = home.artifact(artifact_class, target.type, target.name)
        except Refused:
            continue

        found = generations.current(artifact)
        if found is not None:
            current = found
            break

    if current is None or current.name == observed:
        return []

    return [
        Finding(
            Level.PROBLEM,
            target.name,
            f"the token carries generation {observed}, but the current generation is "
            f"{current.name}; re-apply this landing to bring it up to date",
            "stale-landing",
        )
    ]


CADENCE_UNITS = {
    "y": 365,
    "mo": 30,
    "w": 7,
    "d": 1,
}

CADENCE = re.compile(r"\A(?P<count>\d+)(?P<unit>y|mo|w|d)\Z")


def parse_cadence(value: str) -> timedelta | None:
    """A `rotationCadence` value, as a duration. `None` means `"never"`."""
    if value == "never":
        return None

    match = CADENCE.fullmatch(value)
    if not match:
        raise Refused(
            f"rotationCadence '{value}' is not a recognized duration "
            f"(expected e.g. '13mo', '3mo', '1y', or 'never')"
        )

    return timedelta(days=int(match["count"]) * CADENCE_UNITS[match["unit"]])


def rotation_overdue(target: Target, home: Home) -> list[Finding]:
    """`rotationCadence`: "`verify` reports on it and stops there."."""
    if target.kind != "credentials":
        return []

    cadence = parse_cadence(target.attributes["rotationCadence"])
    if cadence is None:
        return []

    current = None
    for artifact_class in ("secret", "public"):
        try:
            artifact = home.artifact(artifact_class, target.type, target.name)
        except Refused:
            continue

        found = generations.current(artifact)
        if found is not None:
            current = found
            break

    if current is None:
        return []

    try:
        created = datetime.strptime(
            current.metadata().created, generations.TIMESTAMP
        ).replace(tzinfo=UTC)
    except (Refused, ValueError):
        created = datetime.strptime(current.written, generations.TIMESTAMP).replace(
            tzinfo=UTC
        )

    age = datetime.now(UTC) - created
    cadence_text = target.attributes["rotationCadence"]

    if age <= cadence:
        return [
            Finding(
                Level.OK,
                target.name,
                f"last rotated {age.days} day(s) ago, within its {cadence_text} cadence",
                "rotation-overdue",
            )
        ]

    return [
        Finding(
            Level.WARNING,
            target.name,
            f"last rotated {age.days} day(s) ago, past its {cadence_text} cadence",
            "rotation-overdue",
        )
    ]


def check(target: Target, manifest: Manifest, home: Home) -> list[Finding]:
    """Everything `verify` has to say about one declared name."""
    findings = heal(target, home)

    answered = plugins.call("probe", target, manifest, home)
    budget = plugins.Answer(
        target=target,
        requires=tuple(
            plugins.Requirement.parse(entry) for entry in answered.get("requires", [])
        ),
        actions=(),
    )

    if budget.requires:
        # `verify` is cheap, automatic, and touchless by definition. A `probe` that asks
        named = ", ".join(entry.describe() for entry in budget.requires)
        return findings + [
            Finding(
                Level.PROBLEM,
                target.name,
                f"probe asked for {named}; verify is touchless and will not satisfy it",
                "probe-requires-interaction",
            )
        ]

    facts = answered.get("facts", {})

    described = plugins.call("describe", target, manifest, home)
    secret_files = described.get("artifacts", {}).get("secret", [])

    findings += declared_exists(target, facts, home)
    findings += stale_landing(target, facts, home)
    findings += rotation_overdue(target, home)
    findings += plugin_findings(target, answered)
    findings += no_secret_outside_the_vault(target, home, secret_files)

    return findings


def leveled(findings: list[Finding], diagnostics: dict[str, str]) -> list[Finding]:
    """`settings.diagnostics.<name>` levels a finding that found something; `off` drops it.

    A check reports itself whether or not it found anything, and both halves carry the
    diagnostic's name -- `rotation-overdue` says "within its cadence" under the same name it
    says "past its cadence". Only the half that found something is the diagnostic firing, so
    an `ok` finding keeps its level: levelling it would relabel a passing check as the very
    problem the operator was tuning the severity of, and leave them unable to soften a
    diagnostic without also making its successes shout.

    `off` still drops an `ok` finding, because silencing a diagnostic means silencing its
    remarks too, not just its complaints.
    """
    leveled_findings = []

    for finding in findings:
        override = diagnostics.get(finding.name)

        if override == "off":
            continue

        if override is None or finding.level is Level.OK:
            leveled_findings.append(finding)
        else:
            leveled_findings.append(
                dataclasses.replace(finding, level=DIAGNOSTIC_LEVELS[override])
            )

    return leveled_findings


def run(names: list[str], manifest: Manifest, home: Home) -> list[Finding]:
    findings = []

    for target in manifest.resolve_all(names):
        findings += check(target, manifest, home)

    return leveled(findings, manifest.settings["diagnostics"])


def failed(findings: list[Finding], warnings_as_errors: bool = False) -> bool:
    """A warning is something to know; a problem is something to do."""
    levels = (Level.PROBLEM, Level.WARNING) if warnings_as_errors else (Level.PROBLEM,)
    return any(finding.level in levels for finding in findings)
