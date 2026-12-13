"""The three-way diff: declared, recorded, observed."""

import dataclasses
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from . import artifact, generations, plugins
from .artifact import box_name
from .home import Home, Refused
from .manifest import Manifest, Target


class Level(StrEnum):
    OK = "ok"
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    PROBLEM = "problem"


# The levels an operator can name. Never `ok`: an override says how loudly a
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


def metadata_findings(
    target: Target, home: Home, schema: dict | None = None
) -> list[Finding]:
    """Report unreadable metadata without inventing publication history.

    A directory records the timestamp, but not the operation identity or deployment
    target. Replacing a damaged record with a timestamp-only legacy record can make
    unrelated secret/public halves look complete. Preserve the evidence instead.
    """
    findings = []

    for artifact_class in ("secret", "public"):
        try:
            artifact = home.artifact(
                artifact_class, target.type, box_name(target, schema, artifact_class)
            )
        except (Refused, ValueError):
            # `secret` with the vault closed raises Refused; ignore here as it is reported elsewhere.
            continue

        for generation in generations.read(artifact):
            try:
                generation.metadata()
                continue
            except Refused as error:
                findings.append(
                    Finding(
                        Level.PROBLEM,
                        target.name,
                        f"unreadable metadata in {artifact_class}/{generation.name}: {error}; "
                        "operation identity and deployment history cannot be rebuilt "
                        "from a directory name; restore the record from a trusted copy "
                        "or reconcile the payloads before retrying apply",
                        "metadata-unreadable",
                    )
                )

    return findings


def declared_exists(
    target: Target, facts: dict, home: Home, schema: dict | None = None
) -> list[Finding]:
    """Every declared artifact exists, and the secret half is reported rather than assumed."""
    landing = (
        artifact.generated_landing(schema or {}, target.dispatch_identity[1])
        if target.kind in ("credentials", "artifacts")
        else None
    )
    exists = facts.get("exists")
    if (
        landing is not None
        and target.kind == "artifacts"
        and target.attributes.get("class") == "public"
    ):
        # Verify this side's stored public payload, not just the recipe or a
        # passive observation of a token that happens to be present.
        current = generations.current(home.prospective("public", target.type, landing))
        exists = False
        try:
            if current is not None:
                current.primary(target.attributes.get("payload"))
                exists = True
        except Refused:
            pass

    if exists is None:
        if target.kind == "landings":
            # Two different reasons a landing answers `exists: null`, neither a closed vault.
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

    if (
        target.attributes.get("class") == "secret"
        and not home.vault_is_open
        and not (landing is not None and target.kind == "credentials")
    ):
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
    raw = answered.get("findings", [])
    if not isinstance(raw, list):
        raise plugins.PluginError(f"probe {target.name}: 'findings' must be a list")
    findings: list[Finding] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise plugins.PluginError(
                f"probe {target.name}: finding entry must be an object"
            )
        try:
            level = Level(entry["level"])
            message = str(entry["message"])
            name = str(entry["name"])
        except (KeyError, TypeError, ValueError) as error:
            raise plugins.PluginError(
                f"probe {target.name}: malformed finding {entry!r}: {error}"
            ) from error
        findings.append(Finding(level, target.name, message, name))
    return findings


def no_secret_outside_the_vault(
    target: Target, home: Home, secret_files: list, schema: dict | None = None
) -> list[Finding]:
    """No `secret` artifact exists outside the vault."""
    if not secret_files:
        return []

    try:
        public = home.artifact(
            "public", target.type, box_name(target, schema, "public")
        )
    except (Refused, ValueError):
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


def _current_generation(
    target: Target,
    home: Home,
    sides: tuple[str, ...],
    schema: dict | None = None,
) -> generations.Generation | None:
    for artifact_class in sides:
        try:
            artifact = home.artifact(
                artifact_class, target.type, box_name(target, schema, artifact_class)
            )
        except (Refused, ValueError):
            continue

        found = generations.current(artifact)
        if found is not None:
            return found
    return None


def stale_landing(
    target: Target, facts: dict, home: Home, schema: dict | None = None
) -> list[Finding]:
    """A landing behind its own current generation is a PROBLEM, never drift that heals."""
    if target.kind != "landings":
        return []

    observed = facts.get("generation")
    if not observed:
        return []

    current = _current_generation(target, home, ("public", "secret"), schema)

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

    count = int(match["count"])
    if count < 1:
        raise Refused(f"rotationCadence '{value}' must be positive")
    try:
        return timedelta(days=count * CADENCE_UNITS[match["unit"]])
    except OverflowError as error:
        raise Refused(f"rotationCadence '{value}' is out of range") from error


def rotation_overdue(
    target: Target, home: Home, schema: dict | None = None
) -> list[Finding]:
    """`rotationCadence`: "`verify` reports on it and stops there."."""
    if target.kind not in ("credentials", "artifacts"):
        return []

    cadence = parse_cadence(target.attributes["policy"]["rotationCadence"])
    if cadence is None:
        return []

    sides = (
        (target.attributes["class"],)
        if target.kind == "artifacts"
        else ("secret", "public")
    )
    current = _current_generation(target, home, sides, schema)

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
    cadence_text = target.attributes["policy"]["rotationCadence"]

    if age < timedelta(0):
        return [
            Finding(
                Level.WARNING,
                target.name,
                f"generation timestamp {created.isoformat()} is in the future; "
                "check system clock before trusting rotation age",
                "rotation-overdue",
            )
        ]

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
    findings = metadata_findings(target, home, manifest.data)

    answered = plugins.call("probe", target, manifest, home)
    budget = plugins.Answer(
        target=target,
        requires=tuple(
            plugins.Requirement.parse(entry) for entry in answered.get("requires", [])
        ),
        actions=(),
    )

    if budget.requires:
        # `verify` is cheap, automatic, and touchless, so a `probe` requesting interaction is a problem.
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

    described = plugins.described(target.plugin, home)
    secret_files = list(described.get("artifacts", {}).get("secret", []))
    if target.type != target.plugin:
        try:
            type_described = plugins.described(target.type, home)
        except plugins.PluginError:
            type_described = {}
        for filename in type_described.get("artifacts", {}).get("secret", []):
            if filename not in secret_files:
                secret_files.append(filename)

    findings += declared_exists(target, facts, home, manifest.data)
    findings += stale_landing(target, facts, home, manifest.data)
    findings += rotation_overdue(target, home, manifest.data)
    findings += plugin_findings(target, answered)
    findings += no_secret_outside_the_vault(target, home, secret_files, manifest.data)

    return findings


def leveled(findings: list[Finding], diagnostics: dict[str, str]) -> list[Finding]:
    """`settings.diagnostics.<name>` levels a finding that found something; `off` drops it.

    A check reports itself pass or fail under one name, so levelling an `ok` finding would
    relabel a passing check as the problem the operator was tuning the severity of. `off`
    drops it anyway: silencing a diagnostic silences its remarks along with its complaints.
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
