"""The three-way diff: declared, recorded, observed.

Three sources of truth, and they are not equal (artifact-model.md). **Declared** is the
schema — what should exist. **Recorded** is the on-disk state — what we believe we did.
**Observed** is what probing the filesystem and the certificates actually reports.

> **INVARIANT: the record is a cache, never the authority.**

That invariant is what decides which disagreements this module may resolve and which it may
only report. When recorded disagrees with observed but both agree with declared, `verify`
heals the record itself: rebuilding a cache from its authoritative source is mechanical
resolution, not a policy branch, so it stays inside what ADR-0003 permits. When observed
disagrees with *declared*, `verify` reports and stops — that is a real problem needing a
human `plan`/`apply` decision, and healing it silently would be exactly the policy
branching that ADR forbids.

Cheap, touchless, and safe to run constantly. Nothing here prompts, and nothing here calls
a verb that can. `probe` is the only plugin verb it uses, and `probe` declaring a touch
would make this false for that plugin — so the budget it comes back with is checked rather
than trusted, and a `probe` that wants interaction fails the run instead of performing it.

Losing the records is annoying, not fatal: a generation's metadata is rebuilt from the
generation's own directory name, which carries the write timestamp that metadata records.
In a system whose entire purpose is redundancy, state that could desync into
unrecoverability would be an own goal.

Several of `verify`'s declared checks have nothing to diff against in this segment. There
are no groups to materialize and no exposure-tier policy with a second member to violate,
so those checks are not written here rather than stubbed into a shape a later segment would
have to unpick.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from . import generations, plugins
from .home import Home, Refused
from .manifest import Manifest, Target

# How close an expiry may come before `verify` says so. Core's own operational constant,
# not a schema field: ADR-0005 forbids protocol-level defaults for things the operator
# declares, and this is not one of those — it is when cryptid starts mentioning a date it
# read off a certificate. `rotationCadence` is the operator's policy about when to act.
WARNING_WINDOW = timedelta(days=30)


class Level(StrEnum):
    OK = "ok"
    HEALED = "healed"
    WARNING = "warning"
    PROBLEM = "problem"


@dataclass(frozen=True)
class Finding:
    """One thing `verify` has to say about one target."""

    level: Level
    target: str
    message: str

    def describe(self) -> str:
        return f"{self.level:<8} {self.target}: {self.message}"


def now() -> datetime:
    return datetime.now(UTC)


def parse(instant: str) -> datetime | None:
    """An ISO 8601 instant from a plugin's `facts`, or `None` if it is not one."""
    try:
        return datetime.fromisoformat(instant).replace(tzinfo=UTC)
    except ValueError:
        return None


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
            # as unread further down rather than guessed at.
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
                )
            )

    return findings


def declared_exists(target: Target, facts: dict, home: Home) -> list[Finding]:
    """Every declared artifact exists, and the secret half is reported rather than assumed."""
    if not facts.get("exists"):
        return [
            Finding(
                Level.PROBLEM,
                target.name,
                "declared, but nothing was observed; it has never been applied, or "
                "something removed it",
            )
        ]

    findings = [Finding(Level.OK, target.name, "exists, as declared")]

    if target.attributes.get("class") == "secret" and not home.vault_is_open:
        findings.append(
            Finding(
                Level.WARNING,
                target.name,
                "the vault is closed, so the secret half was not read; this run checked "
                "only what is public",
            )
        )

    return findings


def algorithm_agrees(target: Target, facts: dict) -> list[Finding]:
    """Declared versus observed, which is the disagreement that is only ever reported.

    Core compares these for equality and never interprets them (schema.md): the strings are
    the plugin's vocabulary, and an algorithm cryptid thought it understood would be an
    algorithm cryptid could be wrong about.
    """
    declared = target.attributes.get("config", {}).get("algorithm")
    observed = facts.get("algorithm")

    if observed is None:
        return [
            Finding(
                Level.WARNING,
                target.name,
                f"declares algorithm '{declared}', which observation could not confirm",
            )
        ]

    if observed != declared:
        return [
            Finding(
                Level.PROBLEM,
                target.name,
                f"declares algorithm '{declared}' but observation reports '{observed}'; "
                "this needs a plan and an apply, and verify will not heal it",
            )
        ]

    return [Finding(Level.OK, target.name, f"algorithm is '{declared}', as declared")]


def expiry_is_not_imminent(target: Target, facts: dict) -> list[Finding]:
    """No expiry closer than its warning threshold."""
    expires = facts.get("expires")

    if expires is None:
        return []

    when = parse(expires)

    if when is None:
        return [
            Finding(
                Level.WARNING,
                target.name,
                f"observation reported an expiry that is not an instant: {expires!r}",
            )
        ]

    remaining = when - now()

    if remaining <= timedelta(0):
        return [Finding(Level.PROBLEM, target.name, f"expired on {expires}")]

    if remaining <= WARNING_WINDOW:
        return [
            Finding(
                Level.WARNING,
                target.name,
                f"expires on {expires}, in {remaining.days} day(s)",
            )
        ]

    return [Finding(Level.OK, target.name, f"expires on {expires}")]


def no_secret_outside_the_vault(
    target: Target, home: Home, secret_files: list
) -> list[Finding]:
    """No `secret` artifact exists outside the vault.

    Which filenames are secret is the plugin's to say, not core's to guess, so the list
    comes from `describe` — a plugin's own declaration of what it produces on each side of
    the boundary. Core enforces the box; it never templates what goes in it (state.md).
    """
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
            )
        ]

    return [Finding(Level.OK, target.name, "nothing secret is outside the vault")]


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
        # for anything has made that false, and the honest response is to say so rather
        # than to quietly become an operation that prompts.
        named = ", ".join(entry.describe() for entry in budget.requires)
        return findings + [
            Finding(
                Level.PROBLEM,
                target.name,
                f"probe asked for {named}; verify is touchless and will not satisfy it",
            )
        ]

    facts = answered.get("facts", {})

    described = plugins.call("describe", target, manifest, home)
    secret_files = described.get("artifacts", {}).get("secret", [])

    findings += declared_exists(target, facts, home)

    if facts.get("exists"):
        findings += algorithm_agrees(target, facts)
        findings += expiry_is_not_imminent(target, facts)

    findings += no_secret_outside_the_vault(target, home, secret_files)

    return findings


def run(names: list[str], manifest: Manifest, home: Home) -> list[Finding]:
    findings = []

    for target in manifest.resolve_all(names):
        findings += check(target, manifest, home)

    return findings


def failed(findings: list[Finding]) -> bool:
    """A warning is something to know; a problem is something to do."""
    return any(finding.level is Level.PROBLEM for finding in findings)
