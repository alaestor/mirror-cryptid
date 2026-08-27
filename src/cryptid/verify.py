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

Several of `verify`'s declared checks have nothing to diff against in this segment. Groups
now materialize and verify through the same dispatcher a credential does, but there is still
no exposure-tier policy with a second member to violate, so that check is not written here
rather than stubbed into a shape a later segment would have to unpick.
"""

from dataclasses import dataclass
from enum import StrEnum

from . import generations, plugins
from .home import Home, Refused
from .manifest import Manifest, Target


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
    """Every declared artifact exists, and the secret half is reported rather than assumed.

    `exists` is a tri-state, not a bool: most plugins can always answer it from a public
    half that reads regardless of vault state, so `False` here means what it says --
    nothing was observed, so declaring a PROBLEM is warranted. A target with no public
    half at all (a device secret, a materialization -- ADR-0057/ADR-0058) has nothing to
    read with the vault shut, so its `probe` reports `exists: None` rather than guessing
    `False`; that is "unknown," not "missing," and gets a WARNING instead of a false
    PROBLEM for a perfectly healthy target this run simply could not see.
    """
    exists = facts.get("exists")

    if exists is None:
        return [
            Finding(
                Level.WARNING,
                target.name,
                "the vault is closed, and this target has no public half to read; this "
                "run could not observe whether it exists",
            )
        ]

    if not exists:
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


def plugin_findings(target: Target, answered: dict) -> list[Finding]:
    """A plugin's own opinions, carried over `probe`'s `findings` (ADR-0038).

    Everything under a credential's `config` is the owning plugin's vocabulary, so core
    neither judges it nor names it here — it only wraps whatever `Level`/`message` pairs
    `probe` returned with the one thing that is core's to say: which target they are about
    (ADR-0036).
    """
    return [
        Finding(Level(entry["level"]), target.name, entry["message"])
        for entry in answered.get("findings", [])
    ]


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
    findings += plugin_findings(target, answered)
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
