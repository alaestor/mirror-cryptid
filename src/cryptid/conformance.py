"""The conformance harness: point it at any plugin executable, and passing is what
conformant means (plan/06/10, ADR-0047).

What this asserts is settled by ADR-0047: the wire *shape* of an answer, never the
vocabulary inside it. It never learns what `export`'s keys mean, what `observed` says, or
what a `describe`'d `purpose` or `algorithm` is for — those are convention, free to differ
plugin to plugin, and a harness with an opinion about them would be re-inventing the ABI
[docs/plugins.md](../../docs/plugins.md)'s YAGNI warning spent three plugins avoiding.

Three tiers exist (docs/plugins.md, this task's own file): a fake core asserting wire
shape only, simulated hardware, and real hardware. Only the fake tier is implemented here
— [[plan/07-hardware-simulation]] builds the doubles the other two need, and this module
owes it only the selection mechanism, `eligible_tier`. A verb whose `describe` ceiling asks
for anything beyond `vault-unlocked` is a hardware verb, and its default eligible tier is
`simulated`, never `real` — a suite that defaulted to real hardware would be consuming
token state on every run. Until a simulated-tier provider is registered, those verbs are
reported `SKIPPED`, which does not count against a plugin's aggregate verdict; only
`NONCONFORMANT` does.

Per-verb results aggregate to one verdict per plugin: `CONFORMANT` unless some check came
back `NONCONFORMANT`. A plugin that declines a verb — `not-applicable` on every target it
is handed — is conformant, per ADR-0043; this harness only ever calls one target, so that
per-target breadth is a caller's concern (a third-party author driving several fixtures
through this same module), not this module's.
"""

import json
import sys
import tempfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Callable

from . import plugins
from .home import Home
from .manifest import Manifest, Target
from .manual import Step

FAKE = "fake"
SIMULATED = "simulated"
REAL = "real"
TIERS = (FAKE, SIMULATED, REAL)

# The one requirement kind that implies nothing about physical hardware. Anything else a
# verb's ceiling names — a PIN, a touch, a retry — only a device can satisfy.
VAULT_ONLY = frozenset({"vault-unlocked"})


class Status(StrEnum):
    CONFORMANT = "conformant"
    NONCONFORMANT = "nonconformant"
    SKIPPED = "skipped"


class Nonconformant(Exception):
    """A plugin's answer left the contract's shape."""


@dataclass(frozen=True)
class Check:
    verb: str
    name: str
    status: Status
    detail: str


@dataclass(frozen=True)
class Report:
    """One plugin's whole run: every check attempted, aggregated to one verdict."""

    plugin_type: str
    checks: tuple[Check, ...] = field(default_factory=tuple)

    @property
    def verdict(self) -> Status:
        if any(check.status is Status.NONCONFORMANT for check in self.checks):
            return Status.NONCONFORMANT
        return Status.CONFORMANT


def is_hardware_verb(requirements: tuple[plugins.Requirement, ...]) -> bool:
    """Whether a verb's ceiling names anything a device, not a vault, would satisfy."""
    return any(requirement.kind not in VAULT_ONLY for requirement in requirements)


def eligible_tier(requirements: tuple[plugins.Requirement, ...]) -> str:
    """A verb's eligible tier, read off its `describe` ceiling — never off `plan`, and
    never hardcoded per plugin. Simulated is the *default* for a hardware verb, not `real`.
    """
    return SIMULATED if is_hardware_verb(requirements) else FAKE


def _requires_actions(
    answered: dict[str, Any],
    ceiling: tuple[plugins.Requirement, ...],
    vault_open: bool,
    verb: str,
) -> None:
    allowed = {requirement.kind for requirement in ceiling}

    try:
        requires = tuple(
            plugins.Requirement.parse(entry) for entry in answered.get("requires", [])
        )
        actions = tuple(
            plugins.Action.parse(entry) for entry in answered.get("actions", [])
        )
    except plugins.PluginError as error:
        raise Nonconformant(str(error)) from error

    exceeded = [
        requirement for requirement in requires if requirement.kind not in allowed
    ]
    if exceeded:
        named = ", ".join(requirement.describe() for requirement in exceeded)
        raise Nonconformant(f"requires beyond its own describe ceiling: {named}")

    # plan's own shape of "never understate, never overstate destruction" (docs/
    # plugins.md, ADR-0062): with the vault shut, an action may still be reported —
    # overstating is free — but never one that claims to destroy something.
    if (
        verb == "plan"
        and not vault_open
        and any(action.destructive for action in actions)
    ):
        raise Nonconformant("plan announced a destructive action with the vault shut")


def _probe(
    answered: dict[str, Any], ceiling: tuple[plugins.Requirement, ...], vault_open: bool
) -> None:
    facts = answered.get("facts")

    if not isinstance(facts, dict) or "exists" not in facts:
        raise Nonconformant("probe answered no 'facts.exists'")

    exists = facts["exists"]

    if exists is not True and exists is not False and exists is not None:
        raise Nonconformant(f"'exists' is {exists!r}, which is not the tri-state")

    # probe's own shape of the same discipline: a target with no public half has nothing
    # to read with the vault shut, and reports `null` rather than guessing `false`
    # (docs/plugins.md, "What probe answers").
    needs_vault = any(requirement.kind == "vault-unlocked" for requirement in ceiling)
    if needs_vault and not vault_open and exists is not None:
        raise Nonconformant(
            "probe answered a definite 'exists' for a vault-only target with the "
            "vault shut; 'null' was expected"
        )


def _proof(
    answered: dict[str, Any],
    _ceiling: tuple[plugins.Requirement, ...],
    _vault_open: bool,
) -> None:
    result = answered.get("result")

    if result not in plugins.RESULTS:
        known = ", ".join(plugins.RESULTS)
        raise Nonconformant(f"'{result}' is not a proof result; expected {known}")


def _export(
    answered: dict[str, Any],
    _ceiling: tuple[plugins.Requirement, ...],
    _vault_open: bool,
) -> None:
    if not isinstance(answered, dict):
        raise Nonconformant("export did not answer a JSON object")


def _recover(
    answered: dict[str, Any],
    _ceiling: tuple[plugins.Requirement, ...],
    _vault_open: bool,
) -> None:
    try:
        tuple(Step.parse(entry) for entry in answered.get("steps", []))
    except ValueError as error:
        raise Nonconformant(str(error)) from error


SHAPE_CHECKS: dict[
    str, Callable[[dict[str, Any], tuple[plugins.Requirement, ...], bool], None]
] = {
    "plan": lambda answered, ceiling, vault_open: _requires_actions(
        answered, ceiling, vault_open, "plan"
    ),
    "apply": lambda answered, ceiling, vault_open: _requires_actions(
        answered, ceiling, vault_open, "apply"
    ),
    "probe": _probe,
    "proof": _proof,
    "export": _export,
    "recover": _recover,
}


def _scratch_home(root: Path, *, vault_open: bool) -> Home:
    """A throwaway app home: the fake tier's whole fixture. Safe to run anything against,
    because nothing here is a real vault, a real device, or a real credential."""
    home = Home(root)
    home.create()
    if vault_open:
        home.private.mkdir(parents=True, exist_ok=True)
    return home


# plan and probe are the two verbs the contract itself gives a shut-vault opinion about
# (docs/plugins.md, "What plan may say" / "What probe answers"), so they alone are worth
# exercising against both a pristine, never-opened home and an opened one. Every other
# verb is a call core would only ever make once `plan`'s own requirements are satisfied —
# `apply` with the vault shut is not a call core makes, so a refusal there is not evidence
# about the wire — so they run once, against one shared home whose vault state matches
# what their own `describe` ceiling actually asks for, and in `plugins.VERBS` order so
# `apply` has already run by the time `probe`, `export`, `recover`, and `proof` are asked
# about the same target.
SHUT_VAULT_OPINIONATED = frozenset({"plan", "probe"})


def _check_one(
    verb: str,
    label: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    ceiling: tuple[plugins.Requirement, ...],
) -> Check:
    checker = SHAPE_CHECKS[verb]

    try:
        answered = plugins.call(verb, target, manifest, home)
    except plugins.PluginError as error:
        if verb == "plan" and not home.vault_is_open:
            # ADR-0062: a plugin that cannot classify a step's destructiveness with the
            # vault shut is allowed to refuse `plan` outright rather than guess. A generic
            # harness has no vocabulary to tell that refusal apart from a broken plugin,
            # so it is reported rather than failed.
            return Check(
                verb,
                label,
                Status.SKIPPED,
                f"declined outright rather than guess at destructiveness: {error}",
            )
        return Check(verb, label, Status.NONCONFORMANT, str(error))

    try:
        checker(answered, ceiling, home.vault_is_open)
    except Nonconformant as error:
        return Check(verb, label, Status.NONCONFORMANT, str(error))

    return Check(verb, label, Status.CONFORMANT, "answered the contract's shape")


def run(plugin_type: str, target: Target, manifest: Manifest, work: Path) -> Report:
    """Run every verb the contract names, at whatever tier it is eligible for, and
    aggregate to one verdict. `target` and `manifest` are the caller's fixture — this
    harness has no schema of its own to invent one from."""
    checks: list[Check] = []
    describe_home = Home(work / "describe")
    describe_home.create()

    try:
        described = plugins.described(plugin_type, describe_home)
    except plugins.PluginError as error:
        return Report(
            plugin_type,
            (Check("describe", "contract", Status.NONCONFORMANT, str(error)),),
        )

    checks.append(
        Check("describe", "contract", Status.CONFORMANT, "known contract version")
    )

    ceiling = {
        verb: tuple(plugins.Requirement.parse(entry) for entry in entries)
        for verb, entries in described.get("requires", {}).items()
    }

    shut = _scratch_home(work / "shut", vault_open=False)
    opened = _scratch_home(work / "opened", vault_open=True)

    for verb in plugins.VERBS:
        if verb == "describe":
            continue

        requirements = ceiling.get(verb, ())
        tier = eligible_tier(requirements)

        if tier != FAKE:
            checks.append(
                Check(
                    verb,
                    "tier",
                    Status.SKIPPED,
                    f"eligible tier is '{tier}', not registered in this run",
                )
            )
            continue

        if verb in SHUT_VAULT_OPINIONATED:
            checks.append(
                _check_one(verb, "vault-shut", target, manifest, shut, requirements)
            )
            checks.append(
                _check_one(verb, "vault-open", target, manifest, opened, requirements)
            )
            continue

        # Everything else runs once, against the one home `apply` also runs against, in
        # `plugins.VERBS` order -- `export`, `recover`, and `proof` may be touchless
        # themselves, but what they answer about is what `apply` minted, not a pristine
        # fixture the harness invented separately.
        checks.append(
            _check_one(verb, "vault-open", target, manifest, opened, requirements)
        )

    return Report(plugin_type, tuple(checks))


def load_fixture(path: Path) -> tuple[str, Target, Manifest]:
    """A fixture is the one thing this harness cannot invent: a target the plugin under
    test would actually recognise, in the shape `describe`'s own `attributes` promises.
    Third-party vocabulary is exactly what ADR-0047 keeps this module ignorant of, so a
    caller supplies it: `{"target": {"name", "kind", "type", "attributes"}, "schema": {}}`.
    """
    data = json.loads(path.read_text())
    raw = data.get("target")

    if not isinstance(raw, dict):
        raise ValueError(f"{path}: no 'target' object to build a fixture from")

    target = Target(
        name=str(raw.get("name", "conformance")),
        kind=str(raw.get("kind", "credentials")),
        type=str(raw["type"]),
        attributes=raw.get("attributes", {}),
    )
    manifest = Manifest(data.get("schema", {}))

    return target.plugin, target, manifest


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]

    if not args:
        print("usage: cryptid conformance FIXTURE.json", file=sys.stderr)
        return 2

    plugin_type, target, manifest = load_fixture(Path(args[0]))

    with tempfile.TemporaryDirectory(prefix="cryptid-conformance.") as directory:
        report = run(plugin_type, target, manifest, Path(directory))

    width = max(
        (len(f"{check.verb}.{check.name}") for check in report.checks), default=0
    )
    for check in report.checks:
        label = f"{check.verb}.{check.name}"
        print(f"{check.status:<14} {label:<{width}}  {check.detail}")

    tally = {
        status: sum(1 for check in report.checks if check.status is status)
        for status in Status
    }
    print(
        f"{plugin_type}: {report.verdict}  ("
        + ", ".join(f"{count} {status}" for status, count in tally.items())
        + ")"
    )

    return 1 if report.verdict is Status.NONCONFORMANT else 0
