"""The conformance harness: point it at any plugin executable, and passing is what."""

import json
import hashlib
import os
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

# `fake` needs no registration -- this module invents its own throwaway home for it and
TIER_ENV = "CRYPTID_CONFORMANCE_TIERS"


def tiers_from_env(env: dict[str, str] | None = None) -> frozenset[str]:
    """`CRYPTID_CONFORMANCE_TIERS`, parsed to the set of tiers it registers beyond `fake`,
    which is always eligible and never needs naming."""
    raw = (env if env is not None else os.environ).get(TIER_ENV, "")
    return frozenset(entry.strip() for entry in raw.split(",") if entry.strip())


# The one requirement kind that implies nothing about physical hardware. Anything else a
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
        if any(
            check.verb != "describe" and check.status is Status.CONFORMANT
            for check in self.checks
        ):
            return Status.CONFORMANT
        return Status.SKIPPED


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

    if verb == "proof-plan" and (actions or any(r.kind == "new-pin" for r in requires)):
        raise Nonconformant("proof-plan cannot announce actions or replacement PINs")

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
    if result == plugins.FAILED:
        raise Nonconformant(
            f"proof failed: {answered.get('reason') or 'no reason given'}"
        )


def _export(
    answered: dict[str, Any],
    _ceiling: tuple[plugins.Requirement, ...],
    _vault_open: bool,
) -> None:
    if not answered:
        raise Nonconformant("export answered an empty object")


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
    "proof-plan": lambda answered, ceiling, vault_open: _requires_actions(
        answered, ceiling, vault_open, "proof-plan"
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


SHUT_VAULT_OPINIONATED = frozenset({"plan", "probe"})

# `probe` is deliberately not here: a vault-only target's shut-vault opinion is its own,
DEPENDS_ON_APPLY = frozenset({"export", "recover", "proof"})

READ_ONLY = frozenset({"plan", "probe", "export", "recover", "proof-plan"})


def _snapshot(home: Home) -> dict:
    """Synthetic app-home contents only; this cannot observe device mutations."""
    snapshot = {}
    for path in sorted(home.root.rglob("*")):
        relative = str(path.relative_to(home.root))
        mode = path.lstat().st_mode
        if path.is_symlink():
            snapshot[relative] = (mode, os.readlink(path))
        elif path.is_file():
            snapshot[relative] = (mode, hashlib.sha256(path.read_bytes()).digest())
        else:
            snapshot[relative] = (mode,)
    return snapshot


def _check_one(
    verb: str,
    label: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    ceiling: tuple[plugins.Requirement, ...],
    secrets: dict[str, bytes],
) -> Check:
    checker = SHAPE_CHECKS[verb]
    before = _snapshot(home) if verb in READ_ONLY else None

    try:
        answered = plugins.call(verb, target, manifest, home, secrets)
    except plugins.PluginError as error:
        if before is not None and _snapshot(home) != before:
            return Check(
                verb,
                label,
                Status.NONCONFORMANT,
                "read-only verb changed the synthetic app home before failing",
            )
        if verb == "plan" and not home.vault_is_open:
            return Check(
                verb,
                label,
                Status.SKIPPED,
                f"declined outright rather than guess at destructiveness: {error}",
            )
        return Check(verb, label, Status.NONCONFORMANT, str(error))

    try:
        if before is not None and _snapshot(home) != before:
            raise Nonconformant("read-only verb changed the synthetic app home")
        checker(answered, ceiling, home.vault_is_open)
    except Nonconformant as error:
        return Check(verb, label, Status.NONCONFORMANT, str(error))

    detail = "answered the contract's shape"
    if before is not None:
        detail += "; app home unchanged"
    if label == "after-apply":
        detail += "; convergence not asserted"
    return Check(verb, label, Status.CONFORMANT, detail)


def run(
    plugin_type: str,
    target: Target,
    manifest: Manifest,
    work: Path,
    *,
    enabled_tiers: frozenset[str] = frozenset(),
    secrets: dict[str, bytes] | None = None,
    verbs: tuple[str, ...] = plugins.VERBS,
) -> Report:
    """Run every verb the contract names, at whatever tier it is eligible for, and
    aggregate to one verdict. `target` and `manifest` are the caller's fixture — this
    harness has no schema of its own to invent one from.

    `fake` is always eligible; `enabled_tiers` is what registers anything past it
    (`tiers_from_env`, `--tier`) — a caller that registers nothing gets the same
    all-hardware-skipped run this harness has always produced. `secrets` is the fixture's
    own answer to a hardware verb's `pin` requirements (`plugins.deliver`'s vocabulary,
    `f"pin:{device}.{applet}.{role}"` keyed) — plumbed straight through to every
    `plugins.call` this makes, each of which gets its own fresh one-shot pipe, so a fixture
    reusing the same key across several verbs is not reusing the same fd."""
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
    registered = frozenset({FAKE}) | enabled_tiers
    secrets = secrets or {}

    # `export`, `recover`, and `proof` inspect what `apply` minted (the comment below);
    apply_skipped = False
    apply_conformant = False

    for verb in verbs:
        if verb == "describe":
            continue

        requirements = ceiling.get(verb, ())
        tier = eligible_tier(requirements)

        if tier not in registered or (verb in DEPENDS_ON_APPLY and apply_skipped):
            checks.append(
                Check(
                    verb,
                    "tier",
                    Status.SKIPPED,
                    (
                        f"eligible tier is '{tier}', not registered in this run"
                        if tier not in registered
                        else "apply's own tier is not registered in this run, so "
                        f"there is nothing '{verb}' minted to inspect"
                    ),
                )
            )
            if verb == "apply":
                apply_skipped = True
            continue

        if verb in SHUT_VAULT_OPINIONATED:
            checks.append(
                _check_one(
                    verb, "vault-shut", target, manifest, shut, requirements, secrets
                )
            )
            checks.append(
                _check_one(
                    verb, "vault-open", target, manifest, opened, requirements, secrets
                )
            )
            continue

        # Everything else runs once, against the one home `apply` also runs against, in
        # `plugins.VERBS` order -- `export`, `recover`, and `proof` may be touchless
        check = _check_one(
            verb, "vault-open", target, manifest, opened, requirements, secrets
        )
        checks.append(check)
        if verb == "apply":
            apply_conformant = check.status is Status.CONFORMANT

    if apply_conformant and eligible_tier(ceiling.get("plan", ())) in registered:
        checks.append(
            _check_one(
                "plan",
                "after-apply",
                target,
                manifest,
                opened,
                ceiling.get("plan", ()),
                secrets,
            )
        )

    return Report(plugin_type, tuple(checks))


def load_fixture(
    path: Path,
) -> tuple[str, Target, Manifest, dict[str, bytes], tuple[str, ...]]:
    """A fixture is the one thing this harness cannot invent: a target the plugin under."""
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
    secrets = {
        str(key): str(value).encode() for key, value in data.get("secrets", {}).items()
    }

    verbs = tuple(data.get("verbs", plugins.VERBS))
    unknown = set(verbs) - set(plugins.VERBS)
    if unknown:
        raise ValueError(f"{path}: unknown verbs: {', '.join(sorted(unknown))}")

    return target.plugin, target, manifest, secrets, verbs


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    print(
        "Conformance checks wire responses and synthetic app-home read-only behavior. "
        "It does not establish convergence, recovery, cryptographic capability, or physical-token acceptance."
    )

    enabled_tiers = set(tiers_from_env())
    fixtures: list[str] = []
    index = 0
    while index < len(args):
        if args[index] == "--tier":
            if index + 1 >= len(args):
                print(
                    "usage: cryptid conformance [--tier TIER]... FIXTURE.json",
                    file=sys.stderr,
                )
                return 2
            enabled_tiers.add(args[index + 1])
            index += 2
            continue
        fixtures.append(args[index])
        index += 1

    if len(fixtures) != 1:
        print(
            "usage: cryptid conformance [--tier TIER]... FIXTURE.json", file=sys.stderr
        )
        return 2

    plugin_type, target, manifest, secrets, verbs = load_fixture(Path(fixtures[0]))

    with tempfile.TemporaryDirectory(prefix="cryptid-conformance.") as directory:
        report = run(
            plugin_type,
            target,
            manifest,
            Path(directory),
            enabled_tiers=frozenset(enabled_tiers),
            secrets=secrets,
            verbs=verbs,
        )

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

    return {
        Status.CONFORMANT: 0,
        Status.NONCONFORMANT: 1,
        Status.SKIPPED: 77,
    }[report.verdict]
