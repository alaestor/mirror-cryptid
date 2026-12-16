"""One invocation's interaction budget: computed up front, checked before anything moves."""

import getpass
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from . import plugins, roles
from .home import Home, Refused as HomeRefused
from .manifest import Manifest, Target
from .plugins import Answer, Requirement
from .vault import (
    PASSPHRASE_ENV,
    Vault,
    VaultError,
    record_lineage,
    with_vault_passphrase,
)

# Requirement kinds core knows how to satisfy; any unknown kind causes an early refusal.
UNLOCKED = "vault-unlocked"
TOUCH = "touch"

# Requirement checked before anything moves, naming the device whose presence must be verified.
CARD_PRESENT = "card-present"

# The single device plugin (`deviceSecrets`' `type`) that handles `card-present` checks.
DEVICE_PLUGIN_TYPE = "yubikey"

# Two PIN-like kinds distinguishing an existing PIN from a newly provisioned replacement PIN.
PIN = "pin"
NEW_PIN = "new-pin"
PINS = (PIN, NEW_PIN)

KNOWN = (UNLOCKED, TOUCH, CARD_PRESENT, *PINS)

# Manifest section holding device secret producers, keyed by `<device>.<applet>`.
DEVICE_SECRETS = "deviceSecrets"


class Refused(Exception):
    """The invocation cannot proceed, and nothing has been touched."""


def unpromptable(wanted: str, remedy: str) -> Refused:
    """A refusal for a value only a person could have supplied, and there is no person.

    Named rather than diagnosed: an operator who is told only that stdin is not a terminal
    has a dead end instead of a hang, which is no better.
    """
    return Refused(f"cannot prompt for {wanted} (stdin is not a terminal); {remedy}")


@dataclass(frozen=True)
class Budget:
    """The union of every resolved target's requirements. Totals and attributed waits, not an execution order."""

    requirements: tuple[Requirement, ...]
    waits: tuple[tuple[str, plugins.Wait], ...] = ()

    @classmethod
    def of(cls, answers: Iterable[Answer]) -> "Budget":
        needs: dict[str, Requirement] = {}
        waits = []
        touches = 0

        for answer in answers:
            for requirement in answer.requires:
                if requirement.kind == TOUCH:
                    if type(requirement.value) is not int or requirement.value < 0:
                        raise plugins.PluginError(
                            f"invalid touch requirement {requirement.value!r}: expected a non-negative integer"
                        )
                    if requirement.wait is not None:
                        waits.append((answer.target.name, requirement.wait))
                    touches += requirement.value
                    continue

                # Two targets needing the same card is one card, not two.
                needs[requirement.describe()] = requirement

        ordered = tuple(needs[key] for key in sorted(needs))

        return cls(
            ordered + ((Requirement(TOUCH, touches),) if touches else ()), tuple(waits)
        )

    @property
    def touches(self) -> int:
        return sum(
            requirement.value
            for requirement in self.requirements
            if requirement.kind == TOUCH and type(requirement.value) is int
        )

    @property
    def needs_vault(self) -> bool:
        """Declared, or implied by a PIN.

        A device secret lives in the vault, so core cannot satisfy `pin:` with it shut —
        and a plugin should not have to know that to be served. Where core's own way of
        meeting a requirement needs the vault, core says so rather than making every
        plugin declare an implementation detail of core's it cannot see.
        """
        return any(
            requirement.kind in (UNLOCKED, *PINS) for requirement in self.requirements
        )

    @property
    def pins(self) -> tuple[Requirement, ...]:
        return tuple(
            requirement for requirement in self.requirements if requirement.kind in PINS
        )

    def describe(self) -> str:
        if not self.requirements:
            return "nothing"
        summary = ", ".join(requirement.describe() for requirement in self.requirements)
        if self.touches:
            summary += " (potential touch waits by operation, not a physical count)"
        for target, wait in self.waits:
            summary += f"\n    {target} — {wait.describe()}"
        return summary


@dataclass
class Session:
    """What this invocation was told, for exactly as long as it runs."""

    home: Home
    vault: Vault
    manifest: Manifest
    prompt: Callable[[str], str] = field(default_factory=lambda: getpass.getpass)
    interactive: bool = True
    allow_producers: bool = True
    secrets: dict[str, bytes] = field(default_factory=dict)
    pending_current: set[Requirement] = field(default_factory=set, init=False)

    def require_open(self, budget: Budget) -> None:
        if budget.needs_vault and not (
            self.home.vault_is_open and self.vault.status().is_open
        ):
            raise Refused(
                "this apply needs an open vault; run cryptid vault open first"
            )

    def prepare(self, budget: Budget, *, unlock_vault: bool = True) -> None:
        """Satisfy the budget or refuse it, before a single verb has run."""
        if not unlock_vault:
            self.require_open(budget)
        self.preflight(budget)
        unsupported = [
            requirement
            for requirement in budget.requirements
            if requirement.kind not in KNOWN
        ]

        if unsupported:
            named = ", ".join(requirement.describe() for requirement in unsupported)
            raise Refused(f"cryptid cannot yet satisfy: {named}")

        self.confirm_present(
            requirement
            for requirement in budget.requirements
            if requirement.kind == CARD_PRESENT
        )

        if budget.needs_vault and unlock_vault:
            self.unlock()

        self.resolve(budget.pins)

    def preflight(self, budget: Budget) -> None:
        """Check producer availability without opening a vault or executing a producer."""
        if not self.allow_producers:
            return
        missing = set()
        for requirement in budget.pins:
            if requirement.kind != NEW_PIN:
                continue
            secret, role = self.producer(requirement)
            producer = secret.get("pins", {}).get(role, {}) if secret else {}
            command = producer.get("command")
            if command is not None:
                if not command or not command[0]:
                    raise Refused(f"{requirement.describe()}: producer argv is empty")
                if shutil.which(command[0]) is None:
                    missing.add(command[0])
        if missing:
            raise Refused(
                f"producer executables unavailable: {', '.join(sorted(missing))}; "
                "enter the ceremony shell or install the declaration's producer dependencies"
            )

    def confirm_present(self, requirements: Iterable[Requirement]) -> None:
        """Refuse the invocation if a `card-present:` requirement's device is not the one."""
        for requirement in requirements:
            device = str(requirement.value)
            serial = self.manifest.data.get("devices", {}).get(device, {}).get("serial")

            if not serial:
                raise Refused(
                    f"{requirement.describe()}: '{device}' declares no serial to check "
                    "presence against"
                )

            state = plugins.present(DEVICE_PLUGIN_TYPE, str(serial), self.home)

            if state != plugins.PRESENT:
                reason = (
                    "is not the token in the reader"
                    if state == plugins.ABSENT
                    else "could not be checked"
                )
                raise Refused(f"{requirement.describe()}: {device} {reason}")

    def resolve(self, requirements: Iterable[Requirement]) -> None:
        """Every PIN the budget named, held under the name its requirement spells.

        Two passes, and the order is the point: everything resolvable without the operator
        runs first, so a producer that is missing, broken, or empty refuses while they are
        still only waiting. Only then does anything ask them to type.
        """
        deferred: list[tuple[Requirement, str]] = []

        ordered = sorted(
            requirements, key=lambda requirement: requirement.kind != NEW_PIN
        )
        replacements = {item.value for item in ordered if item.kind == NEW_PIN}

        for requirement in ordered:
            secret, role = self.producer(requirement)

            if secret is None:
                # An applet cryptid does not provision has no declared producer, so prompt interactively later.
                deferred.append((requirement, f"{role} for {requirement.value}"))
                continue

            if requirement.kind == PIN:
                stored = self.stored(secret, role)

                if stored is not None:
                    self.hold(requirement, stored)
                    continue

                if requirement.value in replacements:
                    # A candidate isn't the current PIN, even if provisioning is planned.
                    # Only a successfully published device-secret operation can confirm it.
                    self.pending_current.add(requirement)
                    continue

                if self.allow_producers and role not in secret.get("pins", {}):
                    raise Refused(
                        f"{requirement.describe()}: undeclared PIN role '{role}'"
                    )
                deferred.append((requirement, f"{role} for {requirement.value}"))
                continue

            if not self.allow_producers:
                raise Refused(
                    f"{requirement.describe()}: replacement PIN producers are disabled in this session"
                )

            producer = secret.get("pins", {}).get(role)

            if producer is None:
                raise Refused(
                    f"{requirement.describe()}: '{role}' is not a PIN this applet "
                    "declares a producer for"
                )

            if producer.get("command"):
                self.hold(requirement, self.run(requirement, producer["command"]))
                continue

            if not producer.get("prompt"):
                raise Refused(
                    f"{requirement.describe()}: neither `prompt` nor `command` is set"
                )

            deferred.append((requirement, f"{role} for {requirement.value}"))

        if deferred and not self.interactive:
            remedy = (
                "run interactively or provision the applet first"
                if any(requirement.kind == PIN for requirement, _ in deferred)
                else "declare a replacement PIN command, or run interactively"
            )
            raise unpromptable(
                ", ".join(requirement.describe() for requirement, _ in deferred),
                remedy,
            )

        if deferred:
            print(file=sys.stderr, flush=True)

        for requirement, text in deferred:
            label = "replacement" if requirement.kind == NEW_PIN else "current"
            constraint = self.constraint(requirement)
            hint = f" ({constraint['description']})" if constraint else ""
            secret, _ = self.producer(requirement)
            if secret:
                serial = (
                    self.manifest.data.get("devices", {})
                    .get(secret["device"], {})
                    .get("serial")
                )
                if serial:
                    text += f" [serial {serial}]"
            try:
                value = self.prompt(f"{label} {text}{hint}: ")
                if requirement.kind == NEW_PIN:
                    if self.prompt(f"confirm replacement {text}: ") != value:
                        raise Refused(
                            f"{requirement.describe()}: confirmation did not match"
                        )
            except EOFError as error:
                raise Refused(
                    f"{requirement.describe()}: no PIN was provided"
                ) from error
            self.hold(requirement, value)

    def constraint(self, requirement: Requirement) -> dict[str, Any]:
        secret, role = self.producer(requirement)
        if secret is None:
            return {}
        return (
            plugins.described(secret["type"], self.home)
            .get("pinConstraints", {})
            .get(secret["applet"], {})
            .get(role, {})
        )

    def producer(self, requirement: Requirement) -> tuple[dict[str, Any] | None, str]:
        """The device secret a `pin:` names, and the role inside it.

        The value is `<device secret>.<role>` — a name the evaluator already declared, plus
        one more segment. It is split from the right and then matched exactly against the
        namespace, so core never parses a device or applet name out of it and a device name
        containing a dot resolves the same as any other.
        """
        value = str(requirement.value)
        name, _, role = value.rpartition(".")

        if not name or not role:
            raise Refused(
                f"{requirement.describe()} is not a device secret and a role in it; "
                "a PIN is named '<device>.<applet>.<role>'"
            )

        return self.manifest.data.get(DEVICE_SECRETS, {}).get(name), role

    def stored(self, secret: dict[str, Any], role: str) -> str | None:
        """The role's current value, if this applet has ever been provisioned."""
        try:
            artifact = self.home.artifact(
                secret["class"],
                secret["type"],
                f"{secret['device']}/{secret['applet']}",
            )
            values = roles.current(
                artifact, serial=secret.get("serial"), applet=secret["applet"]
            )
        except HomeRefused as error:
            raise Refused(str(error)) from error

        return None if values is None else values.get(role)

    def run(self, requirement: Requirement, command: list[str]) -> str:
        """A `command` producer, run once. Argv, so there is no shell."""
        try:
            completed = subprocess.run(command, capture_output=True)
        except OSError as error:
            raise Refused(f"{requirement.describe()}: {command[0]}: {error}") from error

        if completed.returncode != 0:
            detail = completed.stderr.decode(errors="replace").strip()
            raise Refused(
                f"{requirement.describe()}: {detail or 'the producer failed'}"
            )

        try:
            produced = completed.stdout.decode()
        except UnicodeDecodeError as error:
            raise Refused(
                f"{requirement.describe()}: the producer emitted no usable text"
            ) from error

        # Strip only trailing line terminators added by stdout transport, preserving any other characters.
        return produced.rstrip("\r\n")

    def hold(self, requirement: Requirement, value: str) -> None:
        if not value:
            raise Refused(f"{requirement.describe()} resolved to nothing")

        if len(value.encode()) > plugins.MAX_SECRET_BYTES:
            raise Refused(
                f"{requirement.describe()} exceeds the secret transport byte limit"
            )

        constraint = self.constraint(requirement)
        if constraint and (
            re.fullmatch(constraint["pattern"], value) is None
            or len(value.encode()) > constraint["maxBytes"]
        ):
            raise Refused(
                f"{requirement.describe()}: expected {constraint['description']}"
            )

        if roles.UNSAFE.search(value):
            raise Refused(
                f"{requirement.describe()} contains a control character or line separator"
            )

        self.secrets[requirement.name] = value.encode()

    def for_target(self, requirements: Iterable[Requirement]) -> dict[str, bytes]:
        """Only what this target's own `plan` asked for."""
        held = {}

        for requirement in requirements:
            if requirement in self.pending_current:
                raise Refused(
                    f"{requirement.describe()}: the replacement is not confirmed; "
                    "provision the applet before authenticating"
                )
            if requirement.name in self.secrets:
                held[requirement.name] = self.secrets[requirement.name]

        return held

    def confirmed(self, target: Target) -> None:
        """Refresh current PINs only after a device-secret operation succeeds.

        Read the published values rather than promoting candidates: a resumed
        publication may finish a transition started by a different invocation.
        An uncertain hardware result never reaches this point.
        """
        if target.kind != DEVICE_SECRETS:
            return
        requirements = {
            Requirement(PIN, name.removeprefix(f"{PIN}:"))
            for name in self.secrets
            if name.startswith(f"{PIN}:")
        }
        for requirement in requirements | self.pending_current:
            if str(requirement.value).rpartition(".")[0] != target.name:
                continue
            secret, role = self.producer(requirement)
            value = self.stored(secret, role) if secret else None
            if value is None:
                raise Refused(
                    f"{target.name} succeeded without a confirmed {role}; "
                    "stopping before downstream authentication"
                )
            self.hold(requirement, value)
            self.pending_current.discard(requirement)

    def unlock(self) -> None:
        """One prompt, for the one passphrase, and only if the vault is not already open."""
        if self.vault.status().is_open:
            return

        try:
            with_vault_passphrase(
                self.vault.open, self.ask, f"passphrase for {self.vault.filename}: "
            )
            if self.home.vault_is_open:
                record_lineage(self.home, self.vault)
        except VaultError as error:
            raise Refused(str(error)) from error

        # The vault stays open afterwards; closing it remains the operator's responsibility.

    def ask(self, text: str) -> str:
        """The prompt, or a refusal if there is nobody to answer it."""
        if not self.interactive:
            raise unpromptable(
                f"the {text.removesuffix(': ')}", f"set ${PASSPHRASE_ENV}"
            )

        return self.prompt(text)

    def discard(self) -> None:
        """Forget everything held for this invocation."""
        self.secrets.clear()
        self.pending_current.clear()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_) -> None:
        self.discard()
