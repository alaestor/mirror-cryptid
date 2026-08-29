"""One invocation's interaction budget: computed up front, checked before anything moves.

This is the differentiating feature, and it is arithmetic rather than cleverness. Every
plugin verb declares totals in its `requires:`; core unions those totals across the whole
resolved target list, refuses the invocation if something is missing, prompts once for
what is missing but obtainable, holds it for the invocation, and discards it at the end.
Twenty scattered prompts nobody can anticipate become one unlock and a known number of
touches. See plugins.md.

The refusal has to happen before *any* mutation, which is why the union is computed from
`plan` — the verb that cannot mutate — and `apply` never runs without it.

> Touch budgeting is counted here and not yet announced: nothing in this segment requires a
> touch, so the drumbeat would be untested by construction. The count is the seam it lands
> in when the device plugin arrives.

A PIN is the second thing core satisfies, and it is satisfied here for the same reason the
passphrase is: the drumbeat is core's, so `{ prompt = true; }` cannot be a plugin's private
business without core losing the ability to announce it (ADR-0059). Resolution runs in the
order that costs the operator least — everything that can fail without asking them anything
fails first, and prompts come last, so nobody types three PINs and is then told the fourth
producer is not on `$PATH`.
"""

import getpass
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from . import plugins, roles
from .home import Home, Refused as HomeRefused
from .manifest import Manifest
from .plugins import Answer, Requirement
from .vault import Vault, VaultError, with_vault_passphrase

# What core knows how to satisfy today. A requirement outside this set is not ignored: it
# fails the precheck, because "fail before any mutation" means failing on the requirement
# core cannot check, not only on the one it can.
UNLOCKED = "vault-unlocked"
TOUCH = "touch"

# The serial assertion (ADR-0068/ADR-0069): `card-present: <device>` names a `devices.
# <name>` record, and is checked here, in the precheck, before anything moves. Its value
# is a device name, not a secret to hold, so it is resolved beside the pins but never
# lands in `self.secrets`.
CARD_PRESENT = "card-present"

# "There is exactly one device plugin" (the schema evaluator's own words,
# `deviceSecrets`' `type`) — `card-present` is always asked of it, the same way core never
# invents a per-applet plugin type for a `devices.<name>` record that has none of its own.
DEVICE_PLUGIN_TYPE = "yubikey"

# Two PIN-like kinds, because a value has two things a plugin can want of it and no way to
# tell them apart from the outside. `pin` is the value in force — what `pgp` needs to move
# a subkey onto a card, and what a rotation authenticates itself with. `new-pin` is a fresh
# value from the declared producer — what provisioning writes, and what a rotation changes
# *to*. Which one is wanted cannot be inferred from whether an artifact happens to exist:
# re-provisioning a drifted applet mints over a secret that is sitting right there
# (ADR-0056), and a rotation needs both at once.
PIN = "pin"
NEW_PIN = "new-pin"
PINS = (PIN, NEW_PIN)

KNOWN = (UNLOCKED, TOUCH, CARD_PRESENT, *PINS)

# The kind that holds a device secret's producers, keyed `<device>.<applet>` and derived by
# the evaluator (ADR-0057). A `pin:` value names one of those, plus the role inside it.
DEVICE_SECRETS = "deviceSecrets"


class Refused(Exception):
    """The invocation cannot proceed, and nothing has been touched."""


@dataclass(frozen=True)
class Budget:
    """The union of every resolved target's requirements. Totals, never a sequence."""

    requirements: tuple[Requirement, ...]

    @classmethod
    def of(cls, answers: Iterable[Answer]) -> "Budget":
        needs: dict[str, Requirement] = {}
        touches = 0

        for answer in answers:
            for requirement in answer.requires:
                if requirement.kind == TOUCH:
                    touches += int(requirement.value)
                    continue

                # Two targets needing the same card is one card, not two.
                needs[requirement.describe()] = requirement

        ordered = tuple(needs[key] for key in sorted(needs))

        return cls(ordered + ((Requirement(TOUCH, touches),) if touches else ()))

    @property
    def touches(self) -> int:
        return sum(
            int(requirement.value)
            for requirement in self.requirements
            if requirement.kind == TOUCH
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
        return ", ".join(requirement.describe() for requirement in self.requirements)


@dataclass
class Session:
    """What this invocation was told, for exactly as long as it runs.

    No agent, no daemon, no file: a long-lived thing holding secrets outlives the operation
    it was needed for, which is the state state.md's "derived and disposable" invariant
    rules out.
    """

    home: Home
    vault: Vault
    manifest: Manifest
    prompt: Callable[[str], str] = getpass.getpass
    secrets: dict[str, bytes] = field(default_factory=dict)

    def prepare(self, budget: Budget) -> None:
        """Satisfy the budget or refuse it, before a single verb has run."""
        unsupported = [
            requirement
            for requirement in budget.requirements
            if requirement.kind not in KNOWN
        ]

        if unsupported:
            named = ", ".join(requirement.describe() for requirement in unsupported)
            raise Refused(f"cryptid cannot yet satisfy: {named}")

        # Cheapest and touchless first (ADR-0068): a wrong token refuses before anything
        # else is even asked for, let alone opened or typed.
        self.confirm_present(
            requirement
            for requirement in budget.requirements
            if requirement.kind == CARD_PRESENT
        )

        if budget.needs_vault:
            self.unlock()

        self.resolve(budget.pins)

    def confirm_present(self, requirements: Iterable[Requirement]) -> None:
        """Refuse the invocation if a `card-present:` requirement's device is not the one
        in the reader (ADR-0069). Never asks the operator anything: it either passes
        silently or refuses by name.
        """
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

        for requirement in requirements:
            secret, role = self.producer(requirement)

            if secret is None:
                # An applet cryptid does not provision has no producer to declare and no
                # artifact to read: there is nothing to do but ask (plugins.md#pin-delivery).
                deferred.append((requirement, f"{role} for {requirement.value}"))
                continue

            if requirement.kind == PIN:
                stored = self.stored(secret, role)

                if stored is not None:
                    self.hold(requirement, stored)
                    continue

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

        for requirement, text in deferred:
            self.hold(requirement, self.prompt(f"{text}: "))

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
        """The role's current value, if this applet has ever been provisioned.

        Read here rather than by whoever needs it, because the plugin that needs a PIN is
        usually not the plugin that minted it, and a plugin reading another plugin's
        artifacts is the coupling ADR-0050 rules out. See roles.py for the payload.
        """
        try:
            artifact = self.home.artifact(
                secret["class"],
                secret["type"],
                f"{secret['device']}/{secret['applet']}",
            )
            values = roles.current(artifact)
        except HomeRefused as error:
            raise Refused(str(error)) from error

        return None if values is None else values.get(role)

    def run(self, requirement: Requirement, command: list[str]) -> str:
        """A `command` producer, run once. Argv, so there is no shell (ADR-0059).

        Once, and held: entropy spent twice is two different PINs, so this cannot be
        re-run later to check what it said the first time.
        """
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

        # The line terminator is this transport's, not the value's; anything else the
        # producer emitted is the value, and whether it is *acceptable* is the applet's
        # to say and the plugin's to check against its own published constraint.
        return produced.rstrip("\r\n")

    def hold(self, requirement: Requirement, value: str) -> None:
        if not value:
            raise Refused(f"{requirement.describe()} resolved to nothing")

        self.secrets[requirement.name] = value.encode()

    def for_target(self, requirements: Iterable[Requirement]) -> dict[str, bytes]:
        """Only what this target's own `plan` asked for.

        The session holds every secret the invocation needs; a plugin has no business
        seeing the ones another target declared, and `requires:` already says exactly which
        are its own (ADR-0049).
        """
        held = {}

        for requirement in requirements:
            if requirement.name in self.secrets:
                held[requirement.name] = self.secrets[requirement.name]

        return held

    def unlock(self) -> None:
        """One prompt, for the one passphrase, and only if the vault is not already open."""
        if self.vault.status().is_open:
            return

        try:
            with_vault_passphrase(
                self.vault.open, self.prompt, f"passphrase for {self.vault.container}: "
            )
        except VaultError as error:
            raise Refused(str(error)) from error

        # The vault stays open afterwards: opening and closing it are the operator's own
        # verbs, and nothing here ever calls `close` (ADR-0028).

    def discard(self) -> None:
        """Forget everything held for this invocation."""
        self.secrets.clear()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_) -> None:
        self.discard()
