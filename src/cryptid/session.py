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
"""

import getpass
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .home import Home
from .plugins import Answer, Requirement
from .vault import Vault, VaultError

# What core knows how to satisfy today. A requirement outside this set is not ignored: it
# fails the precheck, because "fail before any mutation" means failing on the requirement
# core cannot check, not only on the one it can.
UNLOCKED = "vault-unlocked"
TOUCH = "touch"
KNOWN = (UNLOCKED, TOUCH)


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
        return any(requirement.kind == UNLOCKED for requirement in self.requirements)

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

        if budget.needs_vault:
            self.unlock()

    def unlock(self) -> None:
        """One prompt, for the one passphrase, and only if the vault is not already open."""
        if self.vault.status().is_open:
            return

        passphrase = self.prompt(f"passphrase for {self.vault.container}: ")

        try:
            self.vault.open(passphrase)
        except VaultError as error:
            raise Refused(str(error)) from error

        # The vault stays open afterwards: opening and closing it are the operator's own
        # verbs, and for the age-tarball backend a close cryptid did not ask for would need
        # a passphrase it no longer has (ADR-0028).

    def discard(self) -> None:
        """Forget everything held for this invocation."""
        self.secrets.clear()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_) -> None:
        self.discard()
