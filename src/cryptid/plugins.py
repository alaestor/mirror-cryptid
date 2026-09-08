"""Talking to a plugin: one executable per plugin, JSON on stdio.

A plugin is a subprocess speaking JSON on stdin and stdout (ADR-0021), found on `$PATH`
by a name derived from the credential type the schema already committed to. The verb goes
in argv, where it is not a secret and is legible in `ps`; everything else goes in the JSON,
where structure survives.

Secret material reaches a plugin over a file descriptor and never as a path, not even on
tmpfs (plugins.md). Core's obligation ends at delivery: what the plugin does with the
descriptor is its own business, and cryptid runs no agent that would outlive the operation.

> The message *shapes* below are provisional on purpose. ADR-0021 settled the encoding and
> deliberately parked the shapes until real plugins could teach them. The first real plugin
> taught one thing already: a plugin owning a top-level schema block needs to see it, so the
> whole manifest rides along in the request. `requires`/`actions` survived PGP unchanged and
> are still v0; the transport and the fd delivery are meant to hold still.
>
> The verb set has grown twice, deliberately. First `recover` (ADR-0032): a plugin's tools
> are the only thing that knows how its material is used without cryptid, and there was no
> existing verb that could be asked for it without making that verb answer two questions.
> Second `proof` (ADR-0043): applicability is a target's property, not a plugin's, and an
> exit code cannot tell core a plugin declined from a plugin broken — so every plugin
> answers `proof` for every target it is handed, tri-state, with a reason.
"""

import functools
import json
import os
import subprocess
from dataclasses import dataclass
from typing import Any

from .home import Home
from .manifest import Manifest, Target
from .manual import Command, Step

# The executable a credential type resolves to. Derived from the type rather than declared
# anywhere, so a plugin that composes into the enum is a plugin core knows how to call.
EXECUTABLE = "cryptid-plugin-{type}"

# What core may ask of a plugin. `probe` is mandatory, since `verify` depends on it; so is
# `recover` (ADR-0032), for the no-lock-in floor; and so is `proof` (ADR-0043) — a plugin
# declines by answering, never by omission.
VERBS = ("describe", "plan", "apply", "probe", "export", "recover", "proof")

# `card-present` (ADR-0069) is dispatched through `call` like any other verb, but it is
# not one of `VERBS`: it is targetless and tri-state rather than per-target and
# `Answer`-shaped, so the conformance harness — which walks `VERBS` to check every verb's
# answer against one resolved target — has nothing to check it against and must not try.
CARD_PRESENT = "card-present"

# `card-present`'s tri-state (ADR-0069): whether the token holding a given serial is the
# one in the reader. `unable-to-look` is a fact distinct from `absent` — the check itself
# failed, rather than confirming the token is not there — the same distinction ADR-0068
# draws for `probe`'s `exists: null`.
PRESENT = "present"
ABSENT = "absent"
UNABLE_TO_LOOK = "unable-to-look"
PRESENCE_STATES = (PRESENT, ABSENT, UNABLE_TO_LOOK)

# The contract's own version (ADR-0047): one monotonic integer, in `describe`'s answer.
# `KNOWN` is every version this core can still speak; an answer outside it is refused
# loudly, naming both numbers, rather than negotiated.
CONTRACT_VERSION = 1
KNOWN_CONTRACTS = (1,)

# Work a plan may contain. The split is what `plan` output exists to surface: routine
# regeneration reads differently from minting something irreplaceable. Destructiveness is a
# separate axis and deliberately not a third value here: a reset is both generative and
# destructive, and one field cannot carry both without losing whichever it does not say.
DERIVED = "derived"
GENERATIVE = "generative"

# `proof`'s tri-state (ADR-0043). Applicability is the target's to say, so `not-applicable`
# is a real, expected answer and never a failure; only `failed` is.
PROVED = "proved"
FAILED = "failed"
NOT_APPLICABLE = "not-applicable"
RESULTS = (PROVED, FAILED, NOT_APPLICABLE)


class PluginError(Exception):
    """A plugin failed, or answered something core cannot use."""


@dataclass(frozen=True)
class Requirement:
    """One line of a verb's `requires:` manifest: how much, never when."""

    kind: str
    value: Any = True

    @classmethod
    def parse(cls, entry: Any) -> "Requirement":
        """`"vault-unlocked"` or `{"touch": 2}` — a bare need, or a need with a number."""
        if isinstance(entry, str):
            return cls(entry)

        if isinstance(entry, dict) and len(entry) == 1:
            [(kind, value)] = entry.items()
            return cls(kind, value)

        raise PluginError(f"'{entry}' is not a requirement")

    def describe(self) -> str:
        return self.kind if self.value is True else f"{self.kind}: {self.value}"

    @property
    def name(self) -> str:
        """The key a secret satisfying this requirement is delivered under.

        The requirement *is* the name, spelled `kind:value`, so a plugin looks its own
        material up by the same string it declared and there is no delivery convention to
        drift between core and a plugin. It also keeps two requirements that differ only
        in kind — the PIN in force versus the one about to replace it, during a rotation —
        in separate slots rather than one overwriting the other.
        """
        return self.kind if self.value is True else f"{self.kind}:{self.value}"


@dataclass(frozen=True)
class Action:
    """One thing a plugin would do, or did, and the commands that do it.

    The commands come from the plugin because the plugin is what runs them, which is the
    only arrangement in which the printed sequence cannot drift from the performed one
    (ADR-0031). Core renders them and never composes them.

    `destructive` is the plugin's own answer to "does this step destroy something that was
    already there", reported rather than inferred: the plugin is the only thing that knows,
    and core re-deriving it would be a second source free to disagree. Absent means not
    destructive — there is no contract version separating "no" from "never asked", because
    at 0.0.0 there is no deployed plugin to have missed the question.
    """

    kind: str
    summary: str
    commands: tuple[Command, ...] = ()
    destructive: bool = False

    @classmethod
    def parse(cls, entry: Any) -> "Action":
        if not isinstance(entry, dict) or "kind" not in entry:
            raise PluginError(f"'{entry}' is not an action")

        if entry["kind"] not in (DERIVED, GENERATIVE):
            raise PluginError(
                f"'{entry['kind']}' is neither {DERIVED} nor {GENERATIVE}"
            )

        try:
            commands = tuple(Command.parse(item) for item in entry.get("commands", []))
        except ValueError as error:
            raise PluginError(f"{error}") from error

        destructive = entry.get("destructive", False)

        if not isinstance(destructive, bool):
            raise PluginError(f"'{destructive}' is not a boolean 'destructive'")

        return cls(entry["kind"], str(entry.get("summary", "")), commands, destructive)


@dataclass(frozen=True)
class Answer:
    """What a plugin said about one target."""

    target: Target
    requires: tuple[Requirement, ...]
    actions: tuple[Action, ...]

    @property
    def commands(self) -> tuple[Command, ...]:
        return tuple(command for action in self.actions for command in action.commands)

    @property
    def is_generative(self) -> bool:
        return any(action.kind == GENERATIVE for action in self.actions)

    @property
    def is_destructive(self) -> bool:
        return any(action.destructive for action in self.actions)


@dataclass(frozen=True)
class Proof:
    """What a plugin said about proving one target: tri-state, always with a reason.

    `not-applicable` is not a failure — it is the answer PGP gives for every target it is
    ever handed (ADR-0043) — so only `failed` is worth a caller checking for.
    """

    target: Target
    result: str
    reason: str

    @classmethod
    def parse(cls, target: Target, answered: dict[str, Any]) -> "Proof":
        result = answered.get("result")

        if result not in RESULTS:
            known = ", ".join(RESULTS)
            raise PluginError(f"'{result}' is not a proof result; expected {known}")

        return cls(target, result, str(answered.get("reason", "")))

    @property
    def failed(self) -> bool:
        return self.result == FAILED

    def describe(self) -> str:
        return f"{self.result:<13} {self.target.name}: {self.reason}"


def request(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    secrets: dict[str, int],
    promised: tuple[str, ...] = (),
) -> bytes:
    """The message a plugin is handed. Paths, never file contents; fds, never secrets.

    The whole manifest travels with the target, not only the target's own attributes. A
    plugin's own judgment can reach past one credential — PGP's `mutually-encryptable`
    group assertion is the concrete instance — and there is no way for core to know in
    advance what a plugin will need to see, so it hands over the whole manifest rather than
    guessing. The manifest is public by design (manifest.py), so this widens what a plugin
    can read about the schema and nothing about what it can read of the secrets.
    """
    return json.dumps(
        {
            "verb": verb,
            "target": {
                "name": target.name,
                "kind": target.kind,
                "type": target.type,
                "attributes": target.attributes,
            },
            "schema": manifest.data,
            "home": {
                "root": str(home.root),
                "public": str(home.public),
                "private": str(home.private) if home.vault_is_open else None,
            },
            "promised": list(promised),
            "secrets": secrets,
        }
    ).encode()


def deliver(secrets: dict[str, bytes]) -> tuple[dict[str, int], list[int]]:
    """Put each secret in a pipe and name the read end, which is what the child gets.

    A PIN is small enough to fit a pipe buffer several times over, so this writes before
    the child exists rather than pumping alongside it. A secret large enough to block here
    would be a device secret that had stopped being one.
    """
    named: dict[str, int] = {}

    for name, material in secrets.items():
        read, write = os.pipe()
        os.write(write, material)
        os.close(write)
        os.set_inheritable(read, True)
        named[name] = read

    return named, list(named.values())


def call(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    secrets: dict[str, bytes] | None = None,
    promised: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Invoke one plugin verb for one target, and hand back what it said."""
    if verb not in VERBS and verb != CARD_PRESENT:
        raise PluginError(f"'{verb}' is not a plugin verb")

    executable = EXECUTABLE.format(type=target.plugin)
    named, descriptors = deliver(secrets or {})

    try:
        completed = subprocess.run(
            [executable, verb],
            input=request(verb, target, manifest, home, named, promised),
            capture_output=True,
            pass_fds=descriptors,
        )
    except OSError as error:
        raise PluginError(f"{executable}: {error}") from error
    finally:
        # The child has its own copies; ours would otherwise hold the write ends open.
        for descriptor in descriptors:
            os.close(descriptor)

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise PluginError(f"{executable} {verb} {target.name}: {detail or 'failed'}")

    try:
        answered = json.loads(completed.stdout or b"{}")
    except json.JSONDecodeError as error:
        raise PluginError(
            f"{executable} {verb} answered no usable JSON: {error}"
        ) from error

    if not isinstance(answered, dict):
        raise PluginError(
            f"{executable} {verb} answered {type(answered).__name__}, not an object"
        )

    return answered


@functools.lru_cache(maxsize=None)
def described(target_type: str, home: Home) -> dict[str, Any]:
    """One plugin's whole `describe` answer, cached for the life of the process.

    `describe` needs no resolved target and no schema to answer, so a bare synthetic
    target and an empty manifest are enough to ask it — this adds one call per plugin
    `type` actually touched, never one per target or per verb.
    """
    target = Target(name="", kind="credentials", type=target_type, attributes={})
    answer = call("describe", target, Manifest({}), home)
    contract = answer.get("contract")

    if contract not in KNOWN_CONTRACTS:
        known = ", ".join(str(version) for version in KNOWN_CONTRACTS)
        raise PluginError(
            f"{target_type} describe answered contract {contract!r}; this cryptid "
            f"knows {known}"
        )

    return answer


def present(target_type: str, serial: str, home: Home) -> str:
    """Ask one device plugin whether the token holding `serial` is the one in the reader
    (ADR-0069): a **targetless** verb, asked the way `describe` is, with no schema and a
    bare synthetic target carrying only the serial to check. Answers tri-state; core's own
    precheck (`session.py`) is what turns a non-`present` answer into a refusal.
    """
    target = Target(
        name="", kind="devices", type=target_type, attributes={"serial": serial}
    )
    answered = call(CARD_PRESENT, target, Manifest({}), home)
    state = answered.get("state")

    if state not in PRESENCE_STATES:
        known = ", ".join(PRESENCE_STATES)
        raise PluginError(
            f"{target_type} card-present answered {state!r}; expected {known}"
        )

    return state


def ceiling(target_type: str, home: Home) -> dict[str, tuple[Requirement, ...]]:
    """`describe`'s per-verb requirement ceiling (ADR-0049): the most a verb could ever
    need, over any target. It is a *bound*, not a precondition — core prechecks capability
    against it before it has resolved a target, and the conformance harness reads it to
    decide which tier a verb is eligible for, but a verb is not refused for being called
    with the ceiling unmet. `plan` in particular is called with the vault shut as a matter
    of course, and answers pessimistically rather than opening it.
    """
    return {
        verb: tuple(Requirement.parse(entry) for entry in entries)
        for verb, entries in described(target_type, home).get("requires", {}).items()
    }


def applet(target_type: str, home: Home) -> str | None:
    """Which applet this credential type lands on, as the plugin itself reports it.

    The one fact core needs to narrow a reset's blast radius from a device to an applet
    (ADR-0055): `credentials.<name>.device` names the token, and this names the applet, so
    core can join the two without either plugin learning about the other. A plugin that
    lands nothing on hardware answers nothing, and is never endangered by a reset.
    """
    landing = described(target_type, home).get("applet")

    return str(landing) if landing else None


def steps(target: Target, manifest: Manifest, home: Home) -> tuple[Step, ...]:
    """A plugin's `recover` answer: how to use this credential with cryptid gone.

    Core asks and formats; what the steps say is the plugin's, because the tools are the
    plugin's. See recovery.py for what is done with them.
    """
    answered = call("recover", target, manifest, home)

    try:
        return tuple(Step.parse(entry) for entry in answered.get("steps", []))
    except ValueError as error:
        raise PluginError(f"recover {target.name}: {error}") from error


def ask(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    *,
    promised: tuple[str, ...] = (),
    **secrets: bytes,
) -> Answer:
    """Call a verb and read the parts of the answer core acts on."""
    answered = call(verb, target, manifest, home, secrets or None, promised)

    return Answer(
        target=target,
        requires=tuple(
            Requirement.parse(entry) for entry in answered.get("requires", [])
        ),
        actions=tuple(Action.parse(entry) for entry in answered.get("actions", [])),
    )


def precheck(verb: str, answer: Answer, target_type: str, home: Home) -> None:
    """Confirm a verb's answer stayed within its own declared ceiling (ADR-0049).

    `describe`'s per-verb `requires:` is the most that verb could ever need, over any
    target; `plan`'s is binding, computed against the resolved target. If `plan` names a
    requirement kind `describe` never claimed for it, the plugin under-declared its own
    ceiling — a protocol violation core did not cause and cannot proceed past guessing.

    Deliberately not called from `ask` itself: `ask` is the hot path, run once per
    resolved target, and `describe` needs no target at all — a caller that already knows
    it wants this precheck fetches the ceiling once per plugin `type` actually touched
    (`ceiling` is cached for exactly that reason) rather than this function adding a
    `describe` round trip to every single `ask`.
    """
    allowed = {
        requirement.kind for requirement in ceiling(target_type, home).get(verb, ())
    }
    exceeded = [
        requirement
        for requirement in answer.requires
        if requirement.kind not in allowed
    ]

    if exceeded:
        named = ", ".join(requirement.describe() for requirement in exceeded)
        raise PluginError(
            f"{target_type} {verb} for '{answer.target.name}' answered requires beyond "
            f"its own describe ceiling: {named}"
        )


def prove(target: Target, manifest: Manifest, home: Home, **secrets: bytes) -> Proof:
    """Ask a plugin to prove one target, and parse the tri-state it answers."""
    answered = call("proof", target, manifest, home, secrets or None)

    return Proof.parse(target, answered)
