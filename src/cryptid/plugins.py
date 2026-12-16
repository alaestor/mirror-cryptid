"""Talking to a plugin: one executable per plugin, JSON on stdio."""

import functools
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .home import Home
from .interaction import Wait
from .manifest import Manifest, Target
from .manual import Command, Step

EXECUTABLE = "cryptid-plugin-{type}"

# What core may ask of a plugin. `describe` and `probe` are mandatory (`verify` depends on `probe`).
VERBS = (
    "describe",
    "plan",
    "apply",
    "probe",
    "recover",
    "proof-plan",
    "proof",
)

CARD_PRESENT = "card-present"

PRESENT = "present"
ABSENT = "absent"
UNABLE_TO_LOOK = "unable-to-look"
PRESENCE_STATES = (PRESENT, ABSENT, UNABLE_TO_LOOK)

# `KNOWN_CONTRACTS` lists every contract version core speaks; any other version is refused.
CONTRACT_VERSION = 2
KNOWN_CONTRACTS = (2,)
MAX_SECRET_BYTES = 4096

# Work a plan may contain, separating routine derived steps from generative ones.
DERIVED = "derived"
GENERATIVE = "generative"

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
    wait: Wait | None = None

    @classmethod
    def parse(cls, entry: Any) -> "Requirement":
        """`"vault-unlocked"` or `{"touch": 2}` — a bare need, or a need with a value."""
        if isinstance(entry, str):
            return cls(entry)

        if isinstance(entry, dict) and len(entry) == 1:
            [(kind, value)] = entry.items()
            if not isinstance(kind, str) or not kind:
                raise PluginError(f"'{entry}' has an invalid requirement kind")
            if kind == "touch" and isinstance(value, dict):
                try:
                    return cls(kind, 1, Wait.parse(value))
                except (TypeError, ValueError) as error:
                    raise PluginError(f"invalid touch operation: {error}") from error
            if kind == "touch" and not (
                value is True or (type(value) is int and value >= 0)
            ):
                raise PluginError(
                    f"invalid touch requirement {entry!r}: expected True or a non-negative integer"
                )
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
    """One thing a plugin would do, or did, and the commands that do it."""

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
    deferred: str | None = None
    precondition: dict[str, Any] | None = None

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
    """What a plugin said about proving one target: tri-state, always with a reason."""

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
    prior_destructive: tuple[str, ...] = (),
    progress: int | None = None,
    *,
    precondition: dict[str, Any] | None = None,
    operation: str | None = None,
) -> bytes:
    """The message a plugin is handed. Paths, never file contents; fds, never secrets.

    The whole manifest travels with the target, not only the target's own attributes. A
    plugin's own judgment can reach past one credential — PGP's `mutually-encryptable`
    group assertion is the concrete instance — and there is no way for core to know in
    advance what a plugin will need to see, so it hands over the whole manifest rather than
    guessing. The manifest is public by design (manifest.py), so this widens what a plugin
    can read about the schema and nothing about what it can read of the secrets.
    """
    plugin_kind, plugin_name = target.dispatch_identity

    return json.dumps(
        {
            "verb": verb,
            "target": {
                "name": plugin_name,
                "kind": plugin_kind,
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
            "prior_destructive": list(prior_destructive),
            "secrets": secrets,
            "progress": progress,
            **({"precondition": precondition} if precondition is not None else {}),
            **({"operation": operation} if operation is not None else {}),
        }
    ).encode()


def deliver(secrets: dict[str, bytes]) -> tuple[dict[str, int], list[int]]:
    """Put each secret in a pipe and name the read end, which is what the child gets.

    Bound each write to an empty pipe's atomic capacity before starting the reader.
    """
    named: dict[str, int] = {}
    if any(len(material) > MAX_SECRET_BYTES for material in secrets.values()):
        raise PluginError(f"secret delivery exceeds {MAX_SECRET_BYTES} bytes")
    try:
        for name, material in secrets.items():
            read, write = os.pipe()
            named[name] = read
            try:
                if len(material) > os.fpathconf(write, "PC_PIPE_BUF"):
                    raise PluginError("secret exceeds the pipe's atomic write capacity")
                offset = 0
                while offset < len(material):
                    count = os.write(write, material[offset:])
                    if count == 0:
                        raise PluginError("secret delivery made no progress")
                    offset += count
            finally:
                os.close(write)
    except BaseException:
        for descriptor in named.values():
            os.close(descriptor)
        raise

    return named, list(named.values())


def _executable(plugin: str) -> str:
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", plugin):
        raise PluginError(f"invalid plugin name: {plugin!r}")
    name = EXECUTABLE.format(type=plugin)
    # The packaged CLI only invokes its own executables. Unwrapped source tests
    # inject fixtures via PATH.
    directory = os.environ.get("CRYPTID_PLUGIN_DIR")
    return os.path.join(directory, name) if directory else name


def call(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    secrets: dict[str, bytes] | None = None,
    promised: tuple[str, ...] = (),
    prior_destructive: tuple[str, ...] = (),
    *,
    precondition: dict[str, Any] | None = None,
    operation: str | None = None,
) -> dict[str, Any]:
    """Invoke one plugin verb for one target, and hand back what it said."""
    if verb not in VERBS and verb not in (CARD_PRESENT, "recipe"):
        raise PluginError(f"'{verb}' is not a plugin verb")

    executable = _executable(target.plugin)
    if verb != "describe":
        described(target.plugin, home)

    named, descriptors = deliver(secrets or {})

    try:
        progress = None
        if verb in ("apply", "proof"):
            try:
                sys.stderr.flush()
                progress = fcntl.fcntl(sys.stderr.fileno(), fcntl.F_DUPFD_CLOEXEC, 3)
                descriptors.append(progress)
            except (AttributeError, OSError, ValueError):
                pass
        completed = subprocess.run(
            [executable, verb],
            input=request(
                verb,
                target,
                manifest,
                home,
                named,
                promised,
                prior_destructive,
                progress,
                precondition=precondition,
                operation=operation,
            ),
            capture_output=True,
            pass_fds=descriptors,
        )
    except OSError as error:
        raise PluginError(f"{executable}: {error}") from error
    finally:
        # The child has its own copies; close our read ends and progress fd here.
        for descriptor in descriptors:
            os.close(descriptor)

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise PluginError(f"{executable} {verb} {target.name}: {detail or 'failed'}")

    try:
        answered = json.loads(completed.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise PluginError(
            f"{executable} {verb} answered no usable JSON: {error}"
        ) from error

    if not isinstance(answered, dict):
        raise PluginError(
            f"{executable} {verb} answered {type(answered).__name__}, not an object"
        )

    if verb == "describe":
        contract = answered.get("contract")
        if type(contract) is not int or contract not in KNOWN_CONTRACTS:
            known = ", ".join(str(version) for version in KNOWN_CONTRACTS)
            raise PluginError(
                f"{target.plugin} describe answered contract {contract!r}; this cryptid "
                f"knows {known}"
            )

    return answered


@functools.lru_cache(maxsize=None)
def _described_cached(target_type: str, _executable: str) -> dict[str, Any]:
    target = Target(name="", kind="credentials", type=target_type, attributes={})
    return call("describe", target, Manifest({}), Home(Path("/nonexistent")))


def described(target_type: str, home: Home) -> dict[str, Any]:
    """One plugin's whole `describe` answer, cached per resolved plugin executable.

    `describe` needs no resolved target and no schema to answer, so caching by
    resolved executable adds one call per plugin binary touched.
    """
    del home
    binary = _executable(target_type)
    return _described_cached(target_type, shutil.which(binary) or binary)


described.cache_clear = _described_cached.cache_clear  # type: ignore[attr-defined]


def present(target_type: str, serial: str, home: Home) -> str:
    """Ask one device plugin whether the token holding `serial` is the one in the reader."""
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
    """`describe`'s per-verb requirement ceiling: the most a verb could ever."""
    return {
        verb: tuple(Requirement.parse(entry) for entry in entries)
        for verb, entries in described(target_type, home).get("requires", {}).items()
    }


def applet(target_type: str, home: Home, recipe: str | None = None) -> str | None:
    """The recipe's applet, falling back to the plugin's single-applet declaration."""
    description = described(target_type, home)
    landing = description.get("appletsByRecipe", {}).get(
        recipe, description.get("applet")
    )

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


def parse_deferral(verb: str, name: str, answered: dict[str, Any]) -> str | None:
    deferred = answered.get("deferred")
    if deferred is not None and (
        verb != "plan"
        or not isinstance(deferred, str)
        or not deferred.strip()
        or answered.get("actions")
        or answered.get("requires")
    ):
        raise PluginError(f"{verb} {name}: invalid deferral")
    return deferred


def ask(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    *,
    promised: tuple[str, ...] = (),
    prior_destructive: tuple[str, ...] = (),
    precondition: dict[str, Any] | None = None,
    **secrets: bytes,
) -> Answer:
    """Call a verb and read the parts of the answer core acts on."""
    answered = call(
        verb,
        target,
        manifest,
        home,
        secrets or None,
        promised,
        prior_destructive,
        **({"precondition": precondition} if precondition is not None else {}),
    )

    deferred = parse_deferral(verb, target.name, answered)

    return Answer(
        target=target,
        requires=tuple(
            Requirement.parse(entry) for entry in answered.get("requires", [])
        ),
        actions=tuple(Action.parse(entry) for entry in answered.get("actions", [])),
        deferred=deferred,
        precondition=answered.get("precondition"),
    )


def validate_requires(
    verb: str,
    requires: tuple[Requirement, ...],
    allowed_requirements: tuple[Requirement, ...],
    *,
    target_type: str,
    target_name: str,
) -> int:
    """Confirm `requires` stayed within `describe`'s ceiling and return estimated touches.

    Touch capability is enforced at minimum as a boolean (`"touch"` in ceiling). If the
    ceiling declares an integer cap (rather than `True`), the total estimated touches
    must also stay within that bound.
    """
    allowed = {requirement.kind for requirement in allowed_requirements}
    exceeded = [
        requirement for requirement in requires if requirement.kind not in allowed
    ]

    if exceeded:
        named = ", ".join(requirement.describe() for requirement in exceeded)
        raise PluginError(
            f"{target_type} {verb} for '{target_name}' answered requires beyond "
            f"its own describe ceiling: {named}"
        )

    estimated_touches = sum(
        requirement.value
        for requirement in requires
        if requirement.kind == "touch" and type(requirement.value) is int
    )
    touch_caps = [
        requirement.value
        for requirement in allowed_requirements
        if requirement.kind == "touch" and type(requirement.value) is int
    ]
    if touch_caps and estimated_touches > max(touch_caps):
        raise PluginError(
            f"{target_type} {verb} for '{target_name}' answered {estimated_touches} "
            f"touch(es) beyond its own describe ceiling of {max(touch_caps)}"
        )

    return estimated_touches


def precheck(verb: str, answer: Answer, target_type: str, home: Home) -> int:
    """Confirm a verb's answer stayed within its own declared ceiling."""
    return validate_requires(
        verb,
        answer.requires,
        ceiling(target_type, home).get(verb, ()),
        target_type=target_type,
        target_name=answer.target.name,
    )


def prove(target: Target, manifest: Manifest, home: Home, **secrets: bytes) -> Proof:
    """Ask a plugin to prove one target, and parse the tri-state it answers."""
    answered = call("proof", target, manifest, home, secrets or None)

    return Proof.parse(target, answered)
