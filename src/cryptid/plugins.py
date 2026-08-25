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
> The verb set grew once, deliberately: `recover` (ADR-0032). A plugin's tools are the only
> thing that knows how its material is used without cryptid, and there was no existing verb
> that could be asked for it without making that verb answer two questions.
"""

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

# What core may ask of a plugin. `probe` is mandatory, since `verify` depends on it, and
# so is `recover`: a credential type whose material nobody could use without cryptid would
# break the no-lock-in floor the moment it shipped (ADR-0032).
VERBS = ("describe", "plan", "apply", "probe", "export", "recover")

# Work a plan may contain. The split is what `plan` output exists to surface: routine
# regeneration reads differently from minting something irreplaceable.
DERIVED = "derived"
GENERATIVE = "generative"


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


@dataclass(frozen=True)
class Action:
    """One thing a plugin would do, or did, and the commands that do it.

    The commands come from the plugin because the plugin is what runs them, which is the
    only arrangement in which the printed sequence cannot drift from the performed one
    (ADR-0031). Core renders them and never composes them.
    """

    kind: str
    summary: str
    commands: tuple[Command, ...] = ()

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

        return cls(entry["kind"], str(entry.get("summary", "")), commands)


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


def request(
    verb: str,
    target: Target,
    manifest: Manifest,
    home: Home,
    secrets: dict[str, int],
) -> bytes:
    """The message a plugin is handed. Paths, never file contents; fds, never secrets.

    The whole manifest travels with the target, not only the target's own attributes. A
    plugin may own a top-level schema block — `identity` is PGP's, and is where the user
    IDs a primary key is minted under actually live — and there is no way for core to know
    which top-level keys belong to which plugin, so it hands over all of them rather than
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
) -> dict[str, Any]:
    """Invoke one plugin verb for one target, and hand back what it said."""
    if verb not in VERBS:
        raise PluginError(f"'{verb}' is not a plugin verb")

    executable = EXECUTABLE.format(type=target.type)
    named, descriptors = deliver(secrets or {})

    try:
        completed = subprocess.run(
            [executable, verb],
            input=request(verb, target, manifest, home, named),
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
    verb: str, target: Target, manifest: Manifest, home: Home, **secrets: bytes
) -> Answer:
    """Call a verb and read the parts of the answer core acts on."""
    answered = call(verb, target, manifest, home, secrets or None)

    return Answer(
        target=target,
        requires=tuple(
            Requirement.parse(entry) for entry in answered.get("requires", [])
        ),
        actions=tuple(Action.parse(entry) for entry in answered.get("actions", [])),
    )
