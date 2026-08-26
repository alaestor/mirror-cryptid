"""What a human would type: the vocabulary `explain` and `RECOVERY.md` share.

Both mechanisms answer the same question in two settings — `explain` answers it for an
operator who has cryptid in front of them, and `RECOVERY.md` for one who does not — so both
are built out of the same two things: a command, which is an argv a person can run
verbatim, and a step, which is a command sequence with the prose that says why.

A command is an argv rather than a shell string because that is what actually gets run;
rendering it back into something a shell accepts is a display concern, and doing it the
other way around would mean quoting bugs that only show up in the printed form.

Nothing here may name cryptid, and nothing here composes a command out of cryptid's own
internals. That is ADR-0017's floor for `RECOVERY.md`, and `explain` is held to it too:
printed commands that only run inside cryptid would not be the no-lock-in demonstration
either mechanism exists to be.
"""

import shlex
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Command:
    """One argv, why it is being run, and what happens to its output.

    An operation is argv plus a disposition for what the tool prints (ADR-0051): most
    commands need none, because a flag like `-o` already tells the tool where to write, but
    a tool like `ssh-keygen -y` has no such flag and prints to stdout instead. `capture`
    names the path that stdout is written to when this is run for real, and rendering turns
    it into the redirect a person would type to get the same result — the only way the
    printed sequence stays something a person can actually run.
    """

    argv: tuple[str, ...]
    summary: str = ""
    capture: str | None = None

    @classmethod
    def parse(cls, entry: Any) -> "Command":
        if not isinstance(entry, dict) or not entry.get("argv"):
            raise ValueError(f"'{entry}' is not a command")

        return cls(
            argv=tuple(str(word) for word in entry["argv"]),
            summary=str(entry.get("summary", "")),
            capture=entry.get("capture"),
        )

    def render(self) -> str:
        """The argv as a shell would need it written, redirected if it captures output."""
        rendered = shlex.join(self.argv)

        if self.capture is None:
            return rendered

        return f"{rendered} > {shlex.quote(self.capture)}"


@dataclass(frozen=True)
class Step:
    """One thing to do, in prose, with the commands that do it."""

    title: str
    body: str = ""
    commands: tuple[Command, ...] = field(default_factory=tuple)

    @classmethod
    def parse(cls, entry: Any) -> "Step":
        if not isinstance(entry, dict) or not entry.get("title"):
            raise ValueError(f"'{entry}' is not a step")

        return cls(
            title=str(entry["title"]),
            body=str(entry.get("body", "")),
            commands=tuple(Command.parse(item) for item in entry.get("commands", [])),
        )

    def emit(self) -> dict[str, Any]:
        """The step as a plugin puts it on the wire."""
        return {
            "title": self.title,
            "body": self.body,
            "commands": [
                {
                    "argv": list(command.argv),
                    "summary": command.summary,
                    "capture": command.capture,
                }
                for command in self.commands
            ],
        }
