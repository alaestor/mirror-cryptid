"""What a human would type: the vocabulary `explain` and `RECOVERY.md` share."""

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import generations


def generation_listing(box: Path, summary: str = "") -> "Command":
    """List native generation directories by numeric sequence, current last."""
    return Command(
        (
            "sh",
            "-eu",
            "-c",
            'test -d "$1"; for path in "$1"/????????T??????@*; do '
            'test -d "$path" || continue; name=${path##*/}; '
            'case "${name#*@}" in ""|*[!0-9]*) continue;; esac; '
            "printf '%s\\n' \"$name\"; "
            "done | sort -t @ -k2,2n",
            "list-generations",
            str(box),
        ),
        summary,
    )


@dataclass(frozen=True)
class Command:
    """One argv, why it is being run, and what happens to its output."""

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


def card_credential_recovery(name: str, landing: str, box: Path, payload: str) -> dict:
    """Locate published public material without making recovery depend on a live card."""
    current = generations.current(box)
    public = current.path / payload if current is not None else None
    commands = ()
    if public is not None and public.is_file() and not public.is_symlink():
        body = f"The recorded public material is {public}."
        commands = (generation_listing(box, "list recorded public generations"),)
    else:
        body = "No public material is recorded; that does not establish whether the token holds a key."
    step = Step(
        title=f"{name}: material generated on a token",
        body=(
            f"{body} The private key stays on the token. "
            f"See the recovery instructions for landing '{landing}' for native token commands."
        ),
        commands=commands,
    )
    return {"steps": [step.emit()]}
