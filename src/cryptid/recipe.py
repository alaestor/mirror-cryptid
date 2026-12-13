"""Public recipe paths and scaffolding, independent of convergence or secret access."""

from pathlib import Path

from . import artifact, generations
from .home import Home
from .manual import Command, Step
from .manifest import Manifest


def home_of(request: dict) -> Home:
    return Home(Path(request["home"]["root"]))


def _vault_open(request: dict) -> bool:
    return request.get("home", {}).get("private") is not None


def destination(request: dict, side: str, name: str | None = None) -> Path:
    target = request["target"]
    home = home_of(request)
    box = home.prospective(side, target["type"], name or target["name"])
    if side == "secret" and not _vault_open(request):
        return box / "NEXT_GENERATION"
    # A recipe never writes to an existing generation. mkdir below refuses collisions.
    return box / f"{generations.now()}@{generations.next_number(box)}"


def input_path(request: dict, name: str, filename: str) -> Path:
    schema, home = request["schema"], home_of(request)
    resolved = Manifest(schema).resolve(name)
    attrs = resolved.attributes
    side = "public" if resolved.kind == "credentials" else attrs.get("class", "public")
    owner = artifact.box_name(resolved, schema, side)
    box = home.prospective(side, resolved.type, owner)
    current = (
        generations.current(box) if side != "secret" or _vault_open(request) else None
    )
    payload = attrs.get("payload") or attrs.get("output") or filename
    return (current.path if current else box / "GENERATION") / payload


def prepare(*directories: Path) -> Step:
    parents = tuple(dict.fromkeys(str(path.parent) for path in directories))
    has_next = any(path.name == "NEXT_GENERATION" for path in directories)
    mkdir_summary = (
        "NEXT_GENERATION is a placeholder because the vault was closed when this recipe "
        "was printed; replace it with <YYYYMMDDTHHMMSS>@<N> where <N> is one higher than "
        "the highest existing generation number in that directory (or 1 if none exist)"
        if has_next
        else ""
    )
    return Step(
        "Prepare fresh private directories",
        "Run this sequence in a shell with set -eu. Open the vault before writing "
        "below private/. GENERATION is an input placeholder: replace it with an "
        "existing generation containing the named payload. NEXT_GENERATION is a "
        "destination placeholder emitted when the vault is closed: replace it with "
        "<YYYYMMDDTHHMMSS>@<next-sequence-number> higher than any existing generation "
        "in that directory (or @1 if none exist). Never reuse a destination. "
        "These commands reproduce payloads, not cryptid's publication metadata, "
        "operation records, or automatic proof gates. Keep all secret scratch in the vault.",
        (
            Command(("umask", "077")),
            Command(("mkdir", "-p", "--", *parents)),
            Command(
                ("mkdir", "-m", "700", "--", *(str(p) for p in directories)),
                mkdir_summary,
            ),
        ),
    )


def authentication(request: dict, device: str, applet: str) -> Step:
    declaration = (
        request["schema"].get("deviceSecrets", {}).get(f"{device}.{applet}", {})
    )
    commands = []
    for role, producer in sorted(declaration.get("pins", {}).items()):
        argv = producer.get("command")
        if argv:
            # Display the public producer argv; never execute it to explain a recipe.
            commands.append(
                Command(tuple(argv), f"replacement {device}.{applet}.{role} producer")
            )
    return Step(
        f"Authentication for {device}.{applet}",
        "Use the confirmed current values for authentication, not a newly generated "
        "replacement. Producer stdout is secret: connect it to a private pipe or fd, "
        "never the terminal or a shell variable exported to child processes. "
        "Commands below are producer definitions, not steps to run blindly. "
        "Wrong current PINs spend device retries; cancel rather than guess.",
        tuple(commands),
    )


def emitted(*steps: Step) -> dict:
    return {"steps": [step.emit() for step in steps]}
