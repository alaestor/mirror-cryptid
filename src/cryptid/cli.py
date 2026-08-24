"""The command surface, and the dispatch behind it.

`plan` and `apply` take one or more exact declared names — no glob, no property filter, no
declared workflow concept. That is cryptid's whole answer to what the legacy scripts called
a batch operation: unlock once, run one operation across a named set, batch the
interaction. Anything resembling a query belongs in a script that hands cryptid the names
it resolved (plugins.md).

`apply` never runs without the `plan` that precedes it in the same invocation, because the
interaction budget is computed from `plan` and the refusal it feeds has to land before
anything mutates.

The app home is `--home`, else `$CRYPTID_HOME`, else `$XDG_STATE_HOME/cryptid`. The ISO
sets one; running anywhere else is a matter of pointing at a different root, which is what
makes "runnable anywhere" true rather than aspirational (state.md).
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__, plugins, selftest, session, vault, verify
from .home import Home, Refused
from .manifest import Manifest, SchemaError
from .plugins import GENERATIVE, PluginError

FAILURES = (SchemaError, PluginError, Refused, session.Refused, vault.VaultError)


def default_home() -> Path:
    if "CRYPTID_HOME" in os.environ:
        return Path(os.environ["CRYPTID_HOME"])

    state = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"

    return Path(state) / "cryptid"


def parser() -> argparse.ArgumentParser:
    cryptid = argparse.ArgumentParser(prog="cryptid")
    cryptid.add_argument(
        "--version", action="version", version=f"cryptid {__version__}"
    )
    cryptid.add_argument(
        "--home", type=Path, default=None, help="the app home directory to operate on"
    )

    commands = cryptid.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("plan", "report what would be done, without doing it"),
        ("apply", "do it"),
        ("verify", "check declared artifacts against observed reality"),
        ("explain", "explain what an artifact is and how it got there"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("targets", nargs="+", metavar="TARGET")

        if name == "apply":
            command.add_argument(
                "--yes",
                action="store_true",
                help="do not ask before generative work",
            )

    commands.add_parser("selftest", help="exercise the pinned toolchain")

    container = commands.add_parser("vault", help="the vault's own lifecycle")
    container.add_argument("verb", choices=("init", "open", "close", "status", "rekey"))

    return cryptid


def open_vault(home: Home) -> vault.Vault:
    """The backend the schema names. Which one is a property of this deployment."""
    return vault.backend(Manifest.read(home).provider, home)


def run_vault(home: Home, verb: str) -> int:
    container = open_vault(home)

    match verb:
        case "status":
            print(container.status().describe())
        case "init":
            container.init(getpass.getpass("new vault passphrase: "))
            print(f"initialized {container.container}")
        case "open":
            container.open(getpass.getpass(f"passphrase for {container.container}: "))
            print(container.status().describe())
        case "close":
            container.close()
            print(container.status().describe())
        case "rekey":
            container.rekey(
                getpass.getpass("current passphrase: "),
                getpass.getpass("replacement passphrase: "),
            )
            print(f"rekeyed {container.container}")

    return 0


def report(answers: list[plugins.Answer], budget: session.Budget) -> None:
    """The derived/generative split, which is what plan output exists to surface."""
    for answer in answers:
        for action in answer.actions:
            mark = "!" if action.kind == GENERATIVE else "-"
            print(f"{mark} {answer.target.name}: {action.summary}")

    print(f"requires {budget.describe()}")


def run_plan(home: Home, targets: list[str]) -> int:
    manifest = Manifest.read(home)
    answers = [
        plugins.ask("plan", target, manifest, home)
        for target in manifest.resolve_all(targets)
    ]

    report(answers, session.Budget.of(answers))

    return 0


def run_apply(home: Home, targets: list[str], assume_yes: bool) -> int:
    manifest = Manifest.read(home)
    resolved = manifest.resolve_all(targets)

    # `plan` first, always: it is the verb that cannot mutate, and its answer is where the
    # interaction budget and the refusal that gates everything else come from.
    answers = [plugins.ask("plan", target, manifest, home) for target in resolved]
    budget = session.Budget.of(answers)

    report(answers, budget)

    if any(answer.is_generative for answer in answers) and not assume_yes:
        if input(
            "this creates material that cannot be recovered; proceed? [y/N] "
        ) not in (
            "y",
            "Y",
        ):
            print("nothing was applied", file=sys.stderr)
            return 1

    with session.Session(home, open_vault(home)) as interaction:
        interaction.prepare(budget)

        for answer in answers:
            applied = plugins.ask(
                "apply", answer.target, manifest, home, **interaction.secrets
            )
            for action in applied.actions:
                print(f"{answer.target.name}: {action.summary}")

    return 0


def run_verify(home: Home, targets: list[str]) -> int:
    """Cheap, touchless, and safe to run constantly. No session, because nothing prompts."""
    findings = verify.run(targets, Manifest.read(home), home)

    for finding in findings:
        print(finding.describe())

    return 1 if verify.failed(findings) else 0


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(sys.argv[1:] if argv is None else argv)
    home = Home(arguments.home or default_home())

    try:
        match arguments.command:
            case "selftest":
                return selftest.main()
            case "vault":
                return run_vault(home, arguments.verb)
            case "plan":
                return run_plan(home, arguments.targets)
            case "apply":
                return run_apply(home, arguments.targets, arguments.yes)
            case "verify":
                return run_verify(home, arguments.targets)
            case "explain":
                # The surface exists; 10-explain-and-recovery fills it in.
                print("explain is not built yet", file=sys.stderr)
                return 2
    except FAILURES as failure:
        print(f"cryptid: {failure}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
