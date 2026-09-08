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
import json
import os
import sys
from pathlib import Path

from . import (
    __version__,
    cascade,
    conformance,
    endangered,
    explain,
    ordering,
    path,
    plugins,
    proof,
    recovery,
    selftest,
    session,
    vault,
    verify,
)
from .home import Home, Refused
from .manifest import Manifest, SchemaError, Target
from .plugins import GENERATIVE, PluginError

FAILURES = (
    SchemaError,
    PluginError,
    Refused,
    session.Refused,
    vault.VaultError,
    explain.Unexplainable,
)


# What `explain` explains when nobody says. The operation that brings a credential into
# existence is the one an operator is asking about when they have not thought about which.
DEFAULT_OPERATION = "apply"

# The verbs after which `RECOVERY.md` is rewritten. `close` is deliberately not among them:
# it changes no declaration and no material, and regenerating with the vault shut would
# replace exact paths to the secret half with the directory they sit in — a strictly worse
# document, written at the moment the operator is least able to fix it.
REGENERATES = ("init", "open", "rekey")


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
        ("proof", "ask whether a target's joint operation actually works"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("targets", nargs="+", metavar="TARGET")

        if name == "apply":
            command.add_argument(
                "--yes",
                action="store_true",
                help="do not ask before generative work",
            )

        if name == "plan":
            command.add_argument(
                "--print-commands",
                action="store_true",
                help="print the literal commands the plan would run",
            )

        if name == "verify":
            # `store_const` rather than two `store_true` flags on the same dest: the
            # third state, "neither given", has to survive to `run_verify` as `None` so
            # it can fall back to `settings.warnings-as-errors` rather than silently
            # picking one direction (ADR-0036/ADR-0073).
            werror = command.add_mutually_exclusive_group()
            werror.add_argument(
                "--werror",
                dest="werror",
                action="store_const",
                const=True,
                default=None,
                help="promote warning-level findings to a failing exit status, for "
                "this invocation only",
            )
            werror.add_argument(
                "--no-werror",
                dest="werror",
                action="store_const",
                const=False,
                help="never promote warning-level findings, for this invocation only",
            )

    # One target and one operation, because the answer is prose about a rule rather than a
    # list of work: explaining several at once would bury the thing that was asked about.
    told = commands.add_parser(
        "explain", help="print a rule, its inputs and outputs, and the commands it runs"
    )
    told.add_argument("target", metavar="TARGET")
    told.add_argument(
        "operation", metavar="OPERATION", nargs="?", default=DEFAULT_OPERATION
    )

    # One target, like `explain` -- but this asks about an artifact instance and its
    # generation, called from scripts, and its plain output is a stability commitment
    # rather than prose for a human (ADR-0079).
    located = commands.add_parser(
        "path", help="print where a declared target's current generation lives"
    )
    located.add_argument("target", metavar="TARGET")
    generation = located.add_mutually_exclusive_group()
    generation.add_argument(
        "--generation",
        metavar="NAME",
        help="a generation by name, instead of the newest",
    )
    generation.add_argument(
        "--generations",
        action="store_true",
        help="list every generation's name, newest first, instead of resolving one",
    )
    located.add_argument(
        "--json",
        action="store_true",
        help="the path alongside its generation, class, and type, as one JSON object",
    )

    commands.add_parser("selftest", help="exercise the pinned toolchain")

    conforms = commands.add_parser(
        "conformance", help="assert a plugin executable answers the contract's shape"
    )
    conforms.add_argument(
        "fixture", metavar="FIXTURE", type=Path, help="a target/schema fixture, as JSON"
    )

    container = commands.add_parser("vault", help="the vault's own lifecycle")
    container.add_argument(
        "verb", choices=("init", "open", "close", "status", "rekey", "adopt")
    )
    container.add_argument(
        "--yes",
        action="store_true",
        help="do not ask before adopting the open private tree",
    )

    return cryptid


def open_vault(home: Home) -> vault.Vault:
    """The backend the schema names. Which one is a property of this deployment."""
    manifest = Manifest.read(home)
    return vault.backend(manifest.provider, home, retain=manifest.retain)


def refresh(home: Home, container: vault.Vault) -> None:
    """Rewrite `RECOVERY.md`, because something that it describes has just changed.

    A failure here is reported and does not fail the operation. The material was written;
    saying so and leaving the operator with a stale runbook beats claiming an apply failed
    after it succeeded, and the staleness is the risk ADR-0004 already accepts.
    """
    try:
        recovery.write(Manifest.read(home), home, container)
    except (*FAILURES, OSError) as failure:
        print(
            f"cryptid: {home.recovery} was not regenerated: {failure}", file=sys.stderr
        )


def run_vault(home: Home, verb: str, assume_yes: bool = False) -> int:
    container = open_vault(home)
    match verb:
        case "status":
            if home.vault_is_open:
                vault.validate_lineage(home, container)
            print(container.status().describe())
        case "init":
            container.init(
                vault.vault_passphrase(getpass.getpass, "new vault passphrase: ")
            )
            print(f"initialized {container.container}")
        case "open":
            vault.with_vault_passphrase(
                container.open,
                getpass.getpass,
                f"passphrase for {container.filename}: ",
            )
            vault.record_lineage(home, container)
            print(container.status().describe())
        case "close":
            if home.vault_is_open:
                vault.validate_lineage(home, container)
            container.close()
            print(container.status().describe())
        case "rekey":
            replacement = getpass.getpass("replacement passphrase: ")
            vault.with_vault_passphrase(
                lambda current: container.rekey(current, replacement),
                getpass.getpass,
                "current passphrase: ",
            )
            print(f"rekeyed {container.container}")
        case "adopt":
            if not home.vault_is_open:
                raise vault.VaultError(
                    "cannot adopt a private tree while the vault is closed"
                )
            if not assume_yes and input(
                "this makes the open private tree authoritative, overriding any lineage "
                "it currently claims; proceed? [y/N] "
            ) not in ("y", "Y"):
                print("nothing was adopted", file=sys.stderr)
                return 1
            vault.record_lineage(home, container)
            print(f"adopted {home.private}")

    if verb in REGENERATES:
        refresh(home, container)

    return 0


def endangerment(
    answers: list[plugins.Answer], manifest: Manifest, home: Home
) -> dict[str, tuple[str, ...]]:
    """Per destructive target, the credentials that reset would take with it.

    Only destructive answers are joined: the enumeration costs a `describe` call per
    credential type on the token, and nothing else in a plan has a blast radius to name.
    """
    return {
        answer.target.name: endangered.by(answer.target, manifest, home)
        for answer in answers
        if answer.is_destructive
    }


def report(
    answers: list[plugins.Answer],
    budget: session.Budget,
    manifest: Manifest,
    home: Home,
    commands: bool = False,
) -> None:
    """The derived/generative split, which is what plan output exists to surface, plus the
    destructive/not one layered over it — a reset is both, so it gets its own mark rather
    than a third value of `kind`."""
    threatened = endangerment(answers, manifest, home)

    for answer in answers:
        for action in answer.actions:
            mark = "!" if action.kind == GENERATIVE else "-"
            mark = mark * 2 if action.destructive else mark
            print(f"{mark} {answer.target.name}: {action.summary}")

            if action.destructive:
                for name in threatened.get(answer.target.name, ()):
                    print(f"    endangers {name}")

            if not commands:
                continue

            for command in action.commands:
                if command.summary:
                    print(f"    # {command.summary}")
                print(f"    {command.render()}")

    print(f"requires {budget.describe()}")

    if not home.vault_is_open:
        # Said once, in core's voice: the vault is shut for every target in the run or for
        # none of them, and a plan computed without it may overstate the work — never
        # understate it (docs/plugins.md, "What `plan` may say").
        print(
            "planned with the vault closed; what apply does depends on what it finds "
            "once the vault opens"
        )


def planned(
    targets: tuple[Target, ...], manifest: Manifest, home: Home
) -> list[plugins.Answer]:
    """Ask and validate every non-mutating plan answer before proceeding."""
    answers: list[plugins.Answer] = []
    promised: set[str] = set()
    for target in targets:
        answer = plugins.ask(
            "plan", target, manifest, home, promised=tuple(sorted(promised))
        )
        answers.append(answer)
        if answer.actions:
            promised.add(target.name)
            if target.kind == "landings":
                promised.add(target.attributes["credential"])
    for answer in answers:
        plugins.precheck("plan", answer, answer.target.plugin, home)
    return answers


def run_plan(home: Home, targets: list[str], print_commands: bool = False) -> int:
    manifest = Manifest.read(home)
    start = manifest.resolve_all(targets)
    resolved = cascade.scheduled(
        ordering.by_applet(cascade.downstream(start, manifest), home), manifest
    )
    print_cascade(start, resolved)

    answers = planned(resolved, manifest, home)

    report(answers, session.Budget.of(answers), manifest, home, print_commands)

    return 0


def print_scope(manifest: Manifest, targets: list[str]) -> None:
    """An identity's fan-out, printed before anything else runs.

    `plan`'s report already names every target it acted on, but a target with no actions
    prints nothing there, and reading the expansion off `plan`'s output was never the
    point: the operator should see what `apply alice` means before `plan` even runs, not
    infer it after the fact (ADR-0039).
    """
    for name in targets:
        expanded = manifest.expand(name)

        if expanded != (name,):
            print(f"{name} -> {', '.join(expanded)}")


def print_cascade(start: tuple[Target, ...], resolved: tuple[Target, ...]) -> None:
    """The downstream closure's addition, printed before anything runs (ADR-0045).

    Compared against `start` — the already-expanded targets — rather than the operator's
    raw typed names, so an identity's own fan-out is never mistaken for a cascade.
    """
    named = {target.name for target in start}
    added = [target.name for target in resolved if target.name not in named]

    if added:
        print(f"cascade -> {', '.join(added)}")


def consequence(answers: list[plugins.Answer], manifest: Manifest, home: Home) -> str:
    """The sentence the operator is actually answering.

    The endangered names belong in the question, not only in the report scrolled above it:
    a wipe that costs three named credentials is a different proposition from one that
    costs nothing, and the report is where an operator looks *after* deciding.
    """
    threatened = sorted(
        {
            name
            for names in endangerment(answers, manifest, home).values()
            for name in names
        }
    )

    if threatened:
        return (
            "this destroys "
            + ", ".join(threatened)
            + ", and creates material that cannot be recovered"
        )

    if any(answer.is_destructive for answer in answers):
        return "this wipes an applet and creates material that cannot be recovered"

    return "this creates material that cannot be recovered"


def run_apply(home: Home, targets: list[str], assume_yes: bool) -> int:
    manifest = Manifest.read(home)
    print_scope(manifest, targets)
    start = manifest.resolve_all(targets)
    resolved = cascade.scheduled(
        ordering.by_applet(cascade.downstream(start, manifest), home), manifest
    )
    print_cascade(start, resolved)

    # `plan` first, always: it is the verb that cannot mutate, and its answer is where the
    # interaction budget and the refusal that gates everything else come from.
    answers = planned(resolved, manifest, home)
    budget = session.Budget.of(answers)

    applied_any = False
    report(answers, budget, manifest, home)

    if any(answer.is_generative for answer in answers) and not assume_yes:
        if input(f"{consequence(answers, manifest, home)}; proceed? [y/N] ") not in (
            "y",
            "Y",
        ):
            print("nothing was applied", file=sys.stderr)
            return 1

    container = open_vault(home)
    was_open = home.vault_is_open

    with session.Session(home, container, manifest) as interaction:
        interaction.prepare(budget)

        # `prepare` is what may have just opened the vault; either way, whatever
        # `private/` now holds has to be this vault generation's own, not a stale one
        # left over from before or a hand-edited tree. A fresh open has nothing to
        # disagree with yet, so it is recorded rather than checked (`vault open`'s own
        # CLI verb does the same, ADR-0028's symmetry).
        if home.vault_is_open:
            if was_open:
                vault.validate_lineage(home, container)
            else:
                vault.record_lineage(home, container)

        for answer in answers:
            try:
                applied = plugins.ask(
                    "apply",
                    answer.target,
                    manifest,
                    home,
                    # This target's own declared requirements, never the invocation's whole
                    # keyring: a `pgp` apply has no business seeing the PIN a device secret
                    # elsewhere in the same run resolved.
                    **interaction.for_target(answer.requires),
                )
            except BaseException:
                if applied_any:
                    refresh(home, container)
                raise
            applied_any = True
            for action in applied.actions:
                print(f"{answer.target.name}: {action.summary}")

        # Inside the session, while the vault is still open: that is what lets the runbook
        # name the secret material exactly rather than describe where to look for it.
        refresh(home, container)

    return 0


def run_explain(home: Home, target: str, operation: str) -> int:
    """A thing to read. Touchless, so asking what would happen never makes it happen."""
    manifest = Manifest.read(home)

    for line in explain.explain(manifest.resolve(target), operation, manifest, home):
        print(line)

    return 0


def run_path(
    home: Home,
    target: str,
    generation: str | None,
    generations: bool,
    as_json: bool,
) -> int:
    """Where one target's current generation lives. Touchless, like `explain`/`verify`.

    Plain output is one absolute path on stdout, newline-terminated, and nothing else
    (ADR-0079) -- a compatibility surface from the first script that reads it, so nothing
    else is printed alongside it here.
    """
    manifest = Manifest.read(home)

    if generations:
        _, _, found = path.generations_of(home, manifest, target)
        for entry in reversed(found):
            print(entry.name)
        return 0

    location = path.locate(home, manifest, target, generation)

    if as_json:
        print(json.dumps(location.as_dict()))
    else:
        print(location.file)

    return 0


def run_verify(home: Home, targets: list[str], werror: bool | None) -> int:
    """Cheap, touchless, and safe to run constantly. No session, because nothing prompts."""
    manifest = Manifest.read(home)
    findings = verify.run(targets, manifest, home)

    for finding in findings:
        print(finding.describe())

    warnings_as_errors = (
        manifest.settings["warnings-as-errors"] if werror is None else werror
    )

    return 1 if verify.failed(findings, warnings_as_errors) else 0


def run_proof(home: Home, targets: list[str]) -> int:
    """`plan` first for the budget, then a `Session` — never `--yes`, since nothing mutates.

    A member is proved before the group that names it (proof.walk), and `not-applicable`
    is not a failure: only a plugin that actually answered `failed` makes the exit non-zero.
    """
    manifest = Manifest.read(home)
    resolved = ordering.by_applet(proof.walk(targets, manifest), home)

    answers = [plugins.ask("plan", target, manifest, home) for target in resolved]
    budget = session.Budget.of(answers)

    container = open_vault(home)

    with session.Session(home, container, manifest) as interaction:
        interaction.prepare(budget)

        proved = [
            plugins.prove(
                answer.target,
                manifest,
                home,
                **interaction.for_target(answer.requires),
            )
            for answer in answers
        ]

    for result in proved:
        print(result.describe())

    return 1 if any(result.failed for result in proved) else 0


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(sys.argv[1:] if argv is None else argv)
    home = Home(arguments.home or default_home())

    try:
        match arguments.command:
            case "selftest":
                return selftest.main()
            case "conformance":
                return conformance.main([str(arguments.fixture)])
            case "vault":
                if arguments.verb == "status":
                    return run_vault(home, arguments.verb)
                with home.mutate():
                    return run_vault(home, arguments.verb, arguments.yes)
            case "plan":
                return run_plan(home, arguments.targets, arguments.print_commands)
            case "apply":
                with home.mutate():
                    return run_apply(home, arguments.targets, arguments.yes)
            case "verify":
                return run_verify(home, arguments.targets, arguments.werror)
            case "proof":
                return run_proof(home, arguments.targets)
            case "explain":
                return run_explain(home, arguments.target, arguments.operation)
            case "path":
                return run_path(
                    home,
                    arguments.target,
                    arguments.generation,
                    arguments.generations,
                    arguments.json,
                )
    except FAILURES as failure:
        print(f"cryptid: {failure}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
