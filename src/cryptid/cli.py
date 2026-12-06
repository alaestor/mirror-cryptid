"""The command surface, and the dispatch behind it."""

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
from .manual import Step
from .plugins import GENERATIVE, PluginError

FAILURES = (
    SchemaError,
    PluginError,
    Refused,
    selftest.Failed,
    session.Refused,
    vault.VaultError,
    explain.Unexplainable,
)


# Default operation for `explain` when none is named.
DEFAULT_OPERATION = "apply"

# Verbs that read every declared target when given no explicit target names.
WHOLE_SCHEMA = ("verify", "proof")

# The other vault verbs that rewrite `RECOVERY.md`. `close` needs a pre-close snapshot.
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
    cryptid.add_argument(
        "--schema",
        type=Path,
        metavar="FILE",
        help="schema file (default: home/schema/default.nix)",
    )

    commands = cryptid.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("plan", "report what would be done, without doing it"),
        ("apply", "do it"),
        ("verify", "check declared artifacts against observed reality"),
        ("proof", "test capabilities; may open the vault and require PINs or touches"),
    ):
        command = commands.add_parser(name, help=help_text)

        # Whole-schema observation or functional proof is meaningful without an
        # no destructive interpretation. `plan` and `apply` keep demanding names: for
        # `apply` that is the safety property, and `plan` is its rehearsal.
        command.add_argument(
            "targets",
            nargs="*" if name in WHOLE_SCHEMA else "+",
            metavar="TARGET",
        )

        if name in ("plan", "apply"):
            command.add_argument(
                "--cascade",
                action=argparse.BooleanOptionalAction,
                default=True,
                help="include downstream derived targets (default; pass --no-cascade to suppress)",
            )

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
            # `store_const` rather than two `store_true` flags on the same dest, keeping `None` as unset.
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

    # One target and one operation, because `explain` answers with prose about a single rule.
    told = commands.add_parser(
        "explain", help="print a rule, its inputs and outputs, and the commands it runs"
    )
    told.add_argument("target", metavar="TARGET")
    told.add_argument(
        "operation", metavar="OPERATION", nargs="?", default=DEFAULT_OPERATION
    )

    # One target, like `explain`, but `path` inspects a stored artifact instance and its generations.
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
    conforms.add_argument(
        "--tier",
        action="append",
        choices=(conformance.SIMULATED,),
        default=[],
        help="enable simulated hardware checks; only use inside the isolated harness",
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


def open_vault(home: Home, manifest: Manifest | None = None) -> vault.Vault:
    """The backend the schema names. Which one is a property of this deployment."""
    resolved = manifest if manifest is not None else Manifest.read(home)
    return vault.backend(resolved.provider, home, retain=resolved.retain)


def refresh(
    home: Home,
    container: vault.Vault,
    artifact_steps: list[Step] | None = None,
    *,
    keep_artifacts: bool = False,
    manifest: Manifest | None = None,
) -> None:
    """Rewrite `RECOVERY.md`, because something that it describes has just changed."""
    try:
        resolved = manifest if manifest is not None else Manifest.read(home)
        recovery.write(
            resolved,
            home,
            container,
            artifact_steps,
            keep_artifacts=keep_artifacts,
        )
    except (*FAILURES, OSError) as failure:
        print(
            f"cryptid: {home.recovery} was not regenerated: {failure}", file=sys.stderr
        )


def run_vault(home: Home, verb: str, assume_yes: bool = False) -> int:
    manifest = Manifest.read(home)
    container = open_vault(home, manifest)
    match verb:
        case "status":
            status = container.status()
            if status.is_open:
                vault.validate_lineage(home, container)
            print(status.describe())
        case "init":
            container.init(
                vault.vault_passphrase(
                    getpass.getpass, "new vault passphrase: ", confirm=True
                )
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
            artifact_steps = None
            before = container.status()
            if before.is_open:
                vault.validate_lineage(home, container)
                try:
                    artifact_steps = recovery.steps(manifest, home)
                except (*FAILURES, OSError) as failure:
                    print(
                        f"cryptid: artifact recovery instructions could not be refreshed: {failure}",
                        file=sys.stderr,
                    )
            container.close()
            after = container.status()
            if artifact_steps is not None or before.container != after.container:
                refresh(
                    home,
                    container,
                    artifact_steps,
                    keep_artifacts=artifact_steps is None,
                    manifest=manifest,
                )
            print(after.describe())
        case "rekey":
            replacement = vault.prompt_passphrase(
                getpass.getpass, "replacement passphrase: ", confirm=True
            )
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
            if not assume_yes and not confirmed(
                "this makes the open private tree authoritative, overriding any lineage "
                "it currently claims"
            ):
                print("nothing was adopted", file=sys.stderr)
                return 1
            vault.record_lineage(home, container)
            print(f"adopted {home.private}")

    if verb in REGENERATES:
        refresh(home, container, manifest=manifest)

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
    *,
    threatened: dict[str, tuple[str, ...]] | None = None,
) -> None:
    """The derived/generative split, which is what plan output exists to surface, plus the
    destructive/not one layered over it — a reset is both, so it gets its own mark rather
    than a third value of `kind`."""
    if threatened is None:
        threatened = endangerment(answers, manifest, home)

    for answer in answers:
        if answer.deferred:
            print(f"DEFER {answer.target.name}: {answer.deferred}")
        for action in answer.actions:
            mark = "CREATE" if action.kind == GENERATIVE else "DERIVE"
            mark = "MUTATE" if action.destructive else mark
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
        # Said once, in core's voice: the vault is shut for the whole invocation, not per target.
        print(
            "planned with the vault closed; open it before applying vault-dependent changes"
        )


def planned(
    targets: tuple[Target, ...], manifest: Manifest, home: Home
) -> list[plugins.Answer]:
    """Ask and validate every non-mutating plan answer before proceeding."""
    answers: list[plugins.Answer] = []
    promised: set[str] = set()
    prior_destructive: set[str] = set()
    deferred: set[str] = set()
    for target in targets:
        waiting = (
            cascade.dependencies(target, manifest, home) & deferred
            if target.kind == "outputs" and target.attributes.get("derived")
            else set()
        )
        if waiting:
            answer = plugins.Answer(
                target, (), (), deferred="waiting for " + ", ".join(sorted(waiting))
            )
        else:
            answer = plugins.ask(
                "plan",
                target,
                manifest,
                home,
                promised=tuple(sorted(promised)),
                prior_destructive=tuple(sorted(prior_destructive)),
            )
        answers.append(answer)
        if answer.deferred:
            deferred.add(target.name)
        if answer.is_destructive:
            prior_destructive.add(target.name)
        if answer.actions:
            promised.add(target.name)
            promised.update(cascade.produced(target, manifest))
    for answer in answers:
        plugins.precheck("plan", answer, answer.target.plugin, home)
    return answers


def select_targets(
    targets: list[str],
    manifest: Manifest,
    home: Home,
    *,
    include_cascade: bool = True,
) -> tuple[tuple[Target, ...], tuple[Target, ...]]:
    """Resolve explicit targets, optionally widening to downstream derived artifacts."""
    start = manifest.resolve_all(targets)
    selected = cascade.downstream(start, manifest, home) if include_cascade else start
    return start, cascade.scheduled(selected, manifest, home)


def run_plan(
    home: Home,
    targets: list[str],
    print_commands: bool = False,
    *,
    include_cascade: bool = True,
) -> int:
    manifest = Manifest.read(home)
    start, resolved = select_targets(
        targets, manifest, home, include_cascade=include_cascade
    )
    print_cascade(start, resolved)

    answers = planned(resolved, manifest, home)

    report(answers, session.Budget.of(answers), manifest, home, print_commands)

    return 0


def print_scope(manifest: Manifest, targets: list[str]) -> None:
    """An identity's fan-out, printed before anything else runs."""
    for name in targets:
        expanded = manifest.expand(name)

        if expanded != (name,):
            print(f"{name} -> {', '.join(expanded)}")


def print_cascade(start: tuple[Target, ...], resolved: tuple[Target, ...]) -> None:
    """The downstream closure's addition, printed before anything runs."""
    named = {target.name for target in start}
    added = [target.name for target in resolved if target.name not in named]

    if added:
        print(f"cascade -> {', '.join(added)}")


def consequence(
    answers: list[plugins.Answer],
    manifest: Manifest,
    home: Home,
    *,
    threatened: dict[str, tuple[str, ...]] | None = None,
) -> str:
    """The sentence the operator is actually answering.

    The endangered names belong in the question, not only in the report scrolled above it:
    a wipe that costs three named credentials is a different proposition from one that
    costs nothing, and the report is where an operator looks *after* deciding.
    """
    endangered_map = (
        threatened if threatened is not None else endangerment(answers, manifest, home)
    )
    threatened_names = sorted(
        {name for names in endangered_map.values() for name in names}
    )

    operations = [
        f"{answer.target.name}: {action.summary}"
        for answer in answers
        for action in answer.actions
        if action.kind == GENERATIVE or action.destructive
    ]
    if threatened_names:
        operations.append("this destroys " + ", ".join(threatened_names))
    return "confirm these operations:\n  " + "\n  ".join(operations)


def confirmed(question: str) -> bool:
    try:
        return input(f"{question}; proceed? [y/N] ") in ("y", "Y")
    except EOFError:
        return False


def announce(verb: str, target: Target, home: Home) -> None:
    """Public context only; native stderr can contain secrets and stays captured."""
    scoped = ordering.key(target, home)
    context = "local files"
    if scoped:
        device, applet = scoped
        context = f"device {device}, serial {target.attributes.get('serial') or 'undeclared'}, applet {applet}"
        if applet == "fido2":
            context += "; use the FIDO PIN, not the PIV PIN; a wrong PIN spends retries; cancel rather than guess"
            if verb == "apply":
                context += "; enrollment and its separate signing proof can each require PIN and touch"
        elif applet == "piv":
            context += "; use PIV authentication, not the FIDO PIN"
    print(f"{verb} {target.name}: starting ({context})", file=sys.stderr, flush=True)


def stopped(completed: list[str], uncertain: str, pending: list[str]) -> None:
    """Never infer hardware rollback from a failed subprocess or absent generation."""
    for label, names in (
        ("completed", completed),
        ("uncertain", [uncertain]),
        ("not attempted", pending),
    ):
        print(f"{label}: {', '.join(names) or '(none)'}", file=sys.stderr, flush=True)
    print(
        "Stop: do not restart the whole schema. Inspect the uncertain target's saved candidates, "
        "pending handles, and native state before any authentication or retry. "
        "Use explicit target names for subsequent apply operations; completed targets may rotate if reapplied.",
        file=sys.stderr,
        flush=True,
    )


def run_apply(
    home: Home,
    targets: list[str],
    assume_yes: bool,
    *,
    include_cascade: bool = True,
) -> int:
    manifest = Manifest.read(home)
    container = open_vault(home, manifest)
    if home.vault_is_open:
        if not container.status().is_open:
            raise vault.VaultError(
                "private/ exists without an open vault; inspect it before applying"
            )
        vault.validate_lineage(home, container)
    print_scope(manifest, targets)
    start, resolved = select_targets(
        targets, manifest, home, include_cascade=include_cascade
    )
    print_cascade(start, resolved)

    # `plan` first, always: it cannot mutate, and its answer establishes requirements.
    answers = planned(resolved, manifest, home)
    named = {target.name for target in start}
    for answer in answers:
        if (
            answer.deferred
            and answer.target.kind == "outputs"
            and answer.target.name in named
        ):
            raise Refused(f"{answer.target.name}: {answer.deferred}")
        if not answer.deferred:
            plugins.precheck("apply", answer, answer.target.plugin, home)
    budget = session.Budget.of(answers)
    interaction = session.Session(
        home, container, manifest, interactive=sys.stdin.isatty()
    )
    interaction.require_open(budget)

    completed: list[str] = []
    threatened = endangerment(answers, manifest, home)
    report(answers, budget, manifest, home, threatened=threatened)
    answers = [answer for answer in answers if not answer.deferred]

    interaction.preflight(budget)

    consequential = any(
        answer.is_generative or answer.is_destructive for answer in answers
    )
    if consequential:
        selftest.require_pass()

    if (
        consequential
        and not assume_yes
        and not confirmed(consequence(answers, manifest, home, threatened=threatened))
    ):
        print("nothing was applied", file=sys.stderr)
        return 1

    with interaction:
        try:
            interaction.prepare(budget, unlock_vault=False)
        except BaseException:
            print(
                f"preparation stopped; no targets attempted; vault is {'open' if home.vault_is_open else 'closed'}",
                file=sys.stderr,
            )
            raise

        completed_destructive: set[str] = set()
        for index, answer in enumerate(answers):
            announce("apply", answer.target, home)
            try:
                applied = plugins.ask(
                    "apply",
                    answer.target,
                    manifest,
                    home,
                    prior_destructive=tuple(sorted(completed_destructive)),
                    # Deliver only this target's own declared requirements.
                    **interaction.for_target(answer.requires),
                )
                interaction.confirmed(answer.target)
            except BaseException:
                stopped(
                    completed,
                    answer.target.name,
                    [entry.target.name for entry in answers[index + 1 :]],
                )
                try:
                    refresh(home, container, manifest=manifest)
                except Exception as error:
                    print(
                        f"recovery refresh also failed: {error}; original failure follows",
                        file=sys.stderr,
                    )
                raise
            completed.append(answer.target.name)
            if applied.is_destructive:
                completed_destructive.add(answer.target.name)
            for action in applied.actions:
                print(f"{answer.target.name}: {action.summary}", flush=True)

        # Refresh inside the session while the vault is still open.
        refresh(home, container, manifest=manifest)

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
    """Where one target's current generation lives. Touchless, like `explain`/`verify`."""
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


def whole_schema(manifest: Manifest, targets: list[str]) -> list[str]:
    """The targets named, or every name declared when none were."""
    return targets or [target.name for target in manifest.declared()]


def run_verify(home: Home, targets: list[str], werror: bool | None) -> int:
    """Cheap, touchless, and safe to run constantly. No session, because nothing prompts."""
    manifest = Manifest.read(home)
    findings = verify.run(whole_schema(manifest, targets), manifest, home)

    for finding in findings:
        print(finding.describe())

    counts = {level: sum(f.level == level for f in findings) for level in verify.Level}
    print(
        f"observation: {counts[verify.Level.PROBLEM]} problems, {counts[verify.Level.WARNING]} warnings; no functional challenges performed"
    )

    warnings_as_errors = (
        manifest.settings["warnings-as-errors"] if werror is None else werror
    )

    return 1 if verify.failed(findings, warnings_as_errors) else 0


def run_proof(home: Home, targets: list[str]) -> int:
    """Nonprovisioning proof may open the vault and spend authentication attempts.

    A member is proved before the group that names it (proof.walk), and `not-applicable`
    is not a failure: only a plugin that actually answered `failed` makes the exit non-zero.
    """
    manifest = Manifest.read(home)
    resolved = ordering.by_applet(
        proof.walk(whole_schema(manifest, targets), manifest), manifest, home
    )

    answers = [plugins.ask("proof-plan", target, manifest, home) for target in resolved]
    for answer in answers:
        plugins.precheck("proof-plan", answer, answer.target.plugin, home)
        if answer.actions or any(r.kind == session.NEW_PIN for r in answer.requires):
            raise plugins.PluginError(
                f"{answer.target.plugin} proof-plan for '{answer.target.name}' "
                "must not plan actions or replacement PINs"
            )
    budget = session.Budget.of(answers)

    container = open_vault(home, manifest)
    was_open = home.vault_is_open

    with session.Session(
        home, container, manifest, interactive=sys.stdin.isatty(), allow_producers=False
    ) as interaction:
        interaction.prepare(budget)
        vault.reconcile_open(home, container, was_open)

        proved = []
        for index, answer in enumerate(answers):
            announce("proof", answer.target, home)
            try:
                result = plugins.prove(
                    answer.target,
                    manifest,
                    home,
                    **interaction.for_target(answer.requires),
                )
            except BaseException:
                counts = {
                    kind: sum(result.result == kind for result in proved)
                    for kind in ("proved", "failed", "not-applicable")
                }
                print(
                    f"functional proof interrupted: {counts['proved']} proved, {counts['failed']} failed, {counts['not-applicable']} not applicable; uncertain: {answer.target.name}; {len(answers) - index - 1} not attempted",
                    flush=True,
                )
                raise
            proved.append(result)
            print(result.describe(), flush=True)

    counts = {
        kind: sum(result.result == kind for result in proved)
        for kind in ("proved", "failed", "not-applicable")
    }
    print(
        f"functional proof: {counts['proved']} proved, {counts['failed']} failed, {counts['not-applicable']} not applicable; observation warnings remain separate"
    )
    return 1 if any(result.failed for result in proved) else 0


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(sys.argv[1:] if argv is None else argv)
    schema = os.environ.get("CRYPTID_SCHEMA")
    home = Home(
        arguments.home or default_home(),
        schema_path=arguments.schema or (Path(schema) if schema else None),
    )

    try:
        match arguments.command:
            case "selftest":
                return selftest.main()
            case "conformance":
                return conformance.run_fixture(arguments.fixture, tiers=arguments.tier)
            case "vault":
                if arguments.verb == "status":
                    return run_vault(home, arguments.verb)
                if (
                    arguments.verb == "init"
                    and not home.root.exists()
                    and not home.root.is_symlink()
                ):
                    home.root.mkdir(mode=0o700, parents=True, exist_ok=True)
                    print(
                        f"created cryptid home at {home.root}",
                        file=sys.stderr,
                    )
                with home.mutate():
                    return run_vault(home, arguments.verb, arguments.yes)
            case "plan":
                return run_plan(
                    home,
                    arguments.targets,
                    arguments.print_commands,
                    include_cascade=arguments.cascade,
                )
            case "apply":
                with home.mutate():
                    return run_apply(
                        home,
                        arguments.targets,
                        arguments.yes,
                        include_cascade=arguments.cascade,
                    )
            case "verify":
                return run_verify(home, arguments.targets, arguments.werror)
            case "proof":
                with home.mutate():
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
