"""What gets printed, against the real plugin and the real `sq`.

Two claims here are the segment's whole point, and neither survives being tested against a
fake. The first: the commands `explain` prints are the commands `apply` runs, which is only
demonstrable by running both and comparing the words. The second: `RECOVERY.md` names
ordinary tools and never cryptid, which is only demonstrable by generating one from real
material and reading what came out.

`explain` being touchless is pinned too. A question about what would happen that quietly
made it happen would be worse than no answer at all.
"""

import re
import unittest
from pathlib import Path

from cryptid import explain, generations, luks, manifest, plugin_pgp, recovery
from cryptid.age import AgeTarball
from test_plugin_pgp import GROUP_MEMBERS, TARGET, Plugin, group_schema, have_sq

# A generation directory, which is the one part of a printed path that cannot match between
# a plan and the apply that follows it: the name carries the second it was written in, and
# `apply` writes into the `.staging` name it renames from. That suffix is cryptid's
# atomic-commit mechanism rather than a step in the procedure, which is exactly why the
# printed sequence does not have it (plugin_pgp.mint.prospective).
GENERATION = re.compile(r"\d{8}T\d{6}@\d+(?:\.[a-z0-9_]+\.staging)?")

# What a recovery instruction is allowed to be. Not a lint — the point is that every command
# in the document is a tool with a manual page, reachable by its ordinary name, rather than
# anything that only means something inside cryptid.
ORDINARY = {
    "age",
    "bash",
    "cryptsetup",
    "gpg",
    "ls",
    "mkdir",
    "mount",
    "mv",
    "rm",
    "sh",
    "sq",
    "sudo",
    "tar",
    "umount",
}


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Explains(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.on_path()

    def explained(self, operation="apply"):
        return explain.explain(
            self.manifest.resolve(TARGET), operation, self.manifest, self.home
        )

    def printed(self, operation="apply"):
        return "\n".join(self.explained(operation))

    def test_it_prints_the_rule_its_inputs_and_its_outputs(self):
        printed = self.printed()

        self.assertIn("credentials pgp", printed)
        self.assertIn("algorithm=ed25519", printed)
        self.assertIn(str(self.home.schema), printed)
        self.assertIn(plugin_pgp.constants.KEY, printed)
        self.assertIn(plugin_pgp.constants.CERT, printed)

    def test_it_prints_the_literal_commands_with_real_paths_substituted_in(self):
        printed = self.printed()

        self.assertIn("sq --home", printed)
        self.assertIn("key generate", printed)
        self.assertIn("--cipher-suite cv25519", printed)
        self.assertIn("Alice Adams <alice@example.org>", printed)
        self.assertIn(str(self.home.private / "pgp" / "alice" / "primary"), printed)

    def test_an_applied_target_still_explains_how_to_produce_its_material(self):
        self.run_verb("apply")
        printed = self.printed()
        self.assertIn("key generate", printed)
        self.assertNotIn("nothing to do", printed)
        self.assertIn("independent of whether apply", printed)

    def test_asking_what_would_happen_does_not_make_it_happen(self):
        self.explained()

        self.assertIsNone(
            generations.current(self.home.artifact("secret", "pgp", TARGET))
        )
        self.assertIsNone(
            generations.current(self.home.artifact("public", "pgp", TARGET))
        )

    def test_an_operation_the_plugin_does_not_offer_is_refused(self):
        with self.assertRaises(explain.Unexplainable) as refusal:
            self.explained("rotate")

        self.assertIn("apply", str(refusal.exception))


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class PrintedIsRun(Plugin):
    """The printed sequence is the performed one, or the whole mechanism is decoration."""

    def setUp(self):
        super().setUp()
        self.open_vault()

    def normalize(self, argv: list[str]) -> list[str]:
        """Everything but the two words nobody could have predicted at plan time.

        The generation directory carries the second it was written in, and `apply`'s `sq`
        home is a temporary directory. Every other word has to match exactly.
        """
        homes = (self.printed_home, self.tool_home)

        return [
            GENERATION.sub(
                "GENERATION",
                word.replace(homes[0], "TOOLHOME").replace(homes[1], "TOOLHOME"),
            )
            for word in argv
        ]

    def minting(self, action: dict) -> list[list[str]]:
        return [
            command["argv"]
            for command in action["commands"]
            if command["argv"][0] == "sq"
            or "publish-openpgp-certificate" in command["argv"]
        ]

    def test_apply_runs_the_words_plan_printed(self):
        self.tool_home = ""
        planned = plugin_pgp.verbs.plan(self.request("plan"))
        printed = [
            argv for action in planned["actions"] for argv in self.minting(action)
        ]

        performed: list[list[str]] = []
        original = plugin_pgp.tool.run

        def record(argv):
            if argv[0] == "sq" and "inspect" not in argv:
                performed.append(argv)
                self.tool_home = argv[2]
            elif "publish-openpgp-certificate" in argv:
                performed.append(argv)
            return original(argv)

        with unittest.mock.patch.object(plugin_pgp.tool, "run", record):
            plugin_pgp.verbs.apply(self.request("apply"))

        self.assertEqual(len(printed), 3)
        self.printed_home = printed[0][2]
        for tool_home in (self.printed_home, self.tool_home):
            self.assertTrue(
                Path(tool_home).is_relative_to(self.home.private), tool_home
            )
        self.assertFalse(Path(self.tool_home).exists())
        self.assertEqual(
            [self.normalize(argv) for argv in printed],
            [self.normalize(argv) for argv in performed],
        )

    def test_what_it_prints_first_is_where_the_material_lands(self):
        self.tool_home = ""
        planned = plugin_pgp.verbs.plan(self.request("plan"))
        plugin_pgp.verbs.apply(self.request("apply"))

        secret = generations.current(self.home.artifact("secret", "pgp", TARGET))
        created = planned["actions"][0]["commands"][0]["argv"]

        self.assertEqual(created[:2], ["mkdir", "-p"])
        self.assertTrue(
            any(word.startswith(str(secret.path.parent)) for word in created), created
        )


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Runbook(Plugin):
    """`RECOVERY.md`, generated from a real minted key."""

    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")
        self.on_path()
        self.container = AgeTarball(self.home)

        # `open_vault` only fakes `private/` being present (test_plugin_pgp.Plugin), so
        # a real generation is hand-built here rather than through `init` -- recovery()
        # needs one to exist, and its exact bytes are not the point of this fixture.
        with generations.stage(self.home.vault_directory) as staging:
            (staging.path / self.container.filename).write_bytes(
                b"age-encryption-fixture"
            )

        self.document = recovery.render(self.manifest, self.home, self.container)

    def commands(self, text: str) -> list[str]:
        inside = False
        found = []

        for line in text.splitlines():
            if line.startswith("```"):
                inside = not inside
            elif inside and not line.startswith("#"):
                found.append(line)

        return found

    def test_it_says_how_to_open_the_container(self):
        self.assertIn(str(self.container.container), self.document)
        self.assertIn("age --decrypt", self.document)

    def test_it_names_the_material_that_actually_exists(self):
        secret = generations.current(self.home.artifact("secret", "pgp", TARGET))
        public = generations.current(self.home.artifact("public", "pgp", TARGET))

        self.assertIn(str(secret.path / plugin_pgp.constants.KEY), self.document)
        self.assertIn(str(public.path / plugin_pgp.constants.CERT), self.document)

    def test_every_instruction_is_an_ordinary_tool(self):
        plan = self.container.recovery()
        steps = [
            *plan.opening,
            *recovery.steps(self.manifest, self.home),
            *plan.closing,
        ]
        for step in steps:
            for command in step.commands:
                self.assertIn(command.argv[0], ORDINARY, command.argv)

    def test_it_never_tells_anyone_to_run_cryptid(self):
        # A recovery document that assumes the thing it is
        # recovering from is not a recovery document.
        for verb in ("plan", "apply", "verify", "explain", "vault"):
            self.assertNotIn(f"cryptid {verb}", self.document)

        for command in self.commands(self.document):
            self.assertNotIn("cryptid", command.split()[0])

    def test_a_luks_deployment_says_what_a_luks_deployment_needs(self):
        # The backend is what knows how its own container opens, so a document generated
        # for one says nothing the other's would.
        document = recovery.render(self.manifest, self.home, luks.Luks(self.home))

        self.assertIn("cryptsetup open", document)
        self.assertNotIn("age --decrypt", document)


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class EmptyRunbook(Plugin):
    """A declared name with nothing behind it yet, which is what `vault init` generates."""

    def test_it_says_nothing_is_there_rather_than_inventing_a_path(self):
        self.on_path()
        document = recovery.render(self.manifest, self.home, AgeTarball(self.home))

        self.assertIn(TARGET, document)
        self.assertIn("never been created", document)
        self.assertNotIn(plugin_pgp.constants.KEY, document)


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class GroupRunbook(Plugin):
    """`RECOVERY.md` walks `manifest.declared()`, which now includes groups."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

        self.run_verb("apply", "signers")
        self.on_path()
        self.document = recovery.render(self.manifest, self.home, AgeTarball(self.home))

    def test_it_describes_the_materialized_group(self):
        self.assertIn("signers.asc", self.document)

    def test_it_never_tells_anyone_to_run_cryptid(self):
        for verb in ("plan", "apply", "verify", "explain", "vault"):
            self.assertNotIn(f"cryptid {verb}", self.document)


if __name__ == "__main__":
    unittest.main()
