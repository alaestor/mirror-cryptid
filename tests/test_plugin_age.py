"""The age plugin, driven against the real `age`/`age-keygen`.

Nothing here is faked, for the same reason `test_plugin_pgp.py` fakes nothing: `age` and
`age-keygen` are on `$PATH` in `checks.unit`, minting an offline keypair needs no privilege
and no hardware, and the whole point of this plugin is what the tool actually produces.

This file deliberately does not import from or subclass `test_plugin_pgp.py`. The two
plugins' tests look alike on purpose — the duplication is the evidence
`plan/05-age-and-joint-operations/04-the-age-plugin.md` and `docs/plugins.md`'s YAGNI
warning argue from, not something to collapse behind a shared helper before a third plugin
earns one.

The manifest under test is the real one where the check provides it, following
`test_plugin_pgp.py`'s own pattern: `checks.unit` evaluates `tests/schema/valid/full.nix`
and hands the result over, since Nix cannot run inside a build sandbox. The fallback keeps
this file runnable outside that check and is the same shape by construction.
"""

import copy
import json
import os
import shlex
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cryptid
from cryptid import generations, manifest, plugin_age, plugins
from cryptid.home import Home
from cryptid.plugin_age import tool
from cryptid.plugin_age.errors import Refused

TARGET = "alice/laptop-age"

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "identities": {
        "alice": {"meta": {"description": ""}},
    },
    "credentials": {
        TARGET: {
            "type": "age",
            "class": "secret",
            "purpose": "encryption",
            "exposure": "offline",
            "identity": "alice",
            "rotationCadence": "1y",
            "device": None,
            "host": None,
            "recovery": None,
            "config": {
                "algorithm": "x25519",
            },
        }
    },
}


def evaluated() -> dict:
    provided = os.environ.get("CRYPTID_TEST_MANIFEST")

    if provided:
        return json.loads(Path(provided).read_text())

    # A copy, because the scope tests edit the credential they are handed and a shared
    # fallback would leak those edits into every test that ran after them.
    return copy.deepcopy(FALLBACK)


def have_age() -> bool:
    return shutil.which("age") is not None and shutil.which("age-keygen") is not None


# A group test needs its own schema, offline throughout: unlike pgp's `signers`, age has
# no hardware-exposure member to route around, so this can stay simpler than `test_plugin_
# pgp.py`'s own `group_schema()`.
GROUP_MEMBERS = ("group/one", "group/two")


def credential() -> dict:
    return {
        "type": "age",
        "class": "secret",
        "purpose": "encryption",
        "exposure": "offline",
        "identity": None,
        "rotationCadence": "1y",
        "device": None,
        "host": None,
        "recovery": None,
        "config": {"algorithm": "x25519"},
    }


def group_schema(*, gated: bool = False) -> dict:
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {name: credential() for name in GROUP_MEMBERS},
        "groups": {
            "recipients": {
                "materializedBy": "age",
                "members": [{"name": name} for name in GROUP_MEMBERS],
                "output": "recipients.txt",
                "class": "public",
                "recipe": "mutually-encryptable" if gated else None,
                "policy": {"max-exposure": None},
            }
        },
        "outputs": {},
    }


def install(root: Path) -> Path:
    """Put a real `cryptid-plugin-age` on `$PATH`, the way core expects to find one.

    Core finds a plugin by an ordinary `$PATH` lookup for `cryptid-plugin-<type>`. Nothing
    installs that name during a unit run, so any test driving core rather than the verb
    functions directly needs one. The shim is not the interesting part; that core spawns a
    real process and reads a real pipe is.
    """
    binaries = root / "bin"
    binaries.mkdir(exist_ok=True)
    executable = binaries / "cryptid-plugin-age"
    # `src`, found off `cryptid` itself rather than off `plugin_age`: a plugin may be one
    # file or a package (`plugin_age/__init__.py`), one directory apart from `src` either
    # way, and only `cryptid`'s own nesting is fixed.
    src = Path(cryptid.__file__).parent.parent
    # The interpreter by path, not by `env`: a build sandbox has no /usr/bin/env.
    executable.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(src)!r})\n"
        "from cryptid.plugin_age import main\n"
        "raise SystemExit(main())\n"
    )
    executable.chmod(executable.stat().st_mode | stat.S_IEXEC)

    return binaries


class Plugin(unittest.TestCase):
    """An app home with an open vault, and requests shaped exactly as core sends them."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.schema = evaluated()
        self.manifest = manifest.Manifest(self.schema)

    def open_vault(self) -> None:
        """`private/` existing is what "the vault is open" means (home.py)."""
        self.home.private.mkdir(exist_ok=True)

    def on_path(self) -> None:
        """For tests that drive core, which spawns the plugin rather than importing it."""
        binaries = install(self.root)
        patcher = patch.dict(os.environ, {"PATH": f"{binaries}:{os.environ['PATH']}"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def request(self, verb: str, name: str = TARGET) -> dict:
        """The real request, built by core's own serializer rather than by hand."""
        target = self.manifest.resolve(name)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        return json.loads(encoded)

    def run_verb(self, verb: str, name: str = TARGET) -> dict:
        return plugin_age.verbs.VERBS[verb](self.request(verb, name))

    def secret(self):
        return generations.current(self.home.artifact("secret", "age", TARGET))

    def public(self):
        return generations.current(self.home.artifact("public", "age", TARGET))


class Describe(Plugin):
    def test_reports_only_what_this_segment_implements(self):
        described = plugin_age.verbs.describe({})

        self.assertEqual(described["purposes"], ["encryption"])
        self.assertEqual(described["exposures"], ["offline"])
        self.assertIn("x25519", described["algorithms"])
        self.assertIn("mlkem768x25519", described["algorithms"])

    def test_offers_proof_like_every_plugin(self):
        # `proof` is mandatory (ADR-0043): declining is something age says in the answer,
        # not something core infers from a missing verb.
        self.assertIn("proof", plugin_age.verbs.describe({})["verbs"])
        self.assertIn("proof", plugin_age.verbs.VERBS)

    def test_names_the_files_it_owns(self):
        artifacts = plugin_age.verbs.describe({})["artifacts"]

        self.assertEqual(artifacts["secret"], ["identity.txt"])
        self.assertEqual(artifacts["public"], ["recipient.txt"])


class Plan(Plugin):
    def test_nothing_minted_is_generative_work(self):
        self.open_vault()
        planned = self.run_verb("plan")

        self.assertEqual(
            [action["kind"] for action in planned["actions"]], ["generative"]
        )
        self.assertEqual(planned["requires"], ["vault-unlocked"])

    def test_a_closed_vault_declines_to_guess_low(self):
        # It cannot see `private/`, so it reports the generative case and declares the
        # unlock. Guessing high costs a prompt; guessing low would cost a key.
        planned = self.run_verb("plan")

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "generative")
        # The caveat itself is core's line to say, once for the whole run.
        self.assertNotIn("vault is closed", planned["actions"][0]["summary"])

    def test_names_the_algorithm_it_would_mint(self):
        self.open_vault()
        summary = self.run_verb("plan")["actions"][0]["summary"]

        self.assertIn("x25519", summary)

    def test_mutates_nothing(self):
        self.open_vault()
        self.run_verb("plan")

        self.assertEqual(list(self.home.private.iterdir()), [])
        self.assertEqual(list(self.home.public.iterdir()), [])


class Scope(Plugin):
    """The credentials this segment refuses, loudly, rather than approximating.

    Constructed by hand-editing the resolved manifest dict rather than a fresh Nix eval:
    some of these (`algorithm` outside the enum) Nix itself would already refuse to
    construct, but the Python-level defensive check still needs direct exercise.
    """

    def refuses(self, **overrides) -> str:
        self.open_vault()
        credential = self.schema["credentials"][TARGET]

        # `algorithm` is this plugin's own, under `config`; everything else this helper is
        # asked to override lives on the credential's shared base.
        for key, value in overrides.items():
            if key == "algorithm":
                credential["config"][key] = value
            else:
                credential[key] = value

        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_age.errors.Refused) as refusal:
            self.run_verb("plan")

        return str(refusal.exception)

    def test_a_signing_credential(self):
        self.assertIn("encryption", self.refuses(purpose="signing"))

    def test_a_hardware_credential(self):
        # A card-resident age credential needs `age-plugin-yubikey` and is not built yet;
        # minting offline material for a credential declared never to have any would be
        # worse than refusing.
        message = self.refuses(exposure="hardware")

        self.assertIn("hardware", message)
        self.assertIn("age-plugin-yubikey", message)
        self.assertIn("plan/09-hardware-credentials", message)

    def test_a_host_resident_credential(self):
        self.assertIn("offline", self.refuses(exposure="host-resident"))

    def test_an_algorithm_it_cannot_mint(self):
        self.assertIn("x25519", self.refuses(algorithm="brainpoolp512"))


@unittest.skipUnless(have_age(), "age is not on PATH")
class Apply(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()

    def test_mints_a_keypair_on_both_sides_of_the_vault_boundary(self):
        applied = self.run_verb("apply")

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )
        self.assertTrue((self.secret().path / "identity.txt").is_file())
        self.assertTrue((self.public().path / "recipient.txt").is_file())

    def test_the_recipient_carries_no_secret_material(self):
        self.run_verb("apply")
        identity = (self.secret().path / "identity.txt").read_text()
        recipient = (self.public().path / "recipient.txt").read_text()

        self.assertNotEqual(identity, recipient)
        self.assertNotIn("AGE-SECRET-KEY", recipient)
        self.assertTrue(recipient.strip().startswith("age1"))

    def test_both_halves_share_a_write_timestamp(self):
        # They are one minting, so they read back as one even though they live in two
        # trees and carry independently assigned generation numbers.
        self.run_verb("apply")

        self.assertEqual(self.secret().written, self.public().written)

    def test_the_secret_key_never_lands_outside_the_vault(self):
        self.run_verb("apply")
        loose = [
            path
            for path in self.home.public.rglob("*")
            if path.is_file() and b"AGE-SECRET-KEY" in path.read_bytes()
        ]

        self.assertEqual(loose, [])

    def test_applying_twice_mints_nothing_new(self):
        self.run_verb("apply")
        first = self.secret().name

        again = self.run_verb("apply")

        self.assertEqual(again["actions"], [])
        self.assertEqual(self.secret().name, first)

    def test_planning_after_apply_has_nothing_to_do(self):
        self.run_verb("apply")

        self.assertEqual(self.run_verb("plan")["actions"], [])
        self.assertEqual(self.run_verb("plan")["requires"], [])

    def test_a_closed_vault_refuses(self):
        shutil.rmtree(self.home.private)

        with self.assertRaises(plugin_age.errors.Refused):
            self.run_verb("apply")

    def test_a_failing_selftest_refuses_before_minting(self):
        # ADR-0018's gate: generative work does not proceed on an unproven toolchain, and
        # refusing has to leave nothing behind.
        broken = plugin_age.scope.selftest.Result(
            "age.keygen", plugin_age.scope.selftest.Status.FAIL, "age-keygen exited 1"
        )

        with patch.object(
            plugin_age.scope.selftest, "run_checks", return_value=[broken]
        ):
            with self.assertRaises(plugin_age.errors.Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("selftest failed", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_a_failed_mint_leaves_no_staging_behind(self):
        with patch.object(
            plugin_age.tool, "run", side_effect=plugin_age.errors.Refused("broke")
        ):
            with self.assertRaises(plugin_age.errors.Refused):
                self.run_verb("apply")

        self.assertEqual(list(self.home.public.rglob("*.staging")), [])
        self.assertIsNone(self.secret())

    def test_a_proof_gated_apply_refuses_and_leaves_zero_trace(self):
        # ADR-0044: apply proof-gates its own commit. A failed round trip has to raise
        # before either half's staging directory commits, and the `generations.stage()`
        # context manager's own exception handling wipes the staging dir behind it — so a
        # failed proof leaves zero trace, not a half-minted generation.
        with patch.object(
            plugin_age.roundtrip,
            "round_trip",
            return_value=(False, "simulated failure"),
        ):
            with self.assertRaises(plugin_age.errors.Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("failed its own proof", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())
        self.assertEqual(list(self.home.private.rglob("*.staging")), [])
        self.assertEqual(list(self.home.public.rglob("*.staging")), [])
        self.assertEqual(list(self.home.private.rglob("*")), [])
        self.assertEqual(list(self.home.public.rglob("*")), [])


@unittest.skipUnless(have_age(), "age is not on PATH")
class Probe(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def test_reports_the_algorithm_off_the_recipient_prefix(self):
        observed = self.run_verb("probe")["observed"]

        self.assertEqual(observed["algorithm"], "x25519")
        self.assertTrue(observed["recipient"].startswith("age1"))

    def test_stays_touchless_with_the_vault_closed(self):
        # `verify` has to be cheap enough to run freely, so `probe` reads the public
        # recipient and never asks for an unlock.
        shutil.rmtree(self.home.private)
        observed = self.run_verb("probe")["observed"]

        self.assertIsNotNone(observed["recipient"])
        self.assertIsNotNone(observed["public"])
        self.assertEqual(self.run_verb("probe")["requires"], [])

    def test_distinguishes_an_unread_vault_from_a_missing_identity(self):
        # `None` is "the vault was shut and this verb declined to open it", which is a
        # different answer from "there is no identity" and must not be reported as one.
        self.assertTrue(self.run_verb("probe")["observed"]["identity"])

        shutil.rmtree(self.home.private)

        self.assertIsNone(self.run_verb("probe")["observed"]["identity"])

    def test_reports_reality_rather_than_the_record(self):
        # The record is a cache, never an authority: deleting the public generation makes
        # probe say so rather than repeating what was declared.
        shutil.rmtree(self.home.public / "age")
        observed = self.run_verb("probe")["observed"]

        self.assertIsNone(observed["public"])
        self.assertIsNone(observed["recipient"])

    def test_a_missing_identity_is_a_finding(self):
        # The recipient exists but `identity.txt` does not: whose judgment this is is this
        # plugin's own (ADR-0038), not something `verify` would otherwise let go unread.
        (self.secret().path / "identity.txt").unlink()

        findings = self.run_verb("probe")["findings"]

        self.assertTrue(
            any(
                finding["level"] == "problem" and "identity.txt" in finding["message"]
                for finding in findings
            ),
            findings,
        )

    def test_a_closed_vault_says_nothing_about_the_identity(self):
        # Not observing is not the same claim as observing an absence: with the vault
        # shut, this plugin has nothing to say about `identity.txt` either way.
        shutil.rmtree(self.home.private)

        findings = self.run_verb("probe")["findings"]

        self.assertFalse(
            any("identity.txt" in finding["message"] for finding in findings), findings
        )


@unittest.skipUnless(have_age(), "age is not on PATH")
class Judgment(Plugin):
    """`algorithm` is this plugin's own to judge (ADR-0038), so `probe` returns it as a
    `finding` rather than leaving `verify` to compare against `facts`.
    """

    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def levels(self, findings):
        return {finding["level"] for finding in findings}

    def messages(self, findings):
        return " | ".join(finding["message"] for finding in findings)

    def test_it_confirms_the_declared_algorithm_against_the_recipient(self):
        findings = self.run_verb("probe")["findings"]

        self.assertIn("algorithm is 'x25519'", self.messages(findings))
        self.assertIn("ok", self.levels(findings))

    def test_declared_versus_observed_algorithm_drift_is_a_problem(self):
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "mlkem768x25519"
        self.manifest = manifest.Manifest(self.schema)

        findings = self.run_verb("probe")["findings"]

        self.assertIn("problem", self.levels(findings))
        self.assertIn("will not heal it", self.messages(findings))

    def test_an_unrecognized_prefix_warns_rather_than_confirms(self):
        (self.public().path / "recipient.txt").write_text("not-a-real-prefix1abc\n")

        findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))
        self.assertIn("could not confirm", self.messages(findings))


@unittest.skipUnless(have_age(), "age is not on PATH")
class Export(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()

    def test_emits_the_public_recipient(self):
        self.run_verb("apply")
        exported = self.run_verb("export")

        self.assertEqual(exported["actions"][0]["kind"], "derived")
        self.assertTrue(exported["recipient"].strip().startswith("age1"))
        self.assertNotIn("AGE-SECRET-KEY", exported["recipient"])

    def test_refuses_when_there_is_nothing_to_export(self):
        with self.assertRaises(plugin_age.errors.Refused):
            self.run_verb("export")


class Proof(Plugin):
    def test_a_group_target_answers_failed_before_materialization(self):
        # `proof` is mandatory (ADR-0043) and a group's joint proof is applicable for
        # every group this plugin materializes, gated or not — "nothing to prove yet" is
        # an honest `failed`, not a declination.
        answered = plugin_age.verbs.proof(
            {
                "target": {
                    "kind": "groups",
                    "name": "whatever",
                    "attributes": {
                        "class": "public",
                        "output": "recipients.txt",
                        "members": [],
                    },
                },
                "home": {"root": str(self.root)},
            }
        )

        self.assertEqual(answered["result"], "failed")
        self.assertIn("has not been materialized", answered["reason"])

    def test_nothing_minted_is_failed_not_not_applicable(self):
        # Deliberately distinct from a group's `not-applicable`: this target kind is one
        # this plugin proves, and "nothing to prove yet" is an honest failure, not a
        # declination.
        self.open_vault()
        answered = self.run_verb("proof")

        self.assertEqual(answered["result"], "failed")
        self.assertIn("has not been minted", answered["reason"])


@unittest.skipUnless(have_age(), "age is not on PATH")
class ProofRoundTrip(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def listing(self):
        return sorted(str(path) for path in self.root.rglob("*") if path.is_file())

    def test_a_successful_round_trip_on_freshly_minted_material(self):
        answered = self.run_verb("proof")

        self.assertEqual(answered["result"], "proved")

    def test_corrupting_the_identity_fails_proof_and_writes_nothing_new(self):
        before = self.listing()
        (self.secret().path / "identity.txt").write_text("AGE-SECRET-KEY-1NOTREAL\n")

        answered = self.run_verb("proof")

        self.assertEqual(answered["result"], "failed")
        # `proof` itself writes nothing regardless of outcome: "zero trace" here means no
        # new files, which is easy to assert directly.
        self.assertEqual(self.listing(), before)

    def test_corrupting_the_recipient_fails_proof_and_writes_nothing_new(self):
        before = self.listing()
        (self.public().path / "recipient.txt").write_text("age1notarealrecipient\n")

        answered = self.run_verb("proof")

        self.assertEqual(answered["result"], "failed")
        self.assertEqual(self.listing(), before)


@unittest.skipUnless(have_age(), "age is not on PATH")
class Group(Plugin):
    """A group target with `mutually-encryptable` off: `apply` merges, never proof-gated."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

    def merged(self):
        return generations.current(self.home.artifact("public", "age", "recipients"))

    def test_plan_never_requires_the_vault(self):
        # Merging reads only public recipients, so unlike minting it never has to declare
        # the vault, closed or not.
        planned = self.run_verb("plan", "recipients")

        self.assertEqual(planned["requires"], [])
        self.assertEqual(planned["actions"][0]["kind"], "derived")

    def test_apply_merges_every_member_recipient(self):
        applied = self.run_verb("apply", "recipients")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        merged = (self.merged().path / "recipients.txt").read_text()

        for member in GROUP_MEMBERS:
            self.assertIn(f"# {member}", merged)

        observed = self.run_verb("probe", "recipients")["observed"]
        self.assertEqual(len(observed["recipients"]), len(GROUP_MEMBERS))

    def test_apply_refuses_a_member_with_no_recipient_yet(self):
        self.schema["credentials"]["group/three"] = credential()
        self.schema["groups"]["recipients"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_age.errors.Refused) as refusal:
            self.run_verb("apply", "recipients")

        self.assertIn("group/three", str(refusal.exception))

    def test_probe_reports_a_fresh_merge_as_matching(self):
        self.run_verb("apply", "recipients")
        answered = self.run_verb("probe", "recipients")

        self.assertEqual(answered["facts"]["exists"], True)
        self.assertTrue(
            any(finding["level"] == "ok" for finding in answered["findings"]),
            answered["findings"],
        )

    def test_probe_before_anything_is_merged_reports_absence(self):
        answered = self.run_verb("probe", "recipients")

        self.assertEqual(answered["facts"]["exists"], False)

    def test_membership_change_makes_the_file_stale_and_apply_re_derives_it(self):
        self.run_verb("apply", "recipients")
        before = self.merged().name

        self.schema["credentials"]["group/three"] = credential()
        self.schema["groups"]["recipients"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "group/three")

        findings = self.run_verb("probe", "recipients")["findings"]
        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )

        applied = self.run_verb("apply", "recipients")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        self.assertNotEqual(self.merged().name, before)
        merged = (self.merged().path / "recipients.txt").read_text()
        self.assertIn("# group/three", merged)

    def test_a_re_derivation_with_no_change_commits_nothing(self):
        first = self.run_verb("apply", "recipients")
        self.assertEqual(first["actions"][0]["kind"], "derived")
        before = self.merged().name

        second = self.run_verb("apply", "recipients")

        self.assertEqual(second["actions"], [])
        self.assertEqual(self.merged().name, before)

    def test_recover_describes_the_file_without_naming_cryptid(self):
        self.run_verb("apply", "recipients")
        steps = self.run_verb("recover", "recipients")["steps"]
        document = "\n".join(
            step["title"]
            + " "
            + step["body"]
            + " ".join(shlex.join(command["argv"]) for command in step["commands"])
            for step in steps
        )

        self.assertIn("recipients.txt", document)
        self.assertNotIn("cryptid", document)

    def test_proof_fails_before_anything_is_materialized(self):
        answered = self.run_verb("proof", "recipients")

        self.assertEqual(answered["result"], "failed")

    def test_proof_proves_a_materialized_group(self):
        self.run_verb("apply", "recipients")
        answered = self.run_verb("proof", "recipients")

        self.assertEqual(answered["result"], "proved")

    def test_core_resolves_and_dispatches_a_group(self):
        # The whole loop: core's own `resolve`, its dispatcher, a real executable.
        self.on_path()
        target = self.manifest.resolve("recipients")

        self.assertEqual(target.kind, "groups")

        applied = plugins.ask("apply", target, self.manifest, self.home)

        self.assertTrue((self.merged().path / "recipients.txt").is_file())
        self.assertFalse(applied.is_generative)


@unittest.skipUnless(have_age(), "age is not on PATH")
class GatedGroup(Plugin):
    """A `mutually-encryptable` group: `apply` commits only if its joint proof passes."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema(gated=True)
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

    def merged(self):
        return generations.current(self.home.artifact("public", "age", "recipients"))

    def test_apply_gates_its_commit_on_a_joint_round_trip(self):
        applied = self.run_verb("apply", "recipients")

        self.assertIn("proved by a round trip", applied["actions"][0]["summary"])
        self.assertEqual(self.run_verb("proof", "recipients")["result"], "proved")

    def test_an_incompatible_pair_fails_the_gate_and_leaves_the_previous_generation(
        self,
    ):
        self.run_verb("apply", "recipients")
        before = self.merged()
        before_name = before.name
        before_text = (before.path / "recipients.txt").read_text()

        # A byte-changing edit so idempotence never short-circuits before the gate is
        # even reached, then the round trip itself is forced to fail — simulating an
        # incompatible pair without needing one of age's own algorithms to actually
        # produce it.
        self.schema["credentials"]["group/three"] = credential()
        self.schema["groups"]["recipients"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "group/three")

        with patch.object(
            plugin_age.roundtrip,
            "round_trip_group",
            return_value=(False, "simulated failure"),
        ):
            with self.assertRaises(plugin_age.errors.Refused) as refusal:
                self.run_verb("apply", "recipients")

        self.assertIn("failed its own proof", str(refusal.exception))

        after = self.merged()
        self.assertEqual(after.name, before_name)
        self.assertEqual((after.path / "recipients.txt").read_text(), before_text)


class Tool(unittest.TestCase):
    """The PIV-landing half of this module's tool surface (task 04): `ykman`,
    `age-plugin-yubikey`, and the stdin mechanism `ykman` takes a PIN or management key
    through -- mirrors `test_plugin_yubikey.py`'s own `Tool` class, for the tool it wraps
    the same way."""

    def test_ykman_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value=b"ok") as run:
            self.assertEqual(tool.ykman("piv", "info"), b"ok")

        run.assert_called_once_with(["ykman", "piv", "info"])

    def test_age_plugin_yubikey_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value=b"ok") as run:
            self.assertEqual(
                tool.age_plugin_yubikey("--identity", "--serial", "1"), b"ok"
            )

        run.assert_called_once_with(["age-plugin-yubikey", "--identity", "--serial", "1"])

    def test_run_stdin_feeds_lines_in_order_and_never_on_argv(self):
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"ok"

            tool.run_stdin(["ykman", "piv", "keys", "generate"], ["123456", "management"])

        argv, kwargs = run.call_args
        self.assertEqual(argv[0], ["ykman", "piv", "keys", "generate"])
        self.assertEqual(kwargs["input"], b"123456\nmanagement\n")
        self.assertNotIn("123456", argv[0])
        self.assertNotIn("management", argv[0])

    def test_a_nonzero_exit_is_refused_with_stderr(self):
        with patch("subprocess.run") as run:
            run.return_value.returncode = 1
            run.return_value.stdout = b""
            run.return_value.stderr = b"no device found\n"

            with self.assertRaises(Refused) as refusal:
                tool.ykman("piv", "info")

        self.assertIn("no device found", str(refusal.exception))


class NoExpect(unittest.TestCase):
    def test_the_plugin_drives_no_pseudo_terminal(self):
        # `age` and `age-keygen` take every input as a flag, a path, or a pipe, and have
        # no interactive menus. Reaching for `expect` here would mean the operation was
        # being done the wrong way.
        source = "\n".join(
            path.read_text() for path in Path(plugin_age.__file__).parent.glob("*.py")
        )

        for forbidden in ("pexpect", "import pty", '"expect"', "openpty", "spawn"):
            self.assertNotIn(forbidden, source)


@unittest.skipUnless(have_age(), "age is not on PATH")
class ThroughCore(Plugin):
    """The whole loop: core's dispatcher, a real executable, a real pipe.

    Core finds a plugin by an ordinary `$PATH` lookup for `cryptid-plugin-<type>`. Nothing
    installs that name during a unit run, so this puts a real one there — the point is that
    core's own `plugins.ask` drives it, not that the shim is interesting.
    """

    def setUp(self):
        super().setUp()
        self.open_vault()
        self.on_path()

    def test_core_plans_and_applies_through_the_real_executable(self):
        target = self.manifest.resolve(TARGET)

        planned = plugins.ask("plan", target, self.manifest, self.home)
        self.assertTrue(planned.is_generative)

        applied = plugins.ask("apply", target, self.manifest, self.home)
        self.assertTrue(applied.is_generative)
        self.assertIsNotNone(
            generations.current(self.home.artifact("secret", "age", TARGET))
        )

    def test_a_refusal_reaches_core_as_a_plugin_error(self):
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "brainpoolp512"
        self.manifest = manifest.Manifest(self.schema)
        target = self.manifest.resolve(TARGET)

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.ask("plan", target, self.manifest, self.home)

        self.assertIn("brainpoolp512", str(failure.exception))

    def test_core_can_prove_through_the_real_executable(self):
        target = self.manifest.resolve(TARGET)
        plugins.ask("apply", target, self.manifest, self.home)

        proved = plugins.prove(target, self.manifest, self.home)

        self.assertEqual(proved.result, "proved")
        self.assertFalse(proved.failed)


if __name__ == "__main__":
    unittest.main()
