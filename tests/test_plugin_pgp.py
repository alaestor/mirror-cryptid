"""The PGP plugin, driven against the real `sq`.

Nothing here is faked. `sq` is on `$PATH` in `checks.unit`, minting an offline key needs no
privilege and no hardware, and the whole point of this plugin is what the tool actually
produces — a fake would be testing the test. `tests/fakes.py` exists to exercise *core's*
half of the contract and is deliberately not used here.

The manifest under test is the real one where the check provides it, following
`test_manifest.py`'s pattern: `checks.unit` evaluates `tests/schema/valid/full.nix` and
hands the result over, since Nix cannot run inside a build sandbox. The fallback keeps this
file runnable outside that check and is the same shape by construction.
"""

import copy
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptid import generations, manifest, plugin_pgp, plugins
from cryptid.home import Home

TARGET = "alice/primary"

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "identity": {
        "alice": {
            "userids": ["Alice Adams <alice@example.org>"],
            "primary": TARGET,
        }
    },
    "credentials": {
        TARGET: {
            "type": "pgp",
            "class": "secret",
            "purpose": "certification",
            "exposure": "offline",
            "rotationCadence": "13mo",
            "device": None,
            "host": None,
            "recovery": None,
            "directory": "private/pgp",
            "config": {
                "algorithm": "ed25519",
                "expiry": None,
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


def have_sq() -> bool:
    return shutil.which("sq") is not None


def install(root: Path) -> Path:
    """Put a real `cryptid-plugin-pgp` on `$PATH`, the way core expects to find one.

    Core finds a plugin by an ordinary `$PATH` lookup for `cryptid-plugin-<type>`. Nothing
    installs that name during a unit run, so any test driving core rather than the verb
    functions directly needs one. The shim is not the interesting part; that core spawns a
    real process and reads a real pipe is.
    """
    binaries = root / "bin"
    binaries.mkdir(exist_ok=True)
    executable = binaries / "cryptid-plugin-pgp"
    # The interpreter by path, not by `env`: a build sandbox has no /usr/bin/env.
    executable.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(Path(plugin_pgp.__file__).parent.parent)!r})\n"
        "from cryptid.plugin_pgp import main\n"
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
        return plugin_pgp.VERBS[verb](self.request(verb, name))


class Describe(Plugin):
    def test_reports_only_what_this_segment_implements(self):
        described = plugin_pgp.describe({})

        self.assertEqual(described["purposes"], ["certification"])
        self.assertEqual(described["exposures"], ["offline"])
        self.assertIn("ed25519", described["algorithms"])

    def test_does_not_offer_proof(self):
        # PGP has no break-glass pairing to prove; absence of the capability is how core
        # knows it does not apply, so an opt-out flag would be the wrong shape.
        self.assertNotIn("proof", plugin_pgp.describe({})["verbs"])
        self.assertNotIn("proof", plugin_pgp.VERBS)

    def test_names_the_files_it_owns(self):
        artifacts = plugin_pgp.describe({})["artifacts"]

        self.assertEqual(artifacts["secret"], ["key.pgp"])
        self.assertEqual(sorted(artifacts["public"]), ["cert.pgp", "revocation.pgp"])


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
        self.assertIn("vault is closed", planned["actions"][0]["summary"])

    def test_names_the_userids_it_would_mint_under(self):
        self.open_vault()
        summary = self.run_verb("plan")["actions"][0]["summary"]

        self.assertIn("alice@example.org", summary)

    def test_mutates_nothing(self):
        self.open_vault()
        self.run_verb("plan")

        self.assertEqual(list(self.home.private.iterdir()), [])
        self.assertEqual(list(self.home.public.iterdir()), [])


class Scope(Plugin):
    """The credentials this segment refuses, loudly, rather than approximating."""

    def refuses(self, **overrides) -> str:
        self.open_vault()
        credential = self.schema["credentials"][TARGET]

        # `algorithm` and `expiry` are this plugin's own, under `config`; everything else
        # this helper is asked to override lives on the credential's shared base.
        for key, value in overrides.items():
            if key in ("algorithm", "expiry"):
                credential["config"][key] = value
            else:
                credential[key] = value

        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.Refused) as refusal:
            self.run_verb("plan")

        return str(refusal.exception)

    def test_a_signing_credential(self):
        self.assertIn("only the certification primary", self.refuses(purpose="signing"))

    def test_a_hardware_credential(self):
        # Card subkeys are a later segment's work: minting offline material for a
        # credential declared never to have any would be worse than refusing.
        self.assertIn("hardware", self.refuses(exposure="hardware"))

    def test_an_algorithm_it_cannot_mint(self):
        self.assertIn("ed25519", self.refuses(algorithm="brainpoolp512"))

    def test_a_credential_no_identity_claims(self):
        # A primary with nobody to speak for cannot be minted: `sq` needs a user ID, and
        # inventing one would put a name in a certificate the schema never declared.
        self.open_vault()
        self.schema["identity"] = {}
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.Refused) as refusal:
            self.run_verb("plan")

        self.assertIn("no identity", str(refusal.exception))


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Apply(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()

    def secret(self):
        return generations.current(self.home.artifact("secret", "pgp", TARGET))

    def public(self):
        return generations.current(self.home.artifact("public", "pgp", TARGET))

    def test_mints_a_key_on_both_sides_of_the_vault_boundary(self):
        applied = self.run_verb("apply")

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )
        self.assertTrue((self.secret().path / "key.pgp").is_file())
        self.assertTrue((self.public().path / "cert.pgp").is_file())
        self.assertTrue((self.public().path / "revocation.pgp").is_file())

    def test_the_primary_is_certify_only(self):
        # No signing, authentication, or encryption subkey: `sq` adds all three unless each
        # is refused by name, and a primary that could sign would be a different credential.
        self.run_verb("apply")
        observed = self.run_verb("probe")["observed"]["certificate"]

        self.assertEqual(observed["flags"], "certification")

    def test_the_certificate_carries_no_secret_key(self):
        self.run_verb("apply")
        key = (self.secret().path / "key.pgp").read_bytes()
        certificate = (self.public().path / "cert.pgp").read_bytes()

        self.assertNotEqual(key, certificate)
        self.assertNotIn(b"PRIVATE KEY", certificate)

    def test_the_userids_come_from_the_identity_block(self):
        self.run_verb("apply")
        observed = self.run_verb("probe")["observed"]["certificate"]

        self.assertEqual(
            observed["userids"], self.schema["identity"]["alice"]["userids"]
        )

    def test_both_halves_share_a_write_timestamp(self):
        # They are one minting, so they read back as one even though they live in two trees
        # and carry independently assigned generation numbers.
        self.run_verb("apply")

        self.assertEqual(self.secret().written, self.public().written)

    def test_the_secret_key_never_lands_outside_the_vault(self):
        self.run_verb("apply")
        loose = [
            path
            for path in self.home.public.rglob("*")
            if path.is_file() and b"PRIVATE KEY" in path.read_bytes()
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

        with self.assertRaises(plugin_pgp.Refused):
            self.run_verb("apply")

    def test_a_failing_selftest_refuses_before_minting(self):
        # ADR-0018's gate: generative work does not proceed on an unproven toolchain, and
        # refusing has to leave nothing behind.
        broken = plugin_pgp.selftest.Result(
            "sq.key-generate", plugin_pgp.selftest.Status.FAIL, "sq exited 1"
        )

        with patch.object(plugin_pgp.selftest, "run_checks", return_value=[broken]):
            with self.assertRaises(plugin_pgp.Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("selftest failed", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_a_failed_mint_leaves_no_staging_behind(self):
        with patch.object(plugin_pgp, "sq", side_effect=plugin_pgp.Refused("sq broke")):
            with self.assertRaises(plugin_pgp.Refused):
                self.run_verb("apply")

        self.assertEqual(list(self.home.public.rglob("*.staging")), [])
        self.assertIsNone(self.secret())


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Probe(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def test_reports_the_fingerprint_off_the_certificate(self):
        observed = self.run_verb("probe")["observed"]

        self.assertRegex(observed["certificate"]["fingerprint"], r"\A[0-9A-F]{40}\Z")

    def test_stays_touchless_with_the_vault_closed(self):
        # `verify` has to be cheap enough to run freely, so `probe` reads the public
        # certificate and never asks for an unlock.
        shutil.rmtree(self.home.private)
        observed = self.run_verb("probe")["observed"]

        self.assertIsNotNone(observed["certificate"])
        self.assertIsNotNone(observed["public"])
        self.assertEqual(self.run_verb("probe")["requires"], [])

    def test_distinguishes_an_unread_vault_from_a_missing_key(self):
        # `None` is "the vault was shut and this verb declined to open it", which is a
        # different answer from "there is no key" and must not be reported as one.
        self.assertTrue(self.run_verb("probe")["observed"]["key"])

        shutil.rmtree(self.home.private)

        self.assertIsNone(self.run_verb("probe")["observed"]["key"])

    def test_sees_the_revocation_certificate(self):
        self.assertTrue(self.run_verb("probe")["observed"]["revocation"])

    def test_reports_reality_rather_than_the_record(self):
        # The record is a cache, never an authority: deleting the public generation makes
        # probe say so rather than repeating what was declared.
        shutil.rmtree(self.home.public / "pgp")
        observed = self.run_verb("probe")["observed"]

        self.assertIsNone(observed["public"])
        self.assertIsNone(observed["certificate"])


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Judgment(Plugin):
    """`algorithm` and `expiry` are this plugin's own to judge (ADR-0038), so `probe`
    returns them as `findings` rather than leaving `verify` to compare against `facts`.

    Driven through `run_verb` rather than through core, so patching this module's own
    `now` reaches the comparison: core spawns a real subprocess for `probe`, whose clock
    no test in this process could move.
    """

    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def levels(self, findings):
        return {finding["level"] for finding in findings}

    def messages(self, findings):
        return " | ".join(finding["message"] for finding in findings)

    def expires(self):
        observed = self.run_verb("probe")["observed"]
        return datetime.fromisoformat(plugin_pgp.facts(observed)["expires"])

    def test_it_confirms_the_declared_algorithm_against_the_certificate(self):
        findings = self.run_verb("probe")["findings"]

        self.assertIn("algorithm is 'ed25519'", self.messages(findings))

    def test_declared_versus_observed_algorithm_drift_is_a_problem(self):
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "rsa4096"
        self.manifest = manifest.Manifest(self.schema)

        findings = self.run_verb("probe")["findings"]

        self.assertIn("problem", self.levels(findings))
        self.assertIn("will not heal it", self.messages(findings))

    def test_a_distant_expiry_is_merely_reported(self):
        findings = self.run_verb("probe")["findings"]

        self.assertNotIn("warning", self.levels(findings))
        self.assertIn("expires on", self.messages(findings))

    def test_an_imminent_expiry_warns(self):
        with patch.object(
            plugin_pgp, "now", return_value=self.expires() - timedelta(days=3)
        ):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))

    def test_the_window_edge_is_a_warning_rather_than_silence(self):
        just_inside = self.expires() - plugin_pgp.WARNING_WINDOW + timedelta(hours=1)

        with patch.object(plugin_pgp, "now", return_value=just_inside):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))

    def test_an_expiry_already_past_is_a_problem(self):
        with patch.object(
            plugin_pgp, "now", return_value=self.expires() + timedelta(days=1)
        ):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("problem", self.levels(findings))
        self.assertIn("expired on", self.messages(findings))


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Export(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()

    def test_emits_the_public_certificate(self):
        self.run_verb("apply")
        exported = self.run_verb("export")

        self.assertEqual(exported["actions"][0]["kind"], "derived")
        self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", exported["certificate"])
        self.assertNotIn("PRIVATE KEY", exported["certificate"])

    def test_refuses_when_there_is_nothing_to_export(self):
        with self.assertRaises(plugin_pgp.Refused):
            self.run_verb("export")


class NoExpect(unittest.TestCase):
    def test_the_plugin_drives_no_pseudo_terminal(self):
        # Sequoia's design is the opposite of GnuPG's: every input explicit on the command
        # line, no hidden defaults, no interactive menus. Reaching for `expect` here would
        # mean the operation was being done the wrong way.
        source = Path(plugin_pgp.__file__).read_text()

        for forbidden in ("pexpect", "import pty", '"expect"', "openpty", "spawn"):
            self.assertNotIn(forbidden, source)


@unittest.skipUnless(have_sq(), "sq is not on PATH")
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
            generations.current(self.home.artifact("secret", "pgp", TARGET))
        )

    def test_a_refusal_reaches_core_as_a_plugin_error(self):
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "brainpoolp512"
        self.manifest = manifest.Manifest(self.schema)
        target = self.manifest.resolve(TARGET)

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.ask("plan", target, self.manifest, self.home)

        self.assertIn("brainpoolp512", str(failure.exception))

    def test_the_request_carries_the_schema(self):
        # The one v0 shape this plugin changed: `identity` is PGP's own top-level block and
        # there was no way for it to reach a plugin before.
        target = self.manifest.resolve(TARGET)
        sent = json.loads(plugins.request("plan", target, self.manifest, self.home, {}))

        self.assertEqual(sent["schema"]["identity"], self.schema["identity"])


if __name__ == "__main__":
    unittest.main()
