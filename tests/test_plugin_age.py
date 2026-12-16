"""The age plugin, driven against the real `age`/`age-keygen`.

Software-key tests use real native tools. Hardware-boundary tests use explicit
doubles and do not establish physical-token behavior.

This file deliberately does not import from or subclass `test_plugin_pgp.py`. The two
plugins' tests look alike on purpose — two similar plugins are not yet evidence of a
shared abstraction, and collapsing them behind a helper before a third plugin earns one
would couple each plugin's tests to the others'.

The manifest under test is the real one where the check provides it, following
`test_plugin_pgp.py`'s own pattern: `checks.unit` evaluates `tests/schema/valid/full.nix`
and hands the result over, since Nix cannot run inside a build sandbox. The fallback keeps
this file runnable outside that check and is a narrow handwritten fixture, not full-manifest integration.
"""

import base64
import copy
import json
import io
import os
import shlex
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout, suppress
from pathlib import Path
from unittest.mock import patch

import cryptid
from cryptid import cli, generations, manifest, plugin_age, plugins
from cryptid.home import Home, Refused as HomeRefused
from cryptid.plugin_age import terminal, tool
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
            "policy": {"maxExposure": "offline", "rotationCadence": "1y"},
            "identity": "alice",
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
        real = json.loads(Path(provided).read_text())
        # Keep these credential-focused cases narrow. The unmodified full manifest
        # and native output consumers are exercised in test_recipes.py.
        real.pop("outputs", None)
        return real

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
        "policy": {"maxExposure": "offline", "rotationCadence": "1y"},
        "identity": None,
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
        self.assertEqual(described["exposures"], ["offline", "hardware"])
        self.assertIn("x25519", described["algorithms"])
        self.assertIn("mlkem768x25519", described["algorithms"])

    def test_offers_proof_like_every_plugin(self):
        # `proof` is mandatory: declining is something age says in the answer,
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

    def test_closed_vault_with_existing_public_generation_defers_decision(self):
        self.open_vault()
        with generations.stage(self.home.artifact("public", "age", TARGET)) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text("age1stub\n")
            staged.commit()
        shutil.rmtree(self.home.private)

        planned = self.run_verb("plan")

        self.assertEqual(planned, {"requires": ["vault-unlocked"], "actions": []})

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
            elif key == "exposure":
                credential["policy"]["maxExposure"] = value
            else:
                credential[key] = value

        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_age.errors.Refused) as refusal:
            self.run_verb("plan")

        return str(refusal.exception)

    def test_a_signing_credential(self):
        self.assertIn("encryption", self.refuses(purpose="signing"))

    def test_an_unlanded_hardware_credential_is_refused(self):
        self.open_vault()
        credential = self.schema["credentials"][TARGET]
        credential["policy"]["maxExposure"] = "hardware"
        self.manifest = manifest.Manifest(self.schema)

        for verb in ("plan", "apply", "recipe"):
            with self.subTest(verb=verb), self.assertRaisesRegex(Refused, "offline"):
                self.run_verb(verb)

        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_algorithm_of_rejects_plugin_recipients(self):
        self.assertEqual(plugin_age.scope.algorithm_of("age1ql3z7hjy54pw"), "x25519")
        self.assertEqual(
            plugin_age.scope.algorithm_of("age1pq1ql3z7hjy54pw"), "mlkem768x25519"
        )
        self.assertIsNone(plugin_age.scope.algorithm_of("age1yubikey1qpzry9x8"))
        self.assertIsNone(plugin_age.scope.algorithm_of("age1tpm1qpzry9x8"))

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
        # Generative work does not proceed on an unproven toolchain, and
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
        # `apply` proof-gates its own commit. A failed round trip has to raise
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
class Reconciliation(Plugin):
    """The gap a crash between `apply`'s two `commit()` calls leaves: a secret generation
    with no matching public one (T17). Simulated by deleting the public generation a first
    `apply` published, since nothing else can leave that half missing while the secret
    half stays -- the same state a real crash there would."""

    def setUp(self):
        super().setUp()
        self.open_vault()

    def orphan(self) -> None:
        self.run_verb("apply")
        shutil.rmtree(self.public().path)

    def test_a_missing_recipient_is_derived_without_reminting_the_identity(self):
        self.orphan()
        minted = self.secret().name

        planned = self.run_verb("plan", f"{TARGET}.public")
        self.assertEqual([action["kind"] for action in planned["actions"]], ["derived"])

        applied = self.run_verb("apply")

        self.assertEqual([action["kind"] for action in applied["actions"]], ["derived"])
        self.assertIn("without reminting", applied["actions"][0]["summary"])
        # The secret generation is untouched -- reconciliation only ever adds the public
        # half back, never a second identity.
        self.assertEqual(self.secret().name, minted)

        identity = self.secret().path / "identity.txt"
        recipient = (self.public().path / "recipient.txt").read_text().strip()
        proved, reason = plugin_age.roundtrip.round_trip(identity, recipient)
        self.assertTrue(proved, reason)

    def test_reconciliation_leaves_apply_idempotent_again(self):
        self.orphan()
        self.run_verb("apply")

        self.assertEqual(self.run_verb("apply")["actions"], [])

    def test_recovery_reports_observed_algorithm_rather_than_declared(self):
        self.orphan()
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "mlkem768x25519"
        self.manifest = manifest.Manifest(self.schema)

        applied = self.run_verb("apply")

        self.assertEqual(applied["observed"]["algorithm"], "x25519")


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
        # plugin's own, not something `verify` would otherwise let go unread.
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
    """`algorithm` is this plugin's own to judge, so `probe` returns it as a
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
        self.assertIn("will not overwrite an existing key", self.messages(findings))
        self.assertIn("will not heal it", self.messages(findings))

    def test_an_unrecognized_prefix_warns_rather_than_confirms(self):
        (self.public().path / "recipient.txt").write_text("not-a-real-prefix1abc\n")

        findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))
        self.assertIn("could not confirm", self.messages(findings))


class Proof(Plugin):
    def test_a_group_target_answers_failed_before_materialization(self):
        # `proof` is mandatory and a group's joint proof is applicable for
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

    def test_a_hardware_exposure_credential_declines_rather_than_fails(self):
        # Unlike the case above, this one was never going to be minted here: the landing
        # holds the identity and proves it. `failed` would make a bare `cryptid proof`
        # permanently red on any schema that lands an identity on a token.
        request = {
            "target": {
                "kind": "credentials",
                "name": "alice/laptop-age",
                "attributes": {
                    "class": "secret",
                    "policy": {"maxExposure": "hardware"},
                },
            },
            "home": {"root": str(self.root)},
            "schema": {
                "landings": {
                    "alice/laptop-age/token": {
                        "credential": "alice/laptop-age",
                        "recipe": "generate-on-card",
                    }
                }
            },
        }

        self.assertEqual(plugin_age.verbs.proof_plan(request), {"requires": []})
        answered = plugin_age.verbs.proof(request)
        self.assertEqual(answered["result"], "not-applicable")
        self.assertIn("its landing", answered["reason"])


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

    def move_member_artifacts_to_landing(self, member: str, landing: str) -> None:
        self.schema["credentials"][member]["policy"]["maxExposure"] = "hardware"
        self.schema.setdefault("landings", {})[landing] = {
            "credential": member,
            "recipe": "generate-on-card",
            "artifacts": {"public": ["recipient.txt"], "secret": ["identity.txt"]},
        }
        self.manifest = manifest.Manifest(self.schema)

        for side in ("public", "secret"):
            source = self.home.artifact(side, "age", member)
            current = generations.current(source)
            assert current is not None
            with generations.stage(self.home.artifact(side, "age", landing)) as staging:
                for owned in current.files():
                    shutil.copy2(owned, staging.path / owned.name)
                staging.commit()
            shutil.rmtree(source)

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

    def test_apply_defers_the_merge_when_a_member_has_no_recipient_yet(self):
        """A group is a DAG a member at a time, not a batch: a member that has
        simply never been minted yet defers the merge rather than refusing outright, so
        naming a bare member cascades into this without also aborting that member's own
        mint in the same `apply`.
        """
        self.schema["credentials"]["group/three"] = credential()
        self.schema["groups"]["recipients"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)

        applied = self.run_verb("apply", "recipients")

        self.assertEqual(applied["actions"], [])
        self.assertIn("group/three", applied["summary"])
        self.assertIsNone(self.merged())

    def test_plan_matches_side_qualified_promised_members(self):
        self.schema["credentials"]["group/three"] = credential()
        self.schema["groups"]["recipients"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.schema["groups"]["recipients"]["recipe"] = "mutually-encryptable"
        self.manifest = manifest.Manifest(self.schema)

        request = self.request("plan", "recipients")
        request["promised"] = ["group/three.private"]
        self.assertIn("deferred", plugin_age.verbs.plan(request))

        request["promised"] = ["group/three.public"]
        planned = plugin_age.verbs.plan(request)
        self.assertEqual(planned["actions"][0]["kind"], "derived")
        self.assertIn("proved by a round trip", planned["actions"][0]["summary"])

    def test_plan_re_budgets_existing_group_for_promised_public_member(self):
        self.run_verb("apply", "recipients")
        request = self.request("plan", "recipients")
        request["promised"] = [f"{GROUP_MEMBERS[0]}.public"]

        planned = plugin_age.verbs.plan(request)
        self.assertEqual(planned["actions"][0]["kind"], "derived")

    def test_group_refuses_empty_recipient_and_unsafe_output_paths(self):
        empty_public = generations.current(
            self.home.artifact("public", "age", GROUP_MEMBERS[0])
        )
        (empty_public.path / "recipient.txt").write_text("   \n")
        with self.assertRaisesRegex(Refused, "empty recipient.txt"):
            self.run_verb("apply", "recipients")

        self.schema["groups"]["recipients"]["output"] = "../escape.txt"
        self.manifest = manifest.Manifest(self.schema)
        for verb in ("plan", "apply", "probe", "proof", "recover", "recipe"):
            with self.subTest(verb=verb), self.assertRaises(HomeRefused):
                self.run_verb(verb, "recipients")

    def test_closed_vault_secret_group_probe_reports_exists_none(self):
        self.schema["groups"]["recipients"]["class"] = "secret"
        self.manifest = manifest.Manifest(self.schema)
        shutil.rmtree(self.home.private)

        probed = self.run_verb("probe", "recipients")

        self.assertIsNone(probed["facts"]["exists"])
        self.assertEqual(probed["findings"], [])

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

    def test_proof_fails_before_anything_is_materialized(self):
        answered = self.run_verb("proof", "recipients")

        self.assertEqual(answered["result"], "failed")

    def test_proof_proves_a_materialized_group(self):
        self.run_verb("apply", "recipients")
        answered = self.run_verb("proof", "recipients")

        self.assertEqual(answered["result"], "proved")

    def test_apply_and_proof_use_a_hardware_members_landing_artifacts(self):
        self.move_member_artifacts_to_landing(GROUP_MEMBERS[0], "hardware/group-one")

        self.run_verb("apply", "recipients")

        self.assertIn(
            f"# {GROUP_MEMBERS[0]}",
            (self.merged().path / "recipients.txt").read_text(),
        )
        self.assertEqual(self.run_verb("proof", "recipients")["result"], "proved")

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


@unittest.skipUnless(have_age(), "age is not on PATH")
class IncompatibleRecipientsDiagnosis(unittest.TestCase):
    """The oldest live bug in this segment (task 04): `age -R` refuses a post-quantum and
    classic recipient mixed together, but its own message names neither -- this is what
    turns that refusal into something a person reading `proof`'s failure can act on."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def merged(self, pairs: list[tuple[str, str]]) -> Path:
        output = self.tmp / "recipients.txt"
        lines = []
        for member, recipient in pairs:
            lines.append(f"# {member}")
            lines.append(recipient)
        output.write_text("\n".join(lines) + "\n")
        return output

    def test_a_real_mismatched_pair_names_both_members_and_their_labels(self):
        classic_id, pq_id = self.tmp / "classic.txt", self.tmp / "pq.txt"
        tool.run(["age-keygen", "-pq=false", "-o", str(classic_id)])
        tool.run(["age-keygen", "-pq", "-o", str(pq_id)])
        classic_rec = tool.run(["age-keygen", "-y", str(classic_id)]).decode().strip()
        pq_rec = tool.run(["age-keygen", "-y", str(pq_id)]).decode().strip()

        output = self.merged(
            [("alice/classic", classic_rec), ("alice/break-glass", pq_rec)]
        )

        proved, reason = plugin_age.roundtrip.round_trip_group(
            output, Home(self.tmp), ["alice/classic", "alice/break-glass"]
        )

        self.assertFalse(proved)
        self.assertIn("alice/classic (classic)", reason)
        self.assertIn("alice/break-glass (post-quantum)", reason)

    def test_stanza_label_tells_classic_from_post_quantum(self):
        self.assertEqual(plugin_age.roundtrip._stanza_label("age1abc"), "classic")
        self.assertEqual(plugin_age.roundtrip._stanza_label("age1tag1abc"), "classic")
        self.assertEqual(
            plugin_age.roundtrip._stanza_label("age1pq1abc"), "post-quantum"
        )
        self.assertEqual(
            plugin_age.roundtrip._stanza_label("age1tagpq1abc"), "post-quantum"
        )

    def test_diagnosis_names_every_labelled_member_in_the_file(self):
        output = self.merged(
            [("a", "age1aaaa"), ("b", "age1pq1bbbb"), ("c", "age1cccc")]
        )

        reason = plugin_age.roundtrip._incompatible_recipients_diagnosis(output)

        self.assertIn("a (classic)", reason)
        self.assertIn("b (post-quantum)", reason)
        self.assertIn("c (classic)", reason)


def mechanism_schema() -> dict:
    """`alice/primary` sealed to a group it is itself the sole member of: the simplest
    shape that still exercises a real `age -R`/`age -d` round trip through `mechanism.py`,
    without needing a second identity to make `proof` decrypt with.
    """
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {"alice/primary": credential()},
        "groups": {
            "recipients": {
                "materializedBy": "age",
                "members": [{"name": "alice/primary.public"}],
                "output": "recipients.txt",
                "class": "public",
                "recipe": None,
                "policy": {"max-exposure": None},
            }
        },
        "outputs": {
            "sealed": {
                "mechanism": "age-encrypt",
                "plugin": "age",
                "type": "age",
                "derived": True,
                "inputs": ["alice/primary.private", "recipients"],
                "class": "secret",
                "config": {
                    "material": "alice/primary.private",
                    "recipients": "recipients",
                },
            }
        },
    }


@unittest.skipUnless(have_age(), "age is not on PATH")
class Mechanism(Plugin):
    """`age-encrypt`: an `outputs`-kind target, dispatched through `mechanism.py` rather
    than `mint.py`/`group.py`."""

    def setUp(self):
        super().setUp()
        self.schema = mechanism_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        self.run_verb("apply", "alice/primary")
        self.run_verb("apply", "recipients")

    def sealed(self):
        return generations.current(self.home.artifact("secret", "age", "sealed"))

    def material(self):
        return generations.current(self.home.artifact("secret", "age", "alice/primary"))

    def material_bytes(self):
        return (self.material().path / plugin_age.constants.IDENTITY).read_bytes()

    def test_plan_before_anything_is_sealed_is_derived_and_needs_the_vault(self):
        planned = self.run_verb("plan", "sealed")

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "derived")

    def test_apply_seals_material_to_recipients_and_it_decrypts_back(self):
        applied = self.run_verb("apply", "sealed")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        blob = self.sealed().path / plugin_age.constants.SEALED
        self.assertTrue(blob.is_file())

        opened = tool.run(
            [
                "age",
                "-d",
                "-i",
                str(self.material().path / plugin_age.constants.IDENTITY),
                str(blob),
            ]
        )
        self.assertEqual(opened, self.material_bytes())

    def test_single_public_recipient_proves_with_its_private_artifact(self):
        self.schema["outputs"]["sealed"]["config"]["recipients"] = (
            "alice/primary.public"
        )

        applied = self.run_verb("apply", "sealed")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        self.assertEqual(self.run_verb("proof", "sealed")["result"], "proved")

    def test_apply_records_the_input_generations_it_sealed(self):
        self.run_verb("apply", "sealed")

        recorded = json.loads(
            (self.sealed().path / plugin_age.constants.INPUTS).read_text()
        )
        self.assertEqual(recorded["material"], self.material().name)
        self.assertEqual(
            recorded["recipients"],
            generations.current(self.home.artifact("public", "age", "recipients")).name,
        )

    def test_path_addresses_applied_ciphertext_and_nested_sealing_uses_its_payload(
        self,
    ):
        from cryptid.path import locate

        self.schema["outputs"]["sealed"]["payload"] = plugin_age.constants.SEALED
        self.run_verb("apply", "sealed")
        blob = locate(self.home, self.manifest, "sealed").file
        opened = tool.run(
            [
                "age",
                "-d",
                "-i",
                str(self.material().path / plugin_age.constants.IDENTITY),
                str(blob),
            ]
        )
        self.assertEqual(opened, self.material_bytes())
        self.schema["outputs"]["nested"] = {
            **self.schema["outputs"]["sealed"],
            "config": {"material": "sealed", "recipients": "recipients"},
        }
        self.run_verb("apply", "nested")
        outer = locate(self.home, self.manifest, "nested").file
        self.assertEqual(
            tool.run(
                [
                    "age",
                    "-d",
                    "-i",
                    str(self.material().path / plugin_age.constants.IDENTITY),
                    str(outer),
                ]
            ),
            blob.read_bytes(),
        )

    def test_a_re_apply_with_no_change_commits_nothing(self):
        first = self.run_verb("apply", "sealed")
        self.assertEqual(first["actions"][0]["kind"], "derived")
        before = self.sealed().name

        second = self.run_verb("apply", "sealed")

        self.assertEqual(second["actions"], [])
        self.assertEqual(self.sealed().name, before)

    def test_probe_before_sealing_reports_absence(self):
        answered = self.run_verb("probe", "sealed")

        self.assertEqual(answered["facts"]["exists"], False)

    def test_plan_budgets_resealing_before_scheduled_material_changes(self):
        self.run_verb("apply", "sealed")
        unchanged = self.run_verb("plan", "sealed")
        self.assertEqual(unchanged["actions"], [])

        request = self.request("plan", "sealed")
        request["promised"] = ["alice/primary.private"]
        planned = plugin_age.verbs.plan(request)
        self.assertEqual(planned["actions"][0]["kind"], "derived")
        self.assertEqual(planned["requires"], ["vault-unlocked"])

    def test_apply_refuses_an_explicit_output_without_its_inputs(self):
        self.on_path()
        self.schema["credentials"]["alice/missing"] = credential()
        output = self.schema["outputs"]["sealed"]
        output["config"]["recipients"] = "alice/missing.public"
        output["inputs"] = ["alice/primary.private", "alice/missing.public"]
        with (
            patch("cryptid.cli.Manifest.read", return_value=self.manifest),
            patch("cryptid.cli.open_vault"),
            patch("cryptid.cli.vault.validate_lineage"),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(
                cli.Refused, "waiting for alice/missing.public"
            ):
                cli.run_apply(self.home, ["sealed"], assume_yes=True)
        self.assertIsNone(self.sealed())

    def test_apply_reseals_after_recipients_are_complete(self):
        self.on_path()
        self.run_verb("apply", "sealed")
        first = self.sealed()
        for name in ("alice/second", "alice/third"):
            self.schema["credentials"][name] = credential()
            self.schema["groups"]["recipients"]["members"].append(
                {"name": f"{name}.public"}
            )

        def run(command, name, **kwargs):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(command(self.home, [name], **kwargs), 0)
            return output.getvalue()

        with (
            patch("cryptid.cli.Manifest.read", return_value=self.manifest),
            patch("cryptid.cli.open_vault") as vault,
            patch("cryptid.cli.vault.validate_lineage"),
            patch("cryptid.cli.refresh"),
            patch("cryptid.selftest.exercise", return_value=[]),
        ):
            vault.return_value.status.return_value.is_open = True
            deferred = run(cli.run_apply, "alice/second", assume_yes=True)
            self.assertIn("DEFER sealed: waiting for recipients", deferred)
            self.assertEqual(self.sealed(), first)

            planned = run(cli.run_plan, "alice/third")
            self.assertIn("DERIVE sealed: seal", planned)
            run(cli.run_apply, "alice/third", assume_yes=True)
            rebuilt = self.sealed()
            self.assertEqual(rebuilt.number, first.number + 1)

            recipient = generations.current(
                self.home.artifact("secret", "age", "alice/third")
            )
            opened = tool.run(
                [
                    "age",
                    "-d",
                    "-i",
                    str(recipient.path / plugin_age.constants.IDENTITY),
                    str(rebuilt.path / plugin_age.constants.SEALED),
                ]
            )
            self.assertEqual(opened, self.material_bytes())
            run(cli.run_apply, "alice/third", assume_yes=True)
            self.assertEqual(self.sealed(), rebuilt)

    def test_probe_after_sealing_reports_currency(self):
        self.run_verb("apply", "sealed")
        answered = self.run_verb("probe", "sealed")

        self.assertEqual(answered["facts"]["exists"], True)
        self.assertTrue(
            any(finding["level"] == "ok" for finding in answered["findings"]),
            answered["findings"],
        )

    def test_probe_reports_stale_once_material_moves_on(self):
        self.run_verb("apply", "sealed")

        # Re-mint would refuse (material already exists); staleness is exercised the same
        # way Group's own membership-change test does -- by rewriting the recorded inputs
        # underneath the current generation directly, rather than needing a second real
        # `age-keygen` identity.
        stale = json.dumps({"material": "stale-generation", "recipients": "stale-too"})
        (self.sealed().path / plugin_age.constants.INPUTS).write_text(stale)

        findings = self.run_verb("probe", "sealed")["findings"]
        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )

    def test_proof_fails_before_anything_is_sealed(self):
        answered = self.run_verb("proof", "sealed")

        self.assertEqual(answered["result"], "failed")

    def test_proof_proves_a_sealed_blob(self):
        self.run_verb("apply", "sealed")
        answered = self.run_verb("proof", "sealed")

        self.assertEqual(answered["result"], "proved")
        self.assertIn("alice/primary", answered["reason"])

    def test_proof_prefers_software_and_budgets_a_hardware_only_recipient(self):
        self.schema["credentials"]["alice/card"] = {
            **credential(),
            "policy": {"maxExposure": "hardware", "rotationCadence": "1y"},
        }
        self.schema["landings"] = {
            "alice/card/token": {
                "credential": "alice/card",
                "recipe": "generate-on-card",
                "device": "test-token",
                "serial": "123456",
                "config": {
                    "type": "tag",
                    "slot": "82",
                    "pinPolicy": "once",
                    "touchPolicy": "always",
                },
                "artifacts": {
                    "secret": {"class": "secret"},
                    "public": {"class": "public"},
                },
            }
        }
        source = self.home.artifact("secret", "age", "alice/primary")
        landing = self.home.artifact("secret", "age", "alice/card/token")
        landing.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, landing, symlinks=True)
        public = self.home.artifact("public", "age", "alice/card/token")
        public.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(self.home.artifact("public", "age", "alice/primary"), public)
        self.schema["groups"]["recipients"]["members"].insert(
            0, {"name": "alice/card.public"}
        )

        with patch("cryptid.plugin_age.terminal.decrypt") as decrypt:
            self.assertEqual(
                self.run_verb("plan", "sealed")["requires"], ["vault-unlocked"]
            )
            self.run_verb("apply", "sealed")
            vault_first = self.run_verb("proof", "sealed")
            self.assertIn("alice/primary", vault_first["reason"])
            decrypt.assert_not_called()

            self.schema["outputs"]["sealed"]["config"]["recipients"] = (
                "alice/card.public"
            )
            needs = [
                "vault-unlocked",
                {"card-present": "test-token"},
                {"pin": "test-token.piv.pin"},
                {
                    "touch": {
                        "device": "test-token",
                        "operation": "age.piv.decrypt",
                        "phase": "PIV decryption proof (slot 82)",
                        "source": "declared",
                        "policy": "always",
                        "member": None,
                    }
                },
            ]
            self.assertEqual(self.run_verb("proof-plan", "sealed")["requires"], needs)

            self.assertEqual(self.run_verb("plan", "sealed")["requires"], needs)
            # Use the copied software key to stand in for a card decrypting the ciphertext.
            decrypt.side_effect = (
                lambda identity, ciphertext, _pin, _serial, *, on_touch=None: tool.run(
                    ["age", "-d", "-i", identity], stdin=ciphertext
                )
            )
            for verb in ("apply", "proof"):
                request = self.request(verb, "sealed")
                with tempfile.TemporaryFile() as pin:
                    pin.write(b"654321")
                    pin.seek(0)
                    request["secrets"] = {
                        "pin:test-token.piv.pin": os.dup(pin.fileno())
                    }
                    answer = plugin_age.verbs.VERBS[verb](request)
                if verb == "proof":
                    self.assertEqual(answer["result"], "proved")
                    self.assertIn("alice/card", answer["reason"])
                identity, _, supplied_pin, serial = decrypt.call_args.args
                self.assertTrue(Path(identity).is_relative_to(landing))
                self.assertEqual((supplied_pin, serial), ("654321", "123456"))
                self.assertTrue(callable(decrypt.call_args.kwargs.get("on_touch")))

    def test_proof_fails_cleanly_when_no_recipient_is_age_typed(self):
        self.run_verb("apply", "sealed")
        # Every recipient in `recipients` is age-typed by construction here; drop the
        # group down to nothing this plugin can decrypt with, mirroring how `_candidates`
        # would see a group of e.g. only ssh recipients.
        self.schema["groups"]["recipients"]["members"] = []
        self.manifest = manifest.Manifest(self.schema)

        answered = self.run_verb("proof", "sealed")

        self.assertEqual(answered["result"], "failed")
        self.assertIn("no age credential", answered["reason"])

    def test_closed_vault_probe_handles_secret_and_public_sealed_outputs(self):
        self.run_verb("apply", "sealed")
        hidden = self.root / "closed-private"
        self.home.private.rename(hidden)
        try:
            secret_probed = self.run_verb("probe", "sealed")
            self.assertIsNone(secret_probed["facts"]["exists"])
            self.assertEqual(secret_probed["findings"], [])
        finally:
            hidden.rename(self.home.private)

        # Public-class output sealed from secret-class material stays readable and emits
        # an info finding rather than a false currency warning when the vault is closed.
        self.schema["outputs"]["sealed"]["class"] = "public"
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "sealed")
        shutil.rmtree(self.home.private)

        public_probed = self.run_verb("probe", "sealed")
        self.assertTrue(public_probed["facts"]["exists"])
        self.assertEqual(public_probed["findings"][0]["level"], "info")
        self.assertEqual(
            public_probed["findings"][0]["name"], "vault-closed-secret-unread"
        )

    def test_recover_describes_the_blob_without_naming_cryptid(self):
        self.run_verb("apply", "sealed")
        steps = self.run_verb("recover", "sealed")["steps"]
        document = "\n".join(
            step["title"]
            + " "
            + step["body"]
            + " ".join(shlex.join(command["argv"]) for command in step["commands"])
            for step in steps
        )

        self.assertIn(plugin_age.constants.SEALED, document)

    def test_recover_handles_braces_in_the_home_path(self):
        root = self.root / "backup {local}"
        home = Home(root)
        home.create()
        home.private.mkdir()
        with generations.stage(home.artifact("secret", "age", "sealed")) as stage:
            (stage.path / plugin_age.constants.SEALED).touch()
        request = self.request("recover", "sealed")
        request["home"]["root"] = str(root)

        where, use = plugin_age.mechanism.mechanism_recover(request)["steps"]

        self.assertIn(str(root), where["body"])
        self.assertEqual(
            use["commands"][0]["argv"][-1],
            str(stage.generation.path / plugin_age.constants.SEALED),
        )

    def test_apply_refuses_with_the_vault_closed(self):
        shutil.rmtree(self.home.private)

        with self.assertRaises(plugin_age.errors.Refused) as refusal:
            self.run_verb("apply", "sealed")

        self.assertIn("vault is closed", str(refusal.exception))

    def test_core_resolves_and_dispatches_an_output(self):
        self.on_path()
        target = self.manifest.resolve("sealed")

        self.assertEqual(target.kind, "outputs")
        self.assertEqual(target.plugin, "age")

        applied = plugins.ask("apply", target, self.manifest, self.home)

        self.assertTrue((self.sealed().path / plugin_age.constants.SEALED).is_file())
        self.assertEqual(applied.actions[0].kind, "derived")


class Tool(unittest.TestCase):
    """The PIV-landing half of this module's tool surface (task 04): `ykman`,
    `age-plugin-yubikey`, and the stdin mechanism `ykman` takes a PIN or management key
    through -- mirrors `test_plugin_yubikey.py`'s own `Tool` class, for the tool it wraps
    the same way."""

    def test_age_plugin_yubikey_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value=b"ok") as run:
            self.assertEqual(
                tool.age_plugin_yubikey("--identity", "--serial", "1"), b"ok"
            )

        run.assert_called_once_with(
            ["age-plugin-yubikey", "--identity", "--serial", "1"]
        )

    def test_run_stdin_feeds_lines_in_order_and_never_on_argv(self):
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"ok"

            tool.run_stdin(
                ["ykman", "piv", "keys", "generate"], ["123456", "management"]
            )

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
                tool.run(tool.ykman_invocation("piv", "info"))

        self.assertIn("no device found", str(refusal.exception))

    def test_run_stdin_rejects_newlines_and_redacts_secrets_on_failure(self):
        with self.assertRaisesRegex(Refused, "newlines"):
            tool.run_stdin(["ykman"], ["123\n456"])
        with patch("subprocess.run") as run:
            run.return_value.returncode = 1
            run.return_value.stdout = b""
            run.return_value.stderr = b"wrong pin 123456\n"
            with self.assertRaises(Refused) as refusal:
                tool.run_stdin(["ykman"], ["123456"])
        self.assertNotIn("123456", str(refusal.exception))
        self.assertIn("[redacted]", str(refusal.exception))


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


LANDING_DEVICE = "yubikey-primary"
LANDING_SERIAL = "1234567"
LANDING_SLOT = "82"
LANDING_CREDENTIAL = "alice/card-encrypt"
LANDING_NAME = f"{LANDING_CREDENTIAL}/{LANDING_DEVICE}"

# A real `ykman piv keys generate -a eccp256 ... -F pem -` PEM: a genuine P-256 SPKI
# (`openssl ecparam -name prime256v1 -genkey`, then `openssl ec -pubout -conv_form
# uncompressed`), not a byte string invented to look like one -- `p256.uncompressed_point`
# parses real ASN.1 framing, and a fake would only prove this test agrees with itself.
LANDING_PUBKEY_DER = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004b23cccd785b923a5c22caced2fe4"
    "f11b45561b58e0f7200e44c2e38dec2bb80f4e6767eed0e409e6c6c333308d1dfed0e648019a176ddbd"
    "9d24ac9c911d6da91"
)


def landing_pubkey_pem() -> bytes:
    encoded = base64.b64encode(LANDING_PUBKEY_DER).decode()
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + "\n".join(lines)
        + "\n-----END PUBLIC KEY-----\n"
    ).encode()


def landing_expected() -> tuple[str, str]:
    """The stub and recipient this plugin's own `p256`/`bech32` modules derive from
    `landing_pubkey_pem()`, for a landing on `LANDING_SLOT` of `LANDING_SERIAL` -- computed
    through this plugin's own code, not hand-encoded, because what these tests check is
    that `landing.py` calls that code correctly, not that Bech32 itself is right (`bech32`
    and `p256`'s own tests, checked against a real `bech32` crate and `openssl`, own that)."""
    point = plugin_age.p256.uncompressed_point(landing_pubkey_pem())
    compressed = plugin_age.p256.compress(point)
    stub = plugin_age.p256.stub(int(LANDING_SERIAL), int(LANDING_SLOT, 16), compressed)
    recipient = plugin_age.p256.recipient(compressed)
    return stub, recipient


class PivTerminal(unittest.TestCase):
    def test_failed_pty_allocation_closes_the_ciphertext_descriptor(self):
        fd = os.memfd_create("test-age-ciphertext")
        try:
            with (
                patch.object(terminal.os, "memfd_create", return_value=fd),
                patch.object(terminal.pty, "openpty", side_effect=OSError("no PTY")),
                self.assertRaisesRegex(Refused, "no PTY"),
            ):
                terminal.decrypt("unused", b"disposable ciphertext", None, "1")
            with self.assertRaises(OSError):
                os.fstat(fd)
        finally:
            with suppress(OSError):
                os.close(fd)

    def test_process_exit_during_cleanup_does_not_hide_the_original_error(self):
        fd = os.memfd_create("test-age-ciphertext")
        pair = terminal.pty.openpty()
        try:
            with (
                patch.object(terminal.os, "memfd_create", return_value=fd),
                patch.object(terminal.pty, "openpty", return_value=pair),
                patch.object(terminal.subprocess, "Popen") as popen,
                patch.object(terminal.os, "killpg", side_effect=ProcessLookupError),
                patch.object(
                    terminal.selectors,
                    "DefaultSelector",
                    side_effect=OSError("selector failed"),
                ),
                self.assertRaisesRegex(Refused, "selector failed"),
            ):
                popen.return_value.poll.return_value = None
                terminal.decrypt("unused", b"disposable ciphertext", None, "1")
            for descriptor in (fd, *pair):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
        finally:
            for descriptor in (fd, *pair):
                with suppress(OSError):
                    os.close(descriptor)

    def test_short_writes_are_retried(self):
        reader, writer = os.pipe()
        write = os.write
        try:
            with patch.object(
                terminal.os, "write", side_effect=lambda fd, data: write(fd, data[:2])
            ):
                terminal._write_all(writer, b"one complete write")
            self.assertEqual(os.read(reader, 100), b"one complete write")
        finally:
            os.close(reader)
            os.close(writer)


class PivPublicKey(unittest.TestCase):
    def test_requires_the_curve_identifier_not_just_the_point_size(self):
        # SM2 has the same point and OID lengths as P-256.
        p256_oid = bytes.fromhex("2a8648ce3d030107")
        sm2_oid = bytes.fromhex("2a811ccf5501822d")
        other_curve = LANDING_PUBKEY_DER.replace(p256_oid, sm2_oid, 1)
        pem = (
            b"-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(other_curve)
            + b"\n-----END PUBLIC KEY-----"
        )
        with self.assertRaisesRegex(Refused, "not an uncompressed P-256"):
            plugin_age.p256.uncompressed_point(pem)

    def test_malformed_pem_and_out_of_range_stub_are_refusals(self):
        malformed = b"-----BEGIN PUBLIC KEY-----\n\xff\n-----END PUBLIC KEY-----"
        with self.assertRaisesRegex(Refused, "invalid base64"):
            plugin_age.p256.uncompressed_point(malformed)
        with self.assertRaisesRegex(Refused, "32-bit serial"):
            plugin_age.p256.stub(2**32, 0x82, b"")
        with self.assertRaisesRegex(Refused, "8-bit slot"):
            plugin_age.p256.stub(123, 0x100, b"")
        with self.assertRaisesRegex(Refused, "33-byte compressed"):
            plugin_age.p256.stub(123, 0x82, b"\x04" + b"\x00" * 32)
        with self.assertRaisesRegex(Refused, "33-byte compressed"):
            plugin_age.p256.recipient(b"short")


def identity_metadata(
    stub: str, recipient: str, pin_policy="Once", touch_policy="Cached"
) -> bytes:
    """`age-plugin-yubikey --identity`'s own printed shape (`i18n/en-US/
    age_plugin_yubikey.ftl`'s `yubikey-identity`/`yubikey-metadata`), close enough for
    `landing.observe`'s regexes to read -- not a byte-exact transcript of a real run."""
    return (
        f"#       Serial: {LANDING_SERIAL}, Slot: 1\n"
        "#         Name: age-plugin-yubikey\n"
        "#      Created: 2026-08-28T00:00:00Z\n"
        f"#   PIN policy: {pin_policy}\n"
        f"# Touch policy: {touch_policy}\n"
        f"#    Recipient: {recipient}\n"
        f"{stub}\n"
    ).encode()


def landing_schema() -> dict:
    """Built by hand, the way `test_plugin_pgp.py`'s own `landing_schema` is -- Nix cannot
    run inside a unit test, and this shape is what `manifest.Manifest.resolve` expects
    regardless of which evaluator produced it."""
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "devices": {
            LANDING_DEVICE: {"meta": {"description": ""}, "serial": LANDING_SERIAL}
        },
        "credentials": {
            LANDING_CREDENTIAL: {
                "type": "age",
                "purpose": "encryption",
                "policy": {"maxExposure": "hardware"},
                "config": {"algorithm": "x25519"},
            }
        },
        "landings": {
            LANDING_NAME: {
                "type": "age",
                "credential": LANDING_CREDENTIAL,
                "device": LANDING_DEVICE,
                "recipe": "generate-on-card",
                "serial": LANDING_SERIAL,
                "config": {
                    "type": "tag",
                    "slot": LANDING_SLOT,
                    "pinPolicy": "once",
                    "touchPolicy": "cached",
                },
            }
        },
    }


class Landing(unittest.TestCase):
    """`landings`-kind `plan`/`apply`/`probe`, driven against mocked `tool.run_stdin`/
    `.age_plugin_yubikey` -- there is no hardware double reachable from a unit run
    (`plugin_age.landing`'s own module docstring: the PIV responder's GENERATE is still a
    stub), the same idiom `test_plugin_pgp.py`'s own `Landing` class uses for `oct`.
    """

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)
        # Synthetic slot metadata cannot perform cryptography. Tests below separately
        # force gate failure and check that no generation or record is published.
        proof = patch.object(
            plugin_age.roundtrip, "round_trip", return_value=(True, "boundary proof")
        )
        self.proof = proof.start()
        self.addCleanup(proof.stop)

        from yubikit.core.smartcard import SW, ApduError

        self.enterContext(patch("cryptid.cards.connect_yubikey"))
        self.session = self.enterContext(patch("yubikit.piv.PivSession")).return_value
        self.no_key = ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
        self.session.get_object.side_effect = ApduError(b"", SW.FILE_NOT_FOUND)

    def test_certificate_only_slot_is_not_available_for_generation(self):
        self.home.private.mkdir(exist_ok=True)
        self.session.get_slot_metadata.side_effect = self.no_key
        self.session.get_object.side_effect = None
        for data in (b"", b"not a certificate"):
            self.session.get_object.return_value = data
            for verb in ("plan", "apply"):
                with (
                    self.subTest(data=data, verb=verb),
                    patch.object(plugin_age.tool, "run_stdin") as mutate,
                    self.assertRaisesRegex(Refused, "certificate data"),
                ):
                    self.run_verb(verb, {})
                mutate.assert_not_called()

    def test_key_and_object_absence_statuses_are_not_interchangeable(self):
        from yubikit.core.smartcard import SW, ApduError

        self.home.private.mkdir(exist_ok=True)

        for metadata, obj in (
            (ApduError(b"", SW.FILE_NOT_FOUND), ApduError(b"", SW.FILE_NOT_FOUND)),
            (self.no_key, self.no_key),
        ):
            self.session.get_slot_metadata.side_effect = metadata
            self.session.get_object.side_effect = obj
            with self.assertRaisesRegex(Refused, "no generation is authorized"):
                self.run_verb("plan")

    def test_failed_adoption_proof_publishes_neither_half_nor_record(self):
        self.home.private.mkdir(exist_ok=True)
        stub, recipient = landing_expected()
        self.proof.return_value = (False, "decryption failed")
        with (
            self.mock_identity(present=True, stub=stub, recipient=recipient),
            self.assertRaisesRegex(Refused, "before publication"),
        ):
            self.run_verb("apply")
        for side in ("secret", "public"):
            self.assertIsNone(
                generations.current(self.home.artifact(side, "age", LANDING_NAME))
            )
        self.assertFalse(
            (
                self.home.artifact("public", "age", LANDING_NAME)
                / plugin_age.landing.LANDING_RECORD
            ).exists()
        )
        self.assertEqual(self.proof.call_args.kwargs["pin"], "123456")
        self.assertEqual(self.proof.call_args.kwargs["serial"], LANDING_SERIAL)

    def test_failed_generation_proof_keeps_hardware_warning_and_publishes_nothing(self):
        self.home.private.mkdir(exist_ok=True)
        stub, recipient = landing_expected()
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.piv.management-key": b"010203040506070801020304050607080102030405060708",
                f"pin:{LANDING_DEVICE}.piv.pin": b"123456",
            }
        )

        def fail(identity, actual_recipient, **options):
            self.assertEqual(identity.read_text().strip(), stub)
            self.assertEqual(actual_recipient, recipient)
            self.assertEqual(options["pin"], "123456")
            return False, "decryption failed"

        self.proof.side_effect = fail
        with (
            patch.object(
                plugin_age.landing,
                "observe",
                side_effect=[
                    None,
                    {
                        "identity": stub,
                        "recipient": recipient,
                        "type": "tag",
                        "pin_policy": "Once",
                        "touch_policy": "Cached",
                    },
                ],
            ),
            patch.object(
                plugin_age.tool, "run_stdin", side_effect=[landing_pubkey_pem(), b""]
            ) as mutate,
            self.assertRaisesRegex(Refused, "slot may already have changed"),
        ):
            self.run_verb("apply", secrets)
        self.assertEqual(mutate.call_count, 2)
        for side in ("secret", "public"):
            self.assertIsNone(
                generations.current(self.home.artifact(side, "age", LANDING_NAME))
            )
        self.assertFalse(
            (
                self.home.artifact("public", "age", LANDING_NAME)
                / plugin_age.landing.LANDING_RECORD
            ).exists()
        )

    def request(self, verb: str, secrets: dict | None = None) -> dict:
        target = self.manifest.resolve(LANDING_NAME)
        encoded = plugins.request(verb, target, self.manifest, self.home, secrets or {})
        return json.loads(encoded)

    def run_verb(self, verb: str, secrets: dict | None = None) -> dict:
        if verb == "apply" and secrets is None:
            secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.piv.pin": b"123456"})
        return plugin_age.verbs.VERBS[verb](self.request(verb, secrets))

    @contextmanager
    def mock_identity(self, present: bool, stub: str = "", recipient: str = ""):
        def answer(*args):
            if present:
                return identity_metadata(stub, recipient)
            raise Refused("SlotHasNoIdentity")

        with (
            patch.object(
                self.session,
                "get_slot_metadata",
                side_effect=[object() if present else self.no_key],
            ),
            patch.object(
                plugin_age.tool, "age_plugin_yubikey", side_effect=answer
            ) as identity,
        ):
            yield identity

    def seed_record(self, stub: str, recipient: str) -> None:
        # `landing.json` lives beside the generations, not inside one -- a
        # generation with `recipient.txt` alone is what `path` requires to answer for the
        # `.public` side.
        box = self.home.artifact("public", "age", LANDING_NAME)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.landing.RECIPIENT).write_text(recipient + "\n")
            staged.commit()

        (box / plugin_age.landing.LANDING_RECORD).write_text(
            json.dumps(
                {
                    "identity": stub,
                    "recipient": recipient,
                    "type": "tag",
                    "pin_policy": "Once",
                    "touch_policy": "Cached",
                }
            )
        )

    def test_slot_ui_converts_the_piv_byte_to_a_one_based_index(self):
        self.assertEqual(plugin_age.landing.slot_ui("82"), "1")
        self.assertEqual(plugin_age.landing.slot_ui("95"), "20")

    def test_subject_is_never_the_plugins_own(self):
        subject = plugin_age.landing.subject_for(LANDING_NAME)
        self.assertNotIn("age-plugin-yubikey", subject)

    def test_empty_slot_generation_discloses_the_hardware_write(self):
        self.home.private.mkdir(exist_ok=True)
        with self.mock_identity(present=False):
            planned = self.run_verb("plan")

        self.assertEqual(planned["actions"][0]["kind"], "generative")
        self.assertTrue(planned["actions"][0]["destructive"])
        self.assertIn(
            {"pin": f"{LANDING_DEVICE}.piv.management-key"}, planned["requires"]
        )
        self.assertIn({"pin": f"{LANDING_DEVICE}.piv.pin"}, planned["requires"])

    def test_closed_vault_defers_planning_without_inspecting_the_slot(self):
        with patch.object(
            plugin_age.landing, "observe", side_effect=AssertionError("no card access")
        ):
            answer = self.run_verb("plan")
        self.assertEqual(answer, {"requires": ["vault-unlocked"], "actions": []})

    def test_a_prior_applet_reset_prevents_adopting_the_key_it_wipes(self):
        self.home.private.mkdir()
        stub, recipient = landing_expected()
        request = self.request("plan")
        request["prior_destructive"] = [f"{LANDING_DEVICE}.piv"]

        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            planned = plugin_age.landing.landing_plan(request)

        self.assertEqual(planned["actions"][0]["kind"], "generative")
        self.assertIn("generate", planned["actions"][0]["summary"])
        self.assertIn({"pin": f"{LANDING_DEVICE}.piv.pin"}, planned["requires"])

    def test_reset_batch_regenerates_a_retained_landing_after_confirmed_reset(self):
        from cryptid import cli, roles, vault
        from cryptid.plugin_yubikey import provision, verbs as yubikey
        from test_dispatch import Container

        self.home.private.mkdir()
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        name = f"{LANDING_DEVICE}.piv"
        values = {"pin": "123456", "management-key": "0102030405060708" * 3}
        self.schema["deviceSecrets"] = {
            name: {
                "type": "yubikey",
                "class": "secret",
                "device": LANDING_DEVICE,
                "applet": "piv",
                "serial": LANDING_SERIAL,
                "pins": {
                    role: {"command": ["echo", value]} for role, value in values.items()
                },
            }
        }
        model = manifest.Manifest(self.schema)
        container = Container(self.home, is_open=True)
        container.container.write_text("synthetic vault")
        with generations.stage(self.home.vault_directory) as staged:
            (staged.path / container.filename).write_text("synthetic vault")
        vault.record_lineage(self.home, container)
        # A retained landing may predate provisioning this applet in this vault.
        # First provisioning still discloses the reset and must regenerate the landing.
        occupied = True

        def reset():
            nonlocal occupied
            occupied = False

        def observe(*args):
            return (
                {
                    "identity": stub,
                    "recipient": recipient,
                    "type": "tag",
                    "pin_policy": "Once",
                    "touch_policy": "Cached",
                }
                if occupied
                else None
            )

        writes = []

        def generate(argv, lines):
            nonlocal occupied
            writes.append(argv)
            if "keys" in argv:
                self.assertFalse(occupied)
                occupied = True
                return landing_pubkey_pem()
            return b""

        def dispatch(
            verb,
            target,
            model,
            home,
            secrets=None,
            promised=(),
            prior_destructive=(),
            **kwargs,
        ):
            if verb == "card-present":
                self.assertEqual(target.attributes["serial"], LANDING_SERIAL)
                return {"state": "present"}
            module = yubikey if target.kind == "deviceSecrets" else plugin_age.verbs
            named, descriptors = plugins.deliver(secrets or {})
            delivered = {name: os.dup(fd) for name, fd in named.items()}
            try:
                request = json.loads(
                    plugins.request(
                        verb,
                        target,
                        model,
                        home,
                        delivered,
                        promised,
                        prior_destructive,
                        **kwargs,
                    )
                )
                return module.VERBS[verb](request)
            finally:
                for descriptor in descriptors:
                    os.close(descriptor)

        with (
            patch.object(cli.Manifest, "read", return_value=model),
            patch.object(cli, "open_vault", return_value=container),
            patch.object(cli, "refresh"),
            patch("cryptid.selftest.exercise", return_value=[]),
            patch.object(plugins, "call", side_effect=dispatch),
            patch.object(
                plugins,
                "described",
                side_effect=lambda typ, home: (
                    yubikey.describe({})
                    if typ == "yubikey"
                    else plugin_age.verbs.describe({})
                ),
            ),
            patch.object(yubikey, "_identifier", return_value=LANDING_SERIAL),
            patch.object(
                provision, "commands", return_value=[reset, lambda: None, lambda: None]
            ),
            patch.object(plugin_age.landing, "observe", side_effect=observe),
            patch.object(plugin_age.tool, "run_stdin", side_effect=generate),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                cli.run_apply(self.home, [LANDING_NAME, name], assume_yes=True), 0
            )
        self.assertEqual(len(writes), 2)
        secret = generations.current(self.home.artifact("secret", "age", LANDING_NAME))
        self.assertEqual(
            (secret.path / plugin_age.constants.IDENTITY).read_text().strip(), stub
        )
        self.assertEqual(
            roles.current(
                self.home.artifact("secret", "yubikey", f"{LANDING_DEVICE}/piv"),
                serial=LANDING_SERIAL,
                applet="piv",
            ),
            values,
        )

    def test_transport_failure_never_authorizes_generation(self):
        with (
            patch.object(
                self.session,
                "get_slot_metadata",
                side_effect=OSError("transport failed"),
            ),
            patch.object(plugin_age.tool, "run_stdin") as mutate,
            self.assertRaisesRegex(Refused, "no generation is authorized"),
        ):
            self.run_verb("apply")
        mutate.assert_not_called()

    def test_occupied_slot_with_an_unreadable_certificate_refuses_replacement(self):
        for printed in (Refused("SlotHasNoIdentity"), b"unrecognized certificate"):
            with (
                self.subTest(printed=printed),
                patch.object(self.session, "get_slot_metadata", return_value=object()),
                patch.object(
                    plugin_age.tool, "age_plugin_yubikey", side_effect=[printed]
                ),
                patch.object(plugin_age.tool, "run_stdin") as mutate,
                self.assertRaisesRegex(Refused, "occupied"),
            ):
                self.run_verb("apply")
            mutate.assert_not_called()

    def test_vanished_recorded_key_requires_investigation(self):
        self.home.private.mkdir()
        self.seed_record(*landing_expected())
        with (
            self.mock_identity(present=False),
            self.assertRaisesRegex(Refused, "investigation"),
        ):
            self.run_verb("plan")

    def test_a_slot_already_recorded_and_matching_is_a_noop(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        self.home.private.mkdir(exist_ok=True)
        with generations.stage(
            self.home.artifact("secret", "age", LANDING_NAME)
        ) as staged:
            (staged.path / plugin_age.constants.IDENTITY).write_text(stub + "\n")
            staged.commit()

        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            applied = self.run_verb("apply")

        self.assertEqual(applied["actions"], [])

    def test_matching_record_repairs_missing_payloads_without_hardware_writes(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        self.home.private.mkdir(exist_ok=True)
        public = generations.current(self.home.artifact("public", "age", LANDING_NAME))
        (public.path / plugin_age.landing.RECIPIENT).unlink()
        with (
            self.mock_identity(present=True, stub=stub, recipient=recipient),
            patch.object(plugin_age.tool, "run_stdin") as mutate,
        ):
            result = self.run_verb("apply")
        mutate.assert_not_called()
        self.assertIn("adopted", result["actions"][0]["summary"])
        repaired = generations.current(
            self.home.artifact("public", "age", LANDING_NAME)
        )
        self.assertEqual(
            (repaired.path / plugin_age.landing.RECIPIENT).read_text().strip(),
            recipient,
        )

    def test_matching_identity_does_not_hide_declared_policy_changes(self):
        self.home.private.mkdir()
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        self.schema["landings"][LANDING_NAME]["config"]["touchPolicy"] = "always"
        self.manifest = manifest.Manifest(self.schema)
        for verb in ("plan", "apply"):
            with (
                self.subTest(verb=verb),
                self.mock_identity(present=True, stub=stub, recipient=recipient),
                self.assertRaisesRegex(Refused, "explicit native key replacement"),
            ):
                self.run_verb(verb)

    def test_a_populated_slot_with_no_record_is_adopted_without_regenerating(self):
        self.home.private.mkdir(exist_ok=True)
        stub, recipient = landing_expected()

        with (
            self.mock_identity(present=True, stub=stub, recipient=recipient),
            patch.object(plugin_age.tool, "run_stdin") as run_stdin,
        ):
            applied = self.run_verb("apply")

        run_stdin.assert_not_called()
        self.assertIn("adopted", applied["actions"][0]["summary"])

        record = json.loads(
            (
                self.home.artifact("public", "age", LANDING_NAME)
                / plugin_age.landing.LANDING_RECORD
            ).read_text()
        )
        self.assertEqual(record["identity"], stub)

        secret_gen = generations.current(
            self.home.artifact("secret", "age", LANDING_NAME)
        )
        public_gen = generations.current(
            self.home.artifact("public", "age", LANDING_NAME)
        )
        self.assertEqual(secret_gen.written, public_gen.written)
        stub_file = secret_gen.path / plugin_age.constants.IDENTITY
        self.assertEqual(stub_file.read_text().strip(), stub)

        # `verbs.export` reads this straight off the public generation -- without it,
        # `export` refuses every landing that has ever been adopted.
        recipient_file = (
            generations.current(self.home.artifact("public", "age", LANDING_NAME)).path
            / plugin_age.landing.RECIPIENT
        )
        self.assertEqual(recipient_file.read_text().strip(), recipient)

    def test_a_recorded_identity_disagreeing_with_the_card_is_drifted_not_healed(self):
        stub, recipient = landing_expected()
        self.seed_record("AGE-PLUGIN-YUBIKEY-1STALE", "age1yubikey1stale")

        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            with self.assertRaises(Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("investigation", str(refusal.exception))

    def test_apply_generates_authenticating_with_the_management_key_before_the_pin(
        self,
    ):
        self.home.private.mkdir(exist_ok=True)
        stub, recipient = landing_expected()
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.piv.management-key": b"010203040506070801020304050607080102030405060708",
                f"pin:{LANDING_DEVICE}.piv.pin": b"123456",
            }
        )

        calls = []
        # The card only starts reporting an identity once `ykman` has actually run, the
        # way real hardware would -- a single mock with a call-order-sensitive
        # `side_effect`, not two statically-nested `mock_identity`s, which would leave
        # only the innermost one active for the whole `apply` and never exercise the
        # "generate" shape `_decide` is supposed to see first.
        generated = False

        def run_stdin(argv, lines):
            nonlocal generated
            calls.append((argv, lines))
            if "keys" in argv:
                generated = True
                return landing_pubkey_pem()
            return b""

        def identity(*args):
            if generated:
                return identity_metadata(stub, recipient)
            raise Refused("SlotHasNoIdentity")

        with (
            patch.object(
                self.session,
                "get_slot_metadata",
                side_effect=[self.no_key, object()],
            ),
            patch.object(plugin_age.tool, "age_plugin_yubikey", side_effect=identity),
            patch.object(plugin_age.tool, "run_stdin", side_effect=run_stdin),
        ):
            applied = self.run_verb("apply", secrets)

        self.assertEqual(len(calls), 2)
        for argv, lines in calls:
            self.assertEqual(
                lines, ["010203040506070801020304050607080102030405060708", "123456"]
            )
        self.assertIn("keys", calls[0][0])
        self.assertIn("certificates", calls[1][0])

        self.assertEqual(applied["observed"]["identity"], stub)
        self.assertTrue(applied["actions"][0]["destructive"])

        secret_gen = generations.current(
            self.home.artifact("secret", "age", LANDING_NAME)
        )
        public_gen = generations.current(
            self.home.artifact("public", "age", LANDING_NAME)
        )
        self.assertEqual(secret_gen.written, public_gen.written)
        stub_file = secret_gen.path / plugin_age.constants.IDENTITY
        self.assertEqual(stub_file.read_text().strip(), stub)

        # `verbs.export` reads this straight off the public generation -- without it,
        # `export` refuses every landing that has ever been minted.
        recipient_file = (
            generations.current(self.home.artifact("public", "age", LANDING_NAME)).path
            / plugin_age.landing.RECIPIENT
        )
        self.assertEqual(recipient_file.read_text().strip(), recipient)

    def test_apply_refuses_a_derived_stub_mismatch(self):
        self.home.private.mkdir(exist_ok=True)
        wrong_stub, wrong_recipient = "AGE-PLUGIN-YUBIKEY-1WRONG", "age1yubikey1wrong"
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.piv.management-key": b"010203040506070801020304050607080102030405060708",
                f"pin:{LANDING_DEVICE}.piv.pin": b"123456",
            }
        )

        generated = False

        def run_stdin(argv, lines):
            nonlocal generated
            if "keys" in argv:
                generated = True
                return landing_pubkey_pem()
            return b""

        def identity(*args):
            if generated:
                return identity_metadata(wrong_stub, wrong_recipient)
            raise Refused("SlotHasNoIdentity")

        with (
            patch.object(
                self.session,
                "get_slot_metadata",
                side_effect=[self.no_key, object()],
            ),
            patch.object(plugin_age.tool, "age_plugin_yubikey", side_effect=identity),
            patch.object(plugin_age.tool, "run_stdin", side_effect=run_stdin),
        ):
            with self.assertRaises(Refused) as refusal:
                self.run_verb("apply", secrets)

        self.assertIn("mismatch", str(refusal.exception))

    def test_apply_refuses_a_touch_policy_that_the_card_did_not_keep(self):
        self.home.private.mkdir(exist_ok=True)
        stub, recipient = landing_expected()
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.piv.management-key": b"010203040506070801020304050607080102030405060708",
                f"pin:{LANDING_DEVICE}.piv.pin": b"123456",
            }
        )

        def run_stdin(argv, lines):
            if "keys" in argv:
                return landing_pubkey_pem()
            return b""

        with (
            patch.object(
                self.session,
                "get_slot_metadata",
                side_effect=[self.no_key, object()],
            ),
            patch.object(
                plugin_age.tool,
                "age_plugin_yubikey",
                side_effect=[
                    identity_metadata(stub, recipient, touch_policy="Always"),
                ],
            ),
            patch.object(plugin_age.tool, "run_stdin", side_effect=run_stdin),
            self.assertRaises(Refused) as refusal,
        ):
            self.run_verb("apply", secrets)

        self.assertIn("touch policy", str(refusal.exception))

    def test_probe_reports_unobservable_policy_drift_without_attestation(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)

        def answer(*args):
            return (
                f"#       Serial: {LANDING_SERIAL}, Slot: 1\n"
                f"#    Recipient: {recipient}\n"
                f"{stub}\n"
            ).encode()

        with (
            patch.object(self.session, "get_slot_metadata", return_value=object()),
            patch.object(plugin_age.tool, "age_plugin_yubikey", side_effect=answer),
        ):
            probed = self.run_verb("probe")

        messages = [finding["message"] for finding in probed["findings"]]
        self.assertTrue(any("unobservable" in message for message in messages))

    def test_probe_reports_ok_when_recorded_and_observed_agree(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)

        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            probed = self.run_verb("probe")

        levels = {finding["level"] for finding in probed["findings"]}
        self.assertIn("ok", levels)
        self.assertTrue(probed["facts"]["exists"])

    def test_probe_reports_a_landing_record_without_its_generation(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        box = self.home.artifact("public", "age", LANDING_NAME)
        shutil.rmtree(generations.current(box).path)

        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            probed = self.run_verb("probe")

        self.assertTrue(probed["facts"]["exists"])
        self.assertIsNone(probed["observed"]["generation"])
        self.assertIn("age-landing-orphaned", {f["name"] for f in probed["findings"]})

    def test_card_credential_reads_its_landing_without_the_token(self):
        self.home.private.mkdir()
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        self.schema["landings"][LANDING_NAME]["artifacts"] = {
            "public": {"class": "public", "payload": "recipient.txt"}
        }
        target = self.manifest.resolve(f"{LANDING_CREDENTIAL}.public")

        def ask(verb):
            return plugin_age.verbs.VERBS[verb](
                json.loads(plugins.request(verb, target, self.manifest, self.home, {}))
            )

        with patch.object(
            plugin_age.landing, "observe", side_effect=AssertionError("token access")
        ):
            observed = ask("probe")
            self.assertTrue(observed["facts"]["exists"])
            self.assertEqual(observed["observed"]["algorithm"], "p256")
            self.assertFalse(any(f["level"] == "problem" for f in observed["findings"]))
            public_gen = generations.current(
                self.home.artifact("public", "age", LANDING_NAME)
            )
            self.assertEqual(
                (public_gen.path / "recipient.txt").read_text().strip(), recipient
            )
            self.assertIn(
                str(public_gen.path / "recipient.txt"),
                ask("recover")["steps"][0]["body"],
            )

    def test_landing_plan_deduplicates_pin_but_not_cached_operations(self):
        self.home.private.mkdir(exist_ok=True)
        for policy in ("always", "cached", "never"):
            with self.subTest(policy=policy), self.mock_identity(present=False):
                self.schema["landings"][LANDING_NAME]["config"]["touchPolicy"] = policy
                self.manifest = manifest.Manifest(self.schema)
                needs = self.run_verb("plan")["requires"]
                self.assertEqual(
                    needs[:4],
                    [
                        "vault-unlocked",
                        {"card-present": LANDING_DEVICE},
                        {"pin": f"{LANDING_DEVICE}.piv.management-key"},
                        {"pin": f"{LANDING_DEVICE}.piv.pin"},
                    ],
                )
                self.assertEqual(
                    [
                        (r["touch"]["operation"], r["touch"]["policy"])
                        for r in needs[4:]
                    ],
                    []
                    if policy == "never"
                    else [
                        ("age.piv.self-sign", policy),
                        ("age.piv.decrypt", policy),
                    ],
                )

    def test_pin_policy_never_never_passes_pin_to_roundtrip_proof(self):
        self.home.private.mkdir(exist_ok=True)
        self.schema["landings"][LANDING_NAME]["config"]["pinPolicy"] = "never"
        self.manifest = manifest.Manifest(self.schema)
        stub, recipient = landing_expected()
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.piv.management-key": b"010203040506070801020304050607080102030405060708",
                f"pin:{LANDING_DEVICE}.piv.pin": b"123456",
            }
        )
        with (
            patch.object(
                plugin_age.landing,
                "observe",
                side_effect=[
                    None,
                    {
                        "identity": stub,
                        "recipient": recipient,
                        "type": "tag",
                        "pin_policy": "Never",
                        "touch_policy": "Cached",
                    },
                ],
            ),
            patch.object(
                plugin_age.tool,
                "run_stdin",
                side_effect=[landing_pubkey_pem(), b""],
            ),
        ):
            self.run_verb("apply", secrets)
        self.assertIsNone(self.proof.call_args.kwargs["pin"])

    def test_check_landing_scope_validates_serial_slot_and_subject_before_mutation(
        self,
    ):
        bad_serial = copy.deepcopy(self.schema)
        bad_serial["landings"][LANDING_NAME]["serial"] = str(2**32)
        with self.assertRaisesRegex(Refused, "serial"):
            plugin_age.landing.check_landing_scope(
                {
                    "name": LANDING_NAME,
                    "attributes": bad_serial["landings"][LANDING_NAME],
                },
                bad_serial,
            )

        bad_slot = copy.deepcopy(self.schema)
        bad_slot["landings"][LANDING_NAME]["config"]["slot"] = "9a"
        with self.assertRaisesRegex(Refused, "slot"):
            plugin_age.landing.check_landing_scope(
                {
                    "name": LANDING_NAME,
                    "attributes": bad_slot["landings"][LANDING_NAME],
                },
                bad_slot,
            )

        with self.assertRaisesRegex(Refused, "Common Name"):
            plugin_age.landing.check_landing_scope(
                {
                    "name": "bad,name=cn",
                    "attributes": self.schema["landings"][LANDING_NAME],
                },
                self.schema,
            )

    def test_probe_absent_token_returns_exists_none_and_checks_local_orphan(self):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        box = self.home.artifact("public", "age", LANDING_NAME)
        shutil.rmtree(generations.current(box).path)

        with patch.object(
            plugin_age.landing, "observe", side_effect=Refused("no token")
        ):
            probed = self.run_verb("probe")

        self.assertIsNone(probed["facts"]["exists"])
        self.assertIn("age-landing-orphaned", {f["name"] for f in probed["findings"]})

    def test_probe_checks_recipient_file_orphan_vanished_and_policy_incompatible_adopt(
        self,
    ):
        stub, recipient = landing_expected()
        self.seed_record(stub, recipient)
        box = self.home.artifact("public", "age", LANDING_NAME)
        (generations.current(box).path / plugin_age.constants.RECIPIENT).write_text(
            "age1yubikey1other\n"
        )
        with self.mock_identity(present=True, stub=stub, recipient=recipient):
            probed = self.run_verb("probe")
        self.assertIn("age-landing-mismatch", {f["name"] for f in probed["findings"]})

        # Orphaned record with empty slot reports both orphaned and vanished.
        shutil.rmtree(generations.current(box).path)
        with self.mock_identity(present=False):
            probed = self.run_verb("probe")
        names = {f["name"] for f in probed["findings"]}
        self.assertEqual(names, {"age-landing-orphaned", "age-landing-vanished"})

        # Unrecorded slot with incompatible policy does not claim apply will adopt.
        (box / plugin_age.landing.LANDING_RECORD).unlink()
        with (
            patch.object(self.session, "get_slot_metadata", return_value=object()),
            patch.object(
                plugin_age.tool,
                "age_plugin_yubikey",
                return_value=identity_metadata(stub, recipient, touch_policy="Always"),
            ),
        ):
            probed = self.run_verb("probe")
        finding = probed["findings"][0]
        self.assertEqual(finding["level"], "problem")
        self.assertNotIn("apply will adopt it", finding["message"])

    def test_corrupt_landing_record_refuses(self):
        box = self.home.artifact("public", "age", LANDING_NAME)
        box.mkdir(parents=True, exist_ok=True)
        (box / plugin_age.landing.LANDING_RECORD).write_text("{not json")
        with self.assertRaisesRegex(Refused, "corrupt"):
            plugin_age.landing._record(box)

    def test_landing_recipe_removes_temporary_public_pem(self):
        self.home.private.mkdir(exist_ok=True)
        steps = self.run_verb("recipe")["steps"]
        commands = [cmd["argv"] for step in steps for cmd in step["commands"]]
        self.assertTrue(
            any(
                argv[:2] == ["rm", "-f"] and argv[2].endswith("public.pem")
                for argv in commands
            )
        )


class LandingRecover(unittest.TestCase):
    """`landing_recover` reads local recorded state without requiring a live token."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)

    def request(self, verb: str) -> dict:
        target = self.manifest.resolve(LANDING_NAME)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        return json.loads(encoded)

    def run_verb(self, verb: str) -> dict:
        return plugin_age.verbs.VERBS[verb](self.request(verb))

    def seed_record(self) -> None:
        stub, recipient = landing_expected()
        box = self.home.artifact("public", "age", LANDING_NAME)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text(recipient + "\n")
            staged.commit()
        plugin_age.landing._write_landing_record(
            box,
            {
                "identity": stub,
                "recipient": recipient,
                "type": "tag",
                "pin_policy": "Once",
                "touch_policy": "Cached",
            },
        )

    def test_nothing_landed_says_so_plainly_without_token_access(self):
        with patch.object(
            plugin_age.landing, "observe", side_effect=AssertionError("no live token")
        ):
            steps = self.run_verb("recover")["steps"]

        self.assertIn("nothing here to recover", steps[0]["body"])

    def test_it_names_no_cryptid_verb_and_works_without_live_token(self):
        self.seed_record()

        with patch.object(
            plugin_age.landing, "observe", side_effect=AssertionError("no live token")
        ):
            steps = self.run_verb("recover")["steps"]
        commands = [command for step in steps for command in step["commands"]]
        self.assertTrue(commands)
        self.assertTrue(
            all(Path(command["argv"][0]).name != "cryptid" for command in commands)
        )
        rendered = json.dumps(steps)
        self.assertIn("age-plugin-yubikey", rendered)
        self.assertIn("--identity", rendered)

    def test_a_declared_recovery_pair_is_named(self):
        self.schema["credentials"][LANDING_CREDENTIAL]["meta"] = {
            "recovery": "alice/laptop-age-bg"
        }
        self.manifest = manifest.Manifest(self.schema)
        self.seed_record()

        with patch.object(
            plugin_age.landing, "observe", side_effect=AssertionError("no live token")
        ):
            rendered = json.dumps(self.run_verb("recover"))

        self.assertIn("alice/laptop-age-bg", rendered)


class PivHybridTagPq(unittest.TestCase):
    """Unit coverage for `tagpq` (ML-KEM-768 + P-256) C2SP piv-data, RFC 9925 unsigned
    certificates, v2 stubs, and landing/probe/recipe behavior."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.home.private.mkdir(exist_ok=True)
        self.schema = landing_schema()
        self.schema["credentials"][LANDING_CREDENTIAL]["config"]["algorithm"] = (
            "mlkem768x25519"
        )
        self.schema["landings"][LANDING_NAME]["config"]["type"] = "tagpq"
        self.schema["landings"][LANDING_NAME]["config"]["touchPolicy"] = "always"
        self.manifest = manifest.Manifest(self.schema)

    def request(self, verb: str, secrets: dict | None = None) -> dict:
        target = self.manifest.resolve(LANDING_NAME)
        return json.loads(
            plugins.request(verb, target, self.manifest, self.home, secrets or {})
        )

    def test_iris_roundtrip_preserves_unknown_fields_and_refuses_foreign_layout(self):
        # High-tag-number reserved TLV (tag 0xDF8101, len 2, value 0xCAFE) preserved untouched.
        foreign_field = bytes.fromhex("df810102cafe")
        initial = b"\xe1" + bytes([len(foreign_field)]) + foreign_field
        fields, existing_key = plugin_age.piv_hybrid.parse_iris(initial)
        self.assertIsNone(existing_key)
        self.assertEqual(fields, foreign_field)

        sealing_key = b"\x42" * 32
        encoded = plugin_age.piv_hybrid.encode_iris(fields, sealing_key)
        parsed_fields, parsed_key = plugin_age.piv_hybrid.parse_iris(encoded)
        self.assertEqual(parsed_key, sealing_key)
        self.assertTrue(parsed_fields.startswith(foreign_field))

        with self.assertRaisesRegex(Refused, "not in C2SP piv-data layout"):
            plugin_age.piv_hybrid.parse_iris(b"\x53\x02\xaa\xbb")

    def test_slot_data_sealing_and_foreign_object_refusal(self):
        with self.assertRaisesRegex(Refused, "foreign data"):
            plugin_age.piv_hybrid.check_slot_data_writable(b"not-piv-data")

        obj_id = plugin_age.piv_hybrid.slot_data_object_id(0x82)
        binding = b"\x11" * 32
        secret = b"\x22" * 86
        sealing_key = b"\x33" * 32

        sealed = plugin_age.piv_hybrid.encode_slot_data(
            obj_id, binding, secret, sealing_key
        )
        self.assertTrue(
            sealed.startswith(plugin_age.piv_hybrid.PIV_DATA_MAGIC + binding)
        )
        self.assertNotIn(secret, sealed)
        # Verify the binary C2SP piv-data envelope and AES-256-GCM AAD/nonce decrypt back.
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        header = plugin_age.piv_hybrid.PIV_DATA_MAGIC + binding
        rest = sealed[len(header) :]
        name_len = rest[0]
        entry_name = rest[1 : 1 + name_len]
        self.assertEqual(entry_name, plugin_age.piv_hybrid.HYBRID_ENTRY_NAME)
        entry_kind = rest[1 + name_len]
        self.assertEqual(entry_kind, 1)
        val_len = int.from_bytes(rest[2 + name_len : 4 + name_len], "big")
        val = rest[4 + name_len : 4 + name_len + val_len]
        nonce, ciphertext = val[:12], val[12:]
        aad = obj_id.to_bytes(3, "big") + binding + entry_name
        self.assertEqual(AESGCM(sealing_key).decrypt(nonce, ciphertext, aad), secret)

        unsealed = plugin_age.piv_hybrid.encode_slot_data(obj_id, binding, secret, None)
        self.assertIn(secret, unsealed)

    def test_tagpq_plan_budgets_one_touch_even_for_always_policy(self):
        with patch.object(plugin_age.landing, "observe", return_value=None):
            plan = plugin_age.verbs.VERBS["plan"](self.request("plan"))
        self.assertEqual(
            [
                r["touch"]["operation"]
                for r in plan["requires"]
                if isinstance(r, dict) and "touch" in r
            ],
            ["age.piv.decrypt"],
        )
        self.assertIn("tagpq", plan["actions"][0]["summary"])

    def test_tagpq_decide_and_probe_detect_identity_type_drift(self):
        tag_stub, tag_recipient = landing_expected()
        box = self.home.artifact("public", "age", LANDING_NAME)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text(
                tag_recipient + "\n"
            )
            staged.commit()
        plugin_age.landing._write_landing_record(
            box,
            {
                "identity": tag_stub,
                "recipient": tag_recipient,
                "type": "tag",
                "pin_policy": "Once",
                "touch_policy": "Always",
            },
        )
        observed = {
            "identity": tag_stub,
            "recipient": tag_recipient,
            "type": "tag",
            "pin_policy": "Once",
            "touch_policy": "Always",
        }
        with (
            patch.object(plugin_age.landing, "observe", return_value=observed),
            self.assertRaisesRegex(
                Refused, "reports identity type 'tag', not declared 'tagpq'"
            ),
        ):
            plugin_age.verbs.VERBS["plan"](self.request("plan"))

        with patch.object(plugin_age.landing, "observe", return_value=observed):
            probed = plugin_age.verbs.VERBS["probe"](self.request("probe"))
        self.assertIn(
            "age-type-drift",
            [finding["name"] for finding in probed["findings"]],
        )

    def test_tagpq_credential_probe_observes_mlkem768p256_algorithm(self):
        uncompressed = plugin_age.p256.uncompressed_point(landing_pubkey_pem())
        ek_pq = b"\x55" * plugin_age.p256.MLKEM768_EK_BYTES
        pq_recipient = plugin_age.p256.tagpq_recipient(ek_pq, uncompressed)
        pq_stub = plugin_age.p256.tagpq_stub(
            int(LANDING_SERIAL), int(LANDING_SLOT, 16), ek_pq, uncompressed
        )
        self.assertTrue(pq_recipient.startswith("age1tagpq1"))
        self.assertGreater(len(pq_recipient), 2000)
        self.assertTrue(pq_stub.startswith("AGE-PLUGIN-YUBIKEY-1"))
        self.assertGreater(len(pq_stub), 90)

        box = self.home.artifact("public", "age", LANDING_NAME)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text(
                pq_recipient + "\n"
            )
            staged.commit()

        cred_target = self.manifest.resolve(LANDING_CREDENTIAL)
        cred_req = json.loads(
            plugins.request("probe", cred_target, self.manifest, self.home, {})
        )
        probed = plugin_age.verbs.VERBS["probe"](cred_req)
        self.assertEqual(probed["observed"]["algorithm"], "mlkem768p256")
        self.assertEqual(
            [f["level"] for f in probed["findings"]],
            ["ok"],
        )

    def test_managed_tagpq_recipe_withholds_incompatible_generator(self):
        request = self.request("recipe")
        request["schema"]["deviceSecrets"] = {
            f"{LANDING_DEVICE}.piv": {"pins": {"management-key": {}}}
        }
        answer = plugin_age.verbs.VERBS["recipe"](request)
        self.assertIn("Library-only", json.dumps(answer))
        self.assertNotIn("--generate", json.dumps(answer))

    def test_tagpq_recipe_warns_about_management_key_and_omits_vault_auth(self):
        steps = plugin_age.verbs.VERBS["recipe"](self.request("recipe"))["steps"]
        rendered = json.dumps(steps)
        self.assertIn("--type", rendered)
        self.assertIn("tagpq", rendered)
        self.assertIn("change-management-key --protect", rendered)
        self.assertNotIn("Authenticate PIV", rendered)

    def test_unsigned_certificate_der_parses_as_rfc9925_with_critical_mlkem_extension(
        self,
    ):
        from datetime import datetime, timezone

        from cryptography import x509

        uncompressed = plugin_age.p256.uncompressed_point(landing_pubkey_pem())
        p256_spki = plugin_age.p256.spki_der(uncompressed)
        mlkem_spki = (
            plugin_age.piv_hybrid.MLKEM768_PUBLIC_PREFIX
            + b"\x77" * plugin_age.p256.MLKEM768_EK_BYTES
        )
        not_before = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        cert_der = plugin_age.piv_hybrid.unsigned_certificate_der(
            "alice/card-encrypt",
            p256_spki,
            mlkem_spki,
            serial_number=42,
            not_before=not_before,
        )
        cert = x509.load_der_x509_certificate(cert_der)
        self.assertEqual(cert.version, x509.Version.v3)
        self.assertEqual(cert.serial_number, 42)
        self.assertEqual(
            cert.signature_algorithm_oid.dotted_string, "1.3.6.1.5.5.7.6.36"
        )
        self.assertEqual(cert.signature, b"")
        self.assertEqual(cert.not_valid_before_utc, not_before)
        self.assertEqual(
            cert.not_valid_after_utc,
            datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
        )
        self.assertEqual(
            cert.subject.rfc4514_string(), "CN=alice/card-encrypt,O=cryptid"
        )
        ext = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.64829.3.1")
        )
        self.assertTrue(ext.critical)
        self.assertEqual(ext.value.value, mlkem_spki)

    def test_der_oid_large_first_pair_and_encode_iris_duplicate_guard(self):
        # 2.999.3 has first subidentifier 2*40 + 999 = 1079 (> 127, requires VLQ).
        encoded = plugin_age.piv_hybrid._der_oid("2.999.3")
        self.assertEqual(encoded, bytes([0x06, 0x03, 0x88, 0x37, 0x03]))
        with self.assertRaisesRegex(Refused, "invalid OID"):
            plugin_age.piv_hybrid._der_oid("3.1")
        with self.assertRaisesRegex(Refused, "invalid OID"):
            plugin_age.piv_hybrid._der_oid("1.40")

        existing_with_key = bytes([0xC1, 32]) + b"\x11" * 32
        with self.assertRaisesRegex(Refused, "already contain a sealing key"):
            plugin_age.piv_hybrid.encode_iris(existing_with_key, b"\x22" * 32)

    def test_generate_mlkem768_refuses_unexpected_openssl_der_shapes(self):
        with (
            patch.object(plugin_age.tool, "run", return_value=b"short"),
            self.assertRaisesRegex(Refused, "unexpected ML-KEM-768 seed-only DER"),
        ):
            plugin_age.piv_hybrid.generate_mlkem768()

        good_priv = (
            plugin_age.piv_hybrid.MLKEM768_PRIVATE_PREFIX
            + b"\xaa" * plugin_age.piv_hybrid.MLKEM768_SEED_BYTES
        )
        with (
            patch.object(plugin_age.tool, "run", side_effect=[good_priv, b"bad-spki"]),
            self.assertRaisesRegex(Refused, "unexpected ML-KEM-768 SPKI DER"),
        ):
            plugin_age.piv_hybrid.generate_mlkem768()

    def _mock_piv_env(self, objects: dict[int, bytes]):
        """Create a fake YubiKey + PivSession backed by an in-memory object store."""
        from unittest.mock import MagicMock

        from cryptography.hazmat.primitives.asymmetric import ec
        from yubikit.core.smartcard import SW, ApduError

        key = ec.generate_private_key(ec.SECP256R1())
        ops: list[tuple[str, int]] = []

        generated_slots: set[int] = set()

        class FakeSession:
            def __init__(self, _connection):
                self.verified_pins: list[str] = []
                self.authenticated_keys: list[bytes] = []

            def authenticate(self, key_bytes):
                self.authenticated_keys.append(key_bytes)

            def verify_pin(self, pin):
                self.verified_pins.append(pin)

            def get_slot_metadata(self, slot):
                if int(slot) not in generated_slots:
                    raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
                return MagicMock()

            def get_object(self, obj_id):
                if obj_id not in objects:
                    raise ApduError(b"", SW.FILE_NOT_FOUND)
                return objects[obj_id]

            def put_object(self, obj_id, data):
                ops.append(("put_object", obj_id))
                objects[obj_id] = data

            def generate_key(self, slot, key_type, pin_policy, touch_policy):
                ops.append(("generate_key", int(slot)))
                generated_slots.add(int(slot))
                return key.public_key()

        fake_device = MagicMock()
        fake_device.open_connection.return_value.__enter__.return_value = MagicMock()
        priv_der = (
            plugin_age.piv_hybrid.MLKEM768_PRIVATE_PREFIX
            + b"\xbb" * plugin_age.piv_hybrid.MLKEM768_SEED_BYTES
        )
        ek_pq = b"\xcc" * plugin_age.p256.MLKEM768_EK_BYTES
        spki_der = plugin_age.piv_hybrid.MLKEM768_PUBLIC_PREFIX + ek_pq
        return fake_device, FakeSession, ops, (priv_der, spki_der, ek_pq)

    def test_generate_on_card_creates_and_reuses_iris_and_supports_pin_never(self):
        from yubikit.piv import OBJECT_ID, SLOT

        objects: dict[int, bytes] = {}
        fake_device, FakeSession, ops, mlkem = self._mock_piv_env(objects)
        mgmt_hex = "01" * 24

        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=FakeSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
        ):
            # Slot 0x82 with pin_policy="always": writes Iris, then generates key,
            # then writes sealed piv-data BEFORE cert.
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "always", "always", "slot1"
            )
            iris_first = objects[plugin_age.piv_hybrid.IRIS_OBJECT_ID]
            slot82_obj = plugin_age.piv_hybrid.slot_data_object_id(0x82)
            cert82_obj = OBJECT_ID.from_slot(SLOT(0x82))
            self.assertEqual(
                ops,
                [
                    ("put_object", plugin_age.piv_hybrid.IRIS_OBJECT_ID),
                    ("generate_key", 0x82),
                    ("put_object", slot82_obj),
                    ("put_object", cert82_obj),
                ],
            )
            self.assertNotIn(mlkem[0], objects[slot82_obj])

            # Second slot 0x83 with pin_policy="once": reuses Iris without rewriting it.
            ops.clear()
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x83, "123456", mgmt_hex, "once", "cached", "slot2"
            )
            self.assertEqual(objects[plugin_age.piv_hybrid.IRIS_OBJECT_ID], iris_first)
            self.assertEqual(
                [op[0] for op in ops], ["generate_key", "put_object", "put_object"]
            )

            # Third slot 0x84 with pin_policy="never" and pin=None: skips Iris and
            # stores unsealed kind=0 seed.
            ops.clear()
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x84, None, mgmt_hex, "never", "never", "slot3"
            )
            slot84_obj = plugin_age.piv_hybrid.slot_data_object_id(0x84)
            self.assertIn(mlkem[0], objects[slot84_obj])

    def test_generate_on_card_preflight_refusals_do_not_mutate_hardware(self):
        mgmt_hex = "01" * 24

        # Missing PIN when pin_policy != "never" refuses before touching hardware.
        with self.assertRaisesRegex(Refused, "PIV PIN is required"):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, None, mgmt_hex, "always", "always", "slot1"
            )

        from yubikit.piv import OBJECT_ID, SLOT

        objects = {OBJECT_ID.from_slot(SLOT(0x82)): b"orphan"}
        fake_device, FakeSession, ops, mlkem = self._mock_piv_env(objects)
        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=FakeSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "certificate data"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "always", "always", "slot1"
            )
        self.assertEqual(ops, [])

        # Foreign piv-data object refuses before generate_key.
        slot82_obj = plugin_age.piv_hybrid.slot_data_object_id(0x82)
        objects = {slot82_obj: b"foreign-object"}
        fake_device, FakeSession, ops, mlkem = self._mock_piv_env(objects)
        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=FakeSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "foreign data"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "always", "always", "slot1"
            )
        self.assertEqual(ops, [])

        # Iris readback mismatch refuses before generate_key.
        objects = {}
        fake_device, FakeSession, ops, mlkem = self._mock_piv_env(objects)

        class BadReadbackSession(FakeSession):
            def get_object(self, obj_id):
                if obj_id == plugin_age.piv_hybrid.IRIS_OBJECT_ID and obj_id in objects:
                    return b"corrupted"
                return super().get_object(obj_id)

        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=BadReadbackSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "read-back did not match"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "always", "always", "slot1"
            )
        self.assertNotIn("generate_key", [op[0] for op in ops])

    def test_generate_on_card_post_mutation_and_smartcard_errors(self):
        from smartcard.Exceptions import CardConnectionException
        from yubikit.core.smartcard import ApduError

        mgmt_hex = "01" * 24
        objects: dict[int, bytes] = {}
        fake_device, FakeSession, _, mlkem = self._mock_piv_env(objects)
        slot82_obj = plugin_age.piv_hybrid.slot_data_object_id(0x82)

        class FailAfterKeygenSession(FakeSession):
            def put_object(self, obj_id, data):
                if obj_id == slot82_obj:
                    raise ApduError(b"", 0x6A84)
                super().put_object(obj_id, data)

        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=FailAfterKeygenSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "already generated on the device"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "always", "always", "slot1"
            )

        with (
            patch(
                "cryptid.cards.connect_yubikey",
                side_effect=CardConnectionException("card dropped"),
            ),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "card dropped"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "123456", mgmt_hex, "never", "never", "slot1"
            )

    def test_tagpq_pin_never_omits_pin_from_plan_and_apply(self):
        self.schema["landings"][LANDING_NAME]["config"]["pinPolicy"] = "never"
        self.schema["landings"][LANDING_NAME]["config"]["touchPolicy"] = "never"
        self.manifest = manifest.Manifest(self.schema)

        with patch.object(plugin_age.landing, "observe", return_value=None):
            plan = plugin_age.verbs.VERBS["plan"](self.request("plan"))
        self.assertIn({"pin": f"{LANDING_DEVICE}.piv.management-key"}, plan["requires"])
        self.assertNotIn({"pin": f"{LANDING_DEVICE}.piv.pin"}, plan["requires"])

        uncompressed = plugin_age.p256.uncompressed_point(landing_pubkey_pem())
        ek_pq = b"\x55" * plugin_age.p256.MLKEM768_EK_BYTES
        pq_stub = plugin_age.p256.tagpq_stub(
            int(LANDING_SERIAL), int(LANDING_SLOT, 16), ek_pq, uncompressed
        )
        pq_recipient = plugin_age.p256.tagpq_recipient(ek_pq, uncompressed)
        observed_after = {
            "identity": pq_stub,
            "recipient": pq_recipient,
            "type": "tagpq",
            "pin_policy": "Never",
            "touch_policy": "Never",
        }
        r_fd, w_fd = os.pipe()
        os.write(w_fd, b"01" * 24)
        os.close(w_fd)
        req = self.request(
            "apply", secrets={f"pin:{LANDING_DEVICE}.piv.management-key": r_fd}
        )
        with (
            patch.object(
                plugin_age.landing, "observe", side_effect=[None, observed_after]
            ),
            patch.object(
                plugin_age.piv_hybrid,
                "generate_on_card",
                return_value=(uncompressed, ek_pq),
            ) as mock_gen,
            patch.object(
                plugin_age.landing, "_prove", return_value=(True, "round-tripped")
            ),
        ):
            result = plugin_age.verbs.VERBS["apply"](req)
        self.assertEqual([a["kind"] for a in result["actions"]], ["generative"])
        self.assertIsNone(mock_gen.call_args.args[2])

    def test_probe_offline_type_drift_legacy_v0_hint_and_missing_landing_type(self):
        tag_stub, tag_recipient = landing_expected()
        box = self.home.artifact("public", "age", LANDING_NAME)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text(
                tag_recipient + "\n"
            )
            staged.commit()
        plugin_age.landing._write_landing_record(
            box,
            {
                "identity": tag_stub,
                "recipient": tag_recipient,
                "type": "tag",
                "pin_policy": "Once",
                "touch_policy": "Always",
            },
        )
        # Token absent: offline probe still detects recorded type vs declared type drift.
        with patch.object(
            plugin_age.landing, "observe", side_effect=Refused("no token")
        ):
            offline = plugin_age.verbs.VERBS["probe"](self.request("probe"))
        self.assertIsNone(offline["facts"]["exists"])
        self.assertIn("age-type-drift", [f["name"] for f in offline["findings"]])

        # Legacy 0.5.x record (age1yubikey1...) against 0.6.0 live readback (age1tag1...)
        # includes the 0.5.x -> 0.6.0 migration hint.
        self.schema["landings"][LANDING_NAME]["config"]["type"] = "tag"
        self.manifest = manifest.Manifest(self.schema)
        plugin_age.landing._write_landing_record(
            box,
            {
                "identity": "AGE-PLUGIN-YUBIKEY-1LEGACYSTUB",
                "recipient": "age1yubikey1legacyrecipient",
                "type": "tag",
                "pin_policy": "Once",
                "touch_policy": "Always",
            },
        )
        live = {
            "identity": tag_stub,
            "recipient": tag_recipient,
            "type": "tag",
            "pin_policy": "Once",
            "touch_policy": "Always",
        }
        with patch.object(plugin_age.landing, "observe", return_value=live):
            mismatched = plugin_age.verbs.VERBS["probe"](self.request("probe"))
        mismatch_messages = [
            f["message"]
            for f in mismatched["findings"]
            if f["name"] == "age-landing-mismatch"
        ]
        self.assertEqual(len(mismatch_messages), 1)
        self.assertIn("age-plugin-yubikey 0.5.x", mismatch_messages[0])

        # Missing landing type fails closed in credential probe rather than assuming tag.
        cred_target = self.manifest.resolve(LANDING_CREDENTIAL)
        cred_req = json.loads(
            plugins.request("probe", cred_target, self.manifest, self.home, {})
        )
        del cred_req["schema"]["landings"][LANDING_NAME]["config"]["type"]
        with self.assertRaisesRegex(Refused, "unknown or missing age identity type"):
            plugin_age.verbs.VERBS["probe"](cred_req)

    def test_landing_probe_reports_slot_error_as_problem(self):
        with patch.object(
            plugin_age.landing,
            "observe",
            side_effect=plugin_age.errors.SlotError("corrupt slot"),
        ):
            probed = plugin_age.verbs.VERBS["probe"](self.request("probe"))
        self.assertIs(probed["facts"]["exists"], True)
        self.assertTrue(
            any(
                f["name"] == "age-slot-unreadable" and f["level"] == "problem"
                for f in probed["findings"]
            ),
            probed["findings"],
        )

    def test_generate_on_card_checks_slot_before_pin_and_redacts_errors(self):
        from unittest.mock import MagicMock

        objects: dict[int, bytes] = {}
        fake_device, FakeSession, ops, mlkem = self._mock_piv_env(objects)

        class OccupiedSession(FakeSession):
            def get_slot_metadata(self, slot):
                return MagicMock()

            def verify_pin(self, pin):
                raise AssertionError("verify_pin must not run on an occupied slot")

        mgmt_hex = "ab" * 24
        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=OccupiedSession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaisesRegex(Refused, "already holds a key"),
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "654321", mgmt_hex, "always", "always", "slot1"
            )
        self.assertEqual(ops, [])

        class LeakySession(FakeSession):
            def verify_pin(self, pin):
                raise RuntimeError(f"leaked {pin} and {mgmt_hex}")

        with (
            patch("cryptid.cards.connect_yubikey", return_value=fake_device),
            patch("yubikit.piv.PivSession", side_effect=LeakySession),
            patch.object(
                plugin_age.piv_hybrid, "generate_mlkem768", return_value=mlkem
            ),
            self.assertRaises(Refused) as err,
        ):
            plugin_age.piv_hybrid.generate_on_card(
                LANDING_SERIAL, 0x82, "654321", mgmt_hex, "always", "always", "slot1"
            )
        self.assertNotIn("654321", str(err.exception))
        self.assertNotIn(mgmt_hex, str(err.exception))

    def test_empty_recipient_file_is_not_reported_as_existing(self):
        self.schema["landings"] = {}
        self.manifest = manifest.Manifest(self.schema)
        box = self.home.artifact("public", "age", LANDING_CREDENTIAL)
        with generations.stage(box) as staged:
            (staged.path / plugin_age.constants.RECIPIENT).write_text("   \n")
            staged.commit()
        cred_target = self.manifest.resolve(LANDING_CREDENTIAL)
        cred_req = json.loads(
            plugins.request("probe", cred_target, self.manifest, self.home, {})
        )
        probed = plugin_age.verbs.VERBS["probe"](cred_req)
        self.assertIs(probed["facts"]["exists"], False)
        self.assertIn("age-recipient-empty", [f["name"] for f in probed["findings"]])


if __name__ == "__main__":
    unittest.main()
