"""The PGP plugin, driven against the real `sq`.

Software-key tests use real native tools. Hardware-boundary tests use explicit
doubles and do not establish physical-token behavior.

The manifest under test is the real one where the check provides it, following
`test_manifest.py`'s pattern: `checks.unit` evaluates `tests/schema/valid/full.nix` and
hands the result over, since Nix cannot run inside a build sandbox. The fallback keeps this
file runnable outside that check and is a narrow handwritten fixture, not full-manifest integration.
"""

import copy
import base64
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import cryptid
from cryptid import generations, manifest, plugin_age, plugin_pgp, plugin_ssh, plugins
from cryptid.home import Home

TARGET = "alice/primary"

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "identities": {
        "alice": {"meta": {"description": ""}},
    },
    "credentials": {
        TARGET: {
            "type": "pgp",
            "class": "secret",
            "purpose": "certification",
            "policy": {"maxExposure": "offline", "rotationCadence": "13mo"},
            "identity": "alice",
            "device": None,
            "host": None,
            "recovery": None,
            "directory": "private/pgp",
            "config": {
                "algorithm": "ed25519",
                "expiry": None,
                "userids": ["Alice Adams <alice@example.org>"],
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


# `full.nix`'s own `signers` group has a `hardware`-exposure second member, which this
# segment refuses to mint (`Scope`), so a group test needs its own all-offline schema to
# ever get past `apply` on every member.
GROUP_MEMBERS = ("group/one", "group/two")


def credential(userid: str) -> dict:
    return {
        "type": "pgp",
        "class": "secret",
        "purpose": "certification",
        "policy": {"maxExposure": "offline", "rotationCadence": "13mo"},
        "identity": None,
        "device": None,
        "host": None,
        "recovery": None,
        "config": {
            "algorithm": "ed25519",
            "expiry": None,
            "userids": [userid],
        },
    }


SUBKEY_TARGET = "alice/primary-encrypt"


def subkey(certified_by: str, purpose: str = "encryption") -> dict:
    """A sign/encrypt/authenticate subkey credential, shaped like `credential`
    above rather than `FALLBACK`'s primary — `certifiedBy` is its one distinguishing
    attribute, and it carries no `userids` of its own."""
    return {
        "type": "pgp",
        "class": "secret",
        "purpose": purpose,
        "policy": {"maxExposure": "offline", "rotationCadence": "13mo"},
        "identity": None,
        "device": None,
        "host": None,
        "recovery": None,
        "config": {
            "algorithm": "ed25519",
            "expiry": None,
            "userids": [],
            "certifiedBy": certified_by,
        },
    }


def group_schema() -> dict:
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {
            name: credential(f"{name} <{name.replace('/', '.')}@example.org>")
            for name in GROUP_MEMBERS
        },
        "groups": {
            "signers": {
                "materializedBy": "pgp",
                "members": [{"name": name} for name in GROUP_MEMBERS],
                "output": "signers.asc",
                "class": "public",
                "recipe": None,
                "policy": {"max-exposure": None},
            }
        },
        "outputs": {},
    }


def have_sq() -> bool:
    return shutil.which("sq") is not None


PLUGIN_MODULES = {"pgp": plugin_pgp, "age": plugin_age, "ssh": plugin_ssh}


def install(root: Path, kind: str, module) -> Path:
    """Put a real `cryptid-plugin-<kind>` on `$PATH`, the way core expects to find one.

    Core finds a plugin by an ordinary `$PATH` lookup for `cryptid-plugin-<type>`. Nothing
    installs that name during a unit run, so any test driving core rather than the verb
    functions directly needs one. The shim is not the interesting part; that core spawns a
    real process and reads a real pipe is.
    """
    binaries = root / "bin"
    binaries.mkdir(exist_ok=True)
    executable = binaries / f"cryptid-plugin-{kind}"
    # The interpreter by path, not by `env`: a build sandbox has no /usr/bin/env.
    # `src`, found off `cryptid` itself rather than off `module`: a plugin may be one file
    # (`plugin_age.py`) or a package (`plugin_pgp/__init__.py`), one directory apart from
    # `src` either way, and only `cryptid`'s own nesting is fixed.
    src = Path(cryptid.__file__).parent.parent
    executable.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(src)!r})\n"
        f"from {module.__name__} import main\n"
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
        """For tests that drive core, which spawns the plugin rather than importing it.

        Installs a shim for every plugin type actually named in the schema under test, not
        just `pgp` — `full.nix`'s shared fixture carries a pgp, an age, and an ssh
        credential, and anything iterating every declared credential (e.g.
        `recovery.render`) needs all of them reachable.
        """
        binaries = self.root / "bin"
        types = {c["type"] for c in self.schema.get("credentials", {}).values()}
        for kind in types & PLUGIN_MODULES.keys():
            binaries = install(self.root, kind, PLUGIN_MODULES[kind])
        patcher = patch.dict(os.environ, {"PATH": f"{binaries}:{os.environ['PATH']}"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def request(self, verb: str, name: str = TARGET) -> dict:
        """The real request, built by core's own serializer rather than by hand."""
        target = self.manifest.resolve(name)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        return json.loads(encoded)

    def run_verb(self, verb: str, name: str = TARGET) -> dict:
        return plugin_pgp.verbs.VERBS[verb](self.request(verb, name))


class Describe(Plugin):
    def test_reports_only_what_this_segment_implements(self):
        described = plugin_pgp.verbs.describe({})

        self.assertEqual(
            described["purposes"],
            ["certification", "signing", "encryption", "authentication"],
        )
        self.assertEqual(
            described["exposures"], ["offline", "hardware", "host-resident"]
        )
        self.assertIn("ed25519", described["algorithms"])

    def test_offers_proof_like_every_plugin(self):
        # `proof` is mandatory: declining is something PGP says in the answer,
        # not something core infers from a missing verb.
        self.assertIn("proof", plugin_pgp.verbs.describe({})["verbs"])
        self.assertIn("proof", plugin_pgp.verbs.VERBS)

    def test_names_the_files_it_owns(self):
        artifacts = plugin_pgp.verbs.describe({})["artifacts"]

        self.assertEqual(artifacts["secret"], ["key.pgp"])
        self.assertEqual(sorted(artifacts["public"]), ["cert.pgp"])

    def test_the_plan_apply_proof_ceiling_covers_a_landings_pin_too(self):
        # One ceiling per verb, over any target kind — a lone credential's
        # `plan`/`apply` never spends a PIN, but a landing's does (`landing.landing_plan`/
        # `landing_apply`/`landing_proof`), so the ceiling this ships has to cover both
        # shapes at once rather than only the credential one.
        requires = plugin_pgp.verbs.describe({})["requires"]

        for verb in ("plan", "apply", "proof-plan", "proof"):
            kinds = {
                entry if isinstance(entry, str) else next(iter(entry))
                for entry in requires[verb]
            }
            self.assertIn("vault-unlocked", kinds)
            self.assertIn("pin", kinds)
            self.assertIn("card-present", kinds)
            self.assertIn("touch", kinds)

    def test_names_the_applet_a_landing_lands_on(self):
        # `plugins.applet` reads this to scope a reset's blast radius; a card
        # subkey lives on the OpenPGP applet, and a missing key here would make it
        # invisible to a PIV or FIDO2 reset's endangerment enumeration.
        self.assertEqual(plugin_pgp.verbs.describe({})["applet"], "openpgp")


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

        # `algorithm`, `expiry`, and `userids` are this plugin's own, under `config`;
        # everything else this helper is asked to override lives on the credential's
        # shared base.
        for key, value in overrides.items():
            if key in ("algorithm", "expiry", "userids"):
                credential["config"][key] = value
            elif key == "exposure":
                credential["policy"]["maxExposure"] = value
            else:
                credential[key] = value

        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("plan")

        return str(refusal.exception)

    def test_a_subkey_naming_no_primary(self):
        # A sign/encrypt/authenticate subkey is minted under a named
        # `certifiedBy` primary; naming none leaves nothing to bind it to.
        self.assertIn("certifiedBy", self.refuses(purpose="signing"))

    def test_a_subkey_of_no_known_exposure(self):
        # A subkey is `offline` or `host-resident` (both minted here) or `hardware`
        # (landed straight onto a token, `HardwareSubkey` below); anything else is not a
        # shape this plugin knows.
        self.assertIn("exposure", self.refuses(purpose="signing", exposure="nonsense"))

    def test_an_algorithm_it_cannot_mint(self):
        self.assertIn("ed25519", self.refuses(algorithm="brainpoolp512"))

    def test_a_credential_with_no_userids(self):
        # A primary with nobody to speak for cannot be minted: `sq` needs a user ID, and
        # inventing one would put a name in a certificate the schema never declared.
        self.assertIn("no user IDs", self.refuses(userids=[]))

    def test_an_expiry_in_no_recognized_duration(self):
        # `expiry` reads cryptid's own duration grammar (the same words `rotationCadence`
        # does), not `sq`'s -- a value in neither grammar is this plugin's own
        # refusal to make, before ever reaching for `sq`.
        self.assertIn("expiry", self.refuses(expiry="3 months"))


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

    def test_secret_packets_with_public_armor_never_leave_the_vault(self):
        run = plugin_pgp.tool.run

        def corrupt_export(argv):
            if "delete" not in argv or "--cert-file=" not in " ".join(argv):
                return run(argv)
            key = Path(
                next(
                    arg.removeprefix("--cert-file=")
                    for arg in argv
                    if arg.startswith("--cert-file=")
                )
            )
            candidate = Path(
                next(
                    arg.removeprefix("--output=")
                    for arg in argv
                    if arg.startswith("--output=")
                )
            )
            self.assertTrue(candidate.is_relative_to(self.home.private))
            candidate.write_bytes(
                key.read_bytes().replace(
                    b"PGP PRIVATE KEY BLOCK", b"PGP PUBLIC KEY BLOCK"
                )
            )
            return ""

        with (
            patch.object(plugin_pgp.tool, "run", side_effect=corrupt_export),
            self.assertRaisesRegex(
                plugin_pgp.errors.Refused, "still carries the secret key"
            ),
        ):
            self.run_verb("apply")

        self.assertIsNone(self.public())
        self.assertIsNone(self.secret())

    def test_private_armor_appended_to_public_export_is_refused(self):
        run = plugin_pgp.tool.run

        def append_secret(argv):
            result = run(argv)
            if argv[0] == "sq" and argv[3:5] == ["key", "delete"]:
                args = dict(arg.split("=", 1) for arg in argv[5:])
                with Path(args["--output"]).open("ab") as candidate:
                    candidate.write(Path(args["--cert-file"]).read_bytes())
            return result

        with (
            patch.object(plugin_pgp.tool, "run", side_effect=append_secret),
            self.assertRaisesRegex(plugin_pgp.errors.Refused, "unexpected data after"),
        ):
            self.run_verb("apply")

        self.assertIsNone(self.public())
        self.assertIsNone(self.secret())

    def test_the_userids_come_from_the_credentials_own_config(self):
        userid = "-Operator <offline@example.test>"
        self.schema["credentials"][TARGET]["config"]["userids"] = [userid]
        self.run_verb("apply")
        observed = self.run_verb("probe")["observed"]["certificate"]

        self.assertEqual(observed["userids"], [userid])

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

        with self.assertRaises(plugin_pgp.errors.Refused):
            self.run_verb("apply")

    def test_a_failing_selftest_refuses_before_minting(self):
        # Generative work does not proceed on an unproven toolchain, and
        # refusing has to leave nothing behind.
        broken = plugin_pgp.scope.selftest.Result(
            "sq.key-generate", plugin_pgp.scope.selftest.Status.FAIL, "sq exited 1"
        )

        with patch.object(
            plugin_pgp.scope.selftest, "run_checks", return_value=[broken]
        ):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("selftest failed", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_a_failed_mint_leaves_no_staging_behind(self):
        with patch.object(
            plugin_pgp.tool, "sq", side_effect=plugin_pgp.errors.Refused("sq broke")
        ):
            with self.assertRaises(plugin_pgp.errors.Refused):
                self.run_verb("apply")

        self.assertEqual(list(self.home.public.rglob("*.staging")), [])
        self.assertIsNone(self.secret())

    def test_a_declared_expiry_reaches_sq_translated_into_its_own_grammar(self):
        # `sq --expiration` knows nothing of cryptid's `mo`/`w` duration words (only a
        # unit test on `scope.sq_expiration` would prove the string translation alone);
        # this proves the translated value is one the real `sq` binary actually accepts
        # and carries into the certificate it mints, not merely one this plugin believes
        # is right.
        self.schema["credentials"][TARGET]["config"]["expiry"] = "1y"
        self.manifest = manifest.Manifest(self.schema)

        self.run_verb("apply")
        observed = self.run_verb("probe")["observed"]["certificate"]

        self.assertIsNotNone(observed["expires"])


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Reconciliation(Plugin):
    """The gap a crash between `apply`'s two `commit()` calls leaves: a secret generation
    with no matching public one (T17). Simulated by deleting the public generation a first
    `apply` published, since nothing else can leave that half missing while the secret
    half stays -- the same state a real crash there would. `_recover_certificate` is
    shared by the primary and subkey paths, so exercising it once here covers both."""

    def setUp(self):
        super().setUp()
        self.open_vault()

    def secret(self):
        return generations.current(self.home.artifact("secret", "pgp", TARGET))

    def public(self):
        return generations.current(self.home.artifact("public", "pgp", TARGET))

    def orphan(self) -> None:
        self.run_verb("apply")
        shutil.rmtree(self.public().path)

    def test_a_missing_certificate_is_extracted_without_reminting_the_key(self):
        self.orphan()
        minted = self.secret().name

        planned = self.run_verb("plan", f"{TARGET}.public")
        self.assertEqual([action["kind"] for action in planned["actions"]], ["derived"])

        applied = self.run_verb("apply")

        self.assertEqual([action["kind"] for action in applied["actions"]], ["derived"])
        self.assertIn("without reminting", applied["actions"][0]["summary"])
        # The secret generation is untouched -- reconciliation only ever adds the
        # certificate back, never a second key.
        self.assertEqual(self.secret().name, minted)

        key = (self.secret().path / "key.pgp").read_bytes()
        certificate = (self.public().path / "cert.pgp").read_bytes()
        self.assertNotEqual(key, certificate)
        self.assertNotIn(b"PRIVATE KEY", certificate)

    def test_reconciliation_leaves_apply_idempotent_again(self):
        self.orphan()
        self.run_verb("apply")

        self.assertEqual(self.run_verb("apply")["actions"], [])


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Subkey(Plugin):
    """The second half of the sign/encrypt/authenticate story: an `offline` subkey minted under a vault-resident primary."""

    def setUp(self):
        super().setUp()
        self.schema["credentials"][SUBKEY_TARGET] = subkey(TARGET)
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

    def secret(self, name: str = SUBKEY_TARGET):
        return generations.current(self.home.artifact("secret", "pgp", name))

    def public(self, name: str = SUBKEY_TARGET):
        return generations.current(self.home.artifact("public", "pgp", name))

    def test_refuses_before_the_primary_exists(self):
        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", SUBKEY_TARGET)

        self.assertIn("certifiedBy", str(refusal.exception))
        self.assertIn(TARGET, str(refusal.exception))

    def test_mints_under_the_named_primary(self):
        self.run_verb("apply", TARGET)
        applied = self.run_verb("apply", SUBKEY_TARGET)

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )
        self.assertTrue((self.secret().path / "key.pgp").is_file())
        self.assertTrue((self.public().path / "cert.pgp").is_file())
        # No revocation certificate of its own: a subkey is retired by revoking or
        # expiring itself, never through the primary's.
        self.assertFalse((self.public().path / "revocation.pgp").is_file())

    def test_delivery_keeps_only_the_subkey_secret_and_remains_usable(self):
        self.run_verb("apply", TARGET)
        tool = plugin_pgp.tool
        work = self.root / "consumer"
        work.mkdir()
        message = work / "message"
        message.write_text("subkey custody regression")
        for purpose in ("encryption", "signing", "authentication"):
            with self.subTest(purpose=purpose):
                name = f"alice/{purpose}"
                self.schema["credentials"][name] = subkey(TARGET, purpose)
                self.manifest = manifest.Manifest(self.schema)
                self.run_verb("apply", name)
                key = self.secret(name).path / "key.pgp"
                cert = self.public(name).path / "cert.pgp"
                packets = tool.sq(work, "packet", "dump", str(key))
                primary_packet = packets.split("Secret-Subkey Packet", 1)[0]
                self.assertIn("Secret-Key Packet", primary_packet)
                self.assertIn("S2K: Private\n          Tag: 101", primary_packet)
                self.assertEqual(packets.count("Secret-Subkey Packet"), 1)
                with self.assertRaises(plugin_pgp.errors.Refused):
                    for argv in plugin_pgp.mint.mint_subkey(
                        work,
                        key,
                        work / "forbidden.key",
                        work / "forbidden.cert",
                        {"purpose": "signing", "algorithm": "ed25519"},
                    ):
                        tool.run(argv)
                if purpose == "encryption":
                    ciphertext = work / "message.pgp"
                    tool.sq(
                        work,
                        "encrypt",
                        "--without-signature",
                        "--for-file",
                        str(cert),
                        "--output",
                        str(ciphertext),
                        str(message),
                    )
                    self.assertEqual(
                        tool.sq(
                            work,
                            "decrypt",
                            "--recipient-file",
                            str(key),
                            str(ciphertext),
                        ),
                        message.read_text(),
                    )
                elif purpose == "signing":
                    signature = work / "message.sig"
                    tool.sq(
                        work,
                        "sign",
                        "--signer-file",
                        str(key),
                        "--signature-file",
                        str(signature),
                        str(message),
                    )
                    tool.sq(
                        work,
                        "verify",
                        "--signer-file",
                        str(cert),
                        "--signature-file",
                        str(signature),
                        str(message),
                    )
        primary = tool.sq(
            work, "packet", "dump", str(self.secret(TARGET).path / "key.pgp")
        )
        self.assertIn("Secret-Key Packet", primary)

    def test_failed_subkey_export_removes_the_scratch_keyring(self):
        self.run_verb("apply", TARGET)
        work = self.root / "failed-export"
        work.mkdir()
        output = work / "key.pgp"
        output.mkdir()  # Refuse the export after importing into the scratch keyring.
        generate, isolate, _ = plugin_pgp.mint.mint_subkey(
            work,
            self.secret(TARGET).path / "key.pgp",
            output,
            work / "cert.pgp",
            {"purpose": "encryption", "algorithm": "ed25519"},
        )
        plugin_pgp.tool.run(generate)

        with self.assertRaises(plugin_pgp.errors.Refused):
            plugin_pgp.tool.run(isolate)

        self.assertFalse((work / "gnupg").exists())
        self.assertTrue(output.is_dir())

    def test_probe_uses_subkey_algorithm_and_expiry(self):
        self.schema["credentials"][TARGET]["config"]["expiry"] = "1y"
        self.schema["credentials"][SUBKEY_TARGET]["config"].update(
            algorithm="rsa4096", expiry="1d"
        )
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)
        findings = self.run_verb("probe", SUBKEY_TARGET)["findings"]
        algorithm = next(f for f in findings if f["name"] == "pgp-algorithm-agrees")
        self.assertEqual(algorithm["level"], "ok")
        self.assertIn("rsa4096", algorithm["message"])
        self.assertTrue(
            any(
                finding["name"] == "pgp-expiry-imminent"
                and finding["level"] == "warning"
                for finding in findings
            )
        )

    def test_probe_recognizes_the_encryption_member_of_cv25519(self):
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)

        answer = self.run_verb("probe", SUBKEY_TARGET)

        self.assertEqual(answer["observed"]["certificate"]["curve"], "Curve25519")
        algorithm = next(
            f for f in answer["findings"] if f["name"] == "pgp-algorithm-agrees"
        )
        self.assertEqual(algorithm["level"], "ok")

    def test_probe_rejects_a_smaller_rsa_key_than_declared(self):
        self.schema["credentials"][SUBKEY_TARGET]["config"]["algorithm"] = "rsa4096"
        self.run_verb("apply", TARGET)
        with patch.dict(plugin_pgp.mint.CIPHER_SUITES, rsa4096="rsa2k"):
            self.run_verb("apply", SUBKEY_TARGET)

        answer = self.run_verb("probe", SUBKEY_TARGET)

        algorithm = next(
            f for f in answer["findings"] if f["name"] == "pgp-algorithm-agrees"
        )
        self.assertEqual(algorithm["level"], "problem")
        self.assertIn("rsa2048", algorithm["message"])

    def test_recovery_describes_the_encryption_subkey(self):
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)

        use = self.run_verb("recover", SUBKEY_TARGET)["steps"][-1]["body"]

        self.assertIn("decrypts", use)
        self.assertNotIn("certifies", use)

    def test_recovery_describes_the_signing_subkey(self):
        self.schema["credentials"][SUBKEY_TARGET]["purpose"] = "signing"
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)

        use = self.run_verb("recover", SUBKEY_TARGET)["steps"][-1]["body"]

        self.assertIn("signs documents", use)
        self.assertNotIn("certifies", use)

    def test_the_subkey_carries_the_primarys_fingerprint(self):
        # `sq key subkey add` writes a subkey onto the primary's own certificate, so the
        # certificate `inspect` reads back names the primary, not a fresh identity.
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)

        primary_fingerprint = self.run_verb("probe", TARGET)["observed"]["certificate"][
            "fingerprint"
        ]
        subkey_fingerprint = self.run_verb("probe", SUBKEY_TARGET)["observed"][
            "certificate"
        ]["fingerprint"]

        self.assertEqual(primary_fingerprint, subkey_fingerprint)

    def test_applying_twice_mints_nothing_new(self):
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)
        first = self.secret().name

        again = self.run_verb("apply", SUBKEY_TARGET)

        self.assertEqual(again["actions"], [])
        self.assertEqual(self.secret().name, first)

    def test_a_promised_primary_plans_without_naming_commands_it_cannot_build(self):
        # One `apply` given both names plans both before either runs, so the primary's
        # generation directory does not exist to be named in `sq`'s argv yet.
        request = self.request("plan", SUBKEY_TARGET)
        request["promised"] = [TARGET]

        planned = plugin_pgp.verbs.plan(request)

        self.assertEqual(
            [action["kind"] for action in planned["actions"]], ["generative"]
        )
        self.assertNotIn("commands", planned["actions"][0])

    def test_a_closed_vault_plan_names_no_commands_it_cannot_honestly_print(self):
        shutil.rmtree(self.home.private)
        planned = self.run_verb("plan", SUBKEY_TARGET)

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertNotIn("commands", planned["actions"][0])


class HostResidentSubkey(Plugin):
    """plan/12-sealing-host-material: a `host-resident` subkey mints exactly like an
    `offline` one -- the vault mints and certifies it here, same as `Subkey` above; only
    what happens to it afterwards (sealed for delivery off the vault by `age-encrypt`)
    differs, and that is the mechanism's story, not this module's."""

    def setUp(self):
        super().setUp()
        self.schema["credentials"][SUBKEY_TARGET] = subkey(TARGET)
        self.schema["credentials"][SUBKEY_TARGET]["policy"]["maxExposure"] = (
            "host-resident"
        )
        self.schema["credentials"][SUBKEY_TARGET]["host"] = "builder"
        self.manifest = manifest.Manifest(self.schema)

    def test_a_closed_vault_plan_names_no_commands_it_cannot_honestly_print(self):
        planned = self.run_verb("plan", SUBKEY_TARGET)

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertNotIn("commands", planned["actions"][0])

    @unittest.skipUnless(have_sq(), "sq is not on PATH")
    def test_mints_under_the_named_primary(self):
        self.open_vault()
        self.run_verb("apply", TARGET)
        applied = self.run_verb("apply", SUBKEY_TARGET)

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )
        self.assertIsNotNone(
            generations.current(self.home.artifact("secret", "pgp", SUBKEY_TARGET))
        )

    def test_host_sealing_does_not_deliver_certification_authority(self):
        from test_plugin_age import credential as age_credential

        self.open_vault()
        self.schema["credentials"]["host"] = age_credential()
        artifacts = self.schema.setdefault("artifacts", {})
        for name, typ, private, public in (
            (SUBKEY_TARGET, "pgp", "key.pgp", "cert.pgp"),
            ("host", "age", "identity.txt", "recipient.txt"),
        ):
            for side, cls, payload in (
                ("private", "secret", private),
                ("public", "public", public),
            ):
                artifacts[f"{name}.{side}"] = {
                    "credential": name,
                    "type": typ,
                    "side": side,
                    "class": cls,
                    "payload": payload,
                }
        self.schema["outputs"] = {
            "delivery": {
                "mechanism": "age-encrypt",
                "plugin": "age",
                "type": "age",
                "class": "secret",
                "config": {
                    "material": SUBKEY_TARGET + ".private",
                    "recipients": "host.public",
                },
            }
        }
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", TARGET)
        self.run_verb("apply", SUBKEY_TARGET)
        plugin_age.verbs.apply(self.request("apply", "host"))
        plugin_age.verbs.apply(self.request("apply", "delivery"))
        host = generations.current(self.home.artifact("secret", "age", "host"))
        delivery = generations.current(self.home.artifact("secret", "age", "delivery"))
        opened = self.root / "delivered.pgp"
        plugin_age.tool.run(
            [
                "age",
                "-d",
                "-i",
                str(host.path / "identity.txt"),
                "-o",
                str(opened),
                str(delivery.path / "sealed.age"),
            ]
        )
        packets = plugin_pgp.tool.sq(
            self.root / "consumer", "packet", "dump", str(opened)
        )
        primary_packet = packets.split("Secret-Subkey Packet", 1)[0]
        self.assertIn("S2K: Private\n          Tag: 101", primary_packet)
        self.assertEqual(packets.count("Secret-Subkey Packet"), 1)


class HardwarePrimary(Plugin):
    """A `hardware`-exposure certification primary. Its material comes only from
    a landing's `oct admin generate`, so this module's `plan`/`apply` have nothing to mint
    and say so without reaching for `sq` at all — no `have_sq()` gate needed."""

    def setUp(self):
        super().setUp()
        self.schema["credentials"][TARGET]["policy"]["maxExposure"] = "hardware"
        self.schema["landings"] = {
            f"{TARGET}/token": {
                "credential": TARGET,
                "recipe": "generate-on-card",
            }
        }
        self.manifest = manifest.Manifest(self.schema)

    def test_plan_is_a_no_op_with_the_vault_shut(self):
        planned = self.run_verb("plan")

        self.assertEqual(planned, {"requires": [], "actions": []})

    def test_plan_is_a_no_op_with_the_vault_open(self):
        self.open_vault()
        planned = self.run_verb("plan")

        self.assertEqual(planned, {"requires": [], "actions": []})

    def test_apply_mints_nothing(self):
        self.open_vault()
        applied = self.run_verb("apply")

        self.assertEqual(applied["actions"], [])
        self.assertIsNone(
            generations.current(self.home.artifact("secret", "pgp", TARGET))
        )

    def test_probe_ignores_sole_certifier_when_not_generated_on_card(self):
        self.schema["landings"] = {}
        self.manifest = manifest.Manifest(self.schema)
        probed = self.run_verb("probe")

        findings = [
            entry for entry in probed["findings"] if entry["name"] == "sole-certifier"
        ]
        self.assertEqual(findings, [])

    def test_probe_says_nothing_with_two_landings(self):
        self.schema["landings"] = {
            f"{TARGET}/one": {
                "credential": TARGET,
                "recipe": "generate-on-card",
            },
            f"{TARGET}/two": {
                "credential": TARGET,
                "recipe": "generate-on-card",
            },
        }
        self.manifest = manifest.Manifest(self.schema)

        probed = self.run_verb("probe")

        self.assertFalse(
            [entry for entry in probed["findings"] if entry["name"] == "sole-certifier"]
        )


class HardwareSubkey(Plugin):
    """A `hardware`-exposure sign/encrypt/authenticate subkey. Its material
    comes only from a landing's `generate-on-card`/`copy-to-card`, so this module's
    `plan`/`apply` have nothing to mint and say so without reaching for `sq` at all —
    mirrors `HardwarePrimary` above, no `have_sq()` gate needed."""

    def setUp(self):
        super().setUp()
        self.schema["credentials"][SUBKEY_TARGET] = subkey(TARGET)
        self.schema["credentials"][SUBKEY_TARGET]["policy"]["maxExposure"] = "hardware"
        self.schema["landings"] = {
            f"{SUBKEY_TARGET}/token": {
                "credential": SUBKEY_TARGET,
                "recipe": "generate-on-card",
            }
        }
        self.manifest = manifest.Manifest(self.schema)

    def test_plan_is_a_no_op_with_the_vault_shut(self):
        planned = self.run_verb("plan", SUBKEY_TARGET)

        self.assertEqual(planned, {"requires": [], "actions": []})

    def test_plan_is_a_no_op_with_the_vault_open(self):
        self.open_vault()
        planned = self.run_verb("plan", SUBKEY_TARGET)

        self.assertEqual(planned, {"requires": [], "actions": []})

    def test_apply_mints_nothing(self):
        self.open_vault()
        applied = self.run_verb("apply", SUBKEY_TARGET)

        self.assertEqual(applied["actions"], [])
        self.assertIsNone(
            generations.current(self.home.artifact("secret", "pgp", SUBKEY_TARGET))
        )


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Probe(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")

    def secret(self):
        return generations.current(self.home.artifact("secret", "pgp", TARGET))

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

    def test_reports_reality_rather_than_the_record(self):
        # The record is a cache, never an authority: deleting the public generation makes
        # probe say so rather than repeating what was declared.
        shutil.rmtree(self.home.public / "pgp")
        observed = self.run_verb("probe")["observed"]

        self.assertIsNone(observed["public"])
        self.assertIsNone(observed["certificate"])

    def test_a_missing_secret_key_is_a_finding(self):
        # The certificate exists but `key.pgp` does not: whether that is a problem is this
        # plugin's own judgment to form, not a fact `verify` would otherwise let go unread.
        (self.secret().path / plugin_pgp.constants.KEY).unlink()

        findings = self.run_verb("probe")["findings"]

        self.assertTrue(
            any(
                finding["level"] == "problem"
                and plugin_pgp.constants.KEY in finding["message"]
                for finding in findings
            ),
            findings,
        )

    def test_a_closed_vault_says_nothing_about_the_secret_key(self):
        # Not observing is not the same claim as observing an absence: with the vault
        # shut, this plugin has nothing to say about `key.pgp` either way.
        shutil.rmtree(self.home.private)

        findings = self.run_verb("probe")["findings"]

        self.assertFalse(
            any(plugin_pgp.constants.KEY in finding["message"] for finding in findings),
            findings,
        )


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Judgment(Plugin):
    """`algorithm` and `expiry` are this plugin's own to judge, so `probe`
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
        return datetime.fromisoformat(plugin_pgp.verbs.facts(observed)["expires"])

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
            plugin_pgp.verbs, "now", return_value=self.expires() - timedelta(days=3)
        ):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))

    def test_the_window_edge_is_a_warning_rather_than_silence(self):
        just_inside = (
            self.expires() - plugin_pgp.constants.WARNING_WINDOW + timedelta(hours=1)
        )

        with patch.object(plugin_pgp.verbs, "now", return_value=just_inside):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("warning", self.levels(findings))

    def test_an_expiry_already_past_is_a_problem(self):
        with patch.object(
            plugin_pgp.verbs, "now", return_value=self.expires() + timedelta(days=1)
        ):
            findings = self.run_verb("probe")["findings"]

        self.assertIn("problem", self.levels(findings))
        self.assertIn("expired on", self.messages(findings))


class Proof(Plugin):
    """PGP answers `not-applicable` for a lone credential or a group -- a
    landing is the one shape with a real joint operation, and gets a real answer instead
    (`LandingProof`, below)."""

    def test_a_credential_is_not_applicable(self):
        answered = self.run_verb("proof")

        self.assertEqual(answered["result"], "not-applicable")
        self.assertIn("card landings", answered["reason"])

    def test_plan_is_unchanged(self):
        # `proof` is a new verb, not a new precondition on an old one.
        self.open_vault()
        planned = self.run_verb("plan")

        self.assertEqual(planned["requires"], ["vault-unlocked"])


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


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Group(Plugin):
    """A group target: `apply` merges member certificates, `probe` checks the merge.

    A group's own schema (`group_schema`), not `full.nix`'s `signers` — its second member
    is `hardware`-exposure and this segment cannot mint it, so a group actually reaching
    `apply` needs every member to be one this plugin can produce.
    """

    def setUp(self):
        super().setUp()
        self.schema = group_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

    def merged(self):
        return generations.current(self.home.artifact("public", "pgp", "signers"))

    def test_merge_of_same_primary_in_multiple_members_is_not_drift(self):
        self.schema["groups"]["signers"]["members"] = [
            {"name": GROUP_MEMBERS[0]},
            {"name": GROUP_MEMBERS[0]},
        ]
        self.run_verb("apply", "signers")
        answered = self.run_verb("probe", "signers")
        self.assertEqual(len(answered["observed"]["fingerprints"]), 1)
        self.assertFalse(
            any(f["level"] == "problem" for f in answered["findings"]), answered
        )

    def test_plan_never_requires_the_vault(self):
        # Merging reads only public certificates, so unlike minting it never has to
        # declare the vault, closed or not.
        planned = self.run_verb("plan", "signers")

        self.assertEqual(planned["requires"], [])
        self.assertEqual(planned["actions"][0]["kind"], "derived")

    def test_a_secret_destination_requires_the_vault_even_for_public_inputs(self):
        self.schema["groups"]["signers"]["class"] = "secret"
        shutil.rmtree(self.home.private)

        answer = self.run_verb("plan", "signers")

        self.assertEqual(answer["requires"], ["vault-unlocked"])

    def test_group_converges_and_rebuilds_after_a_member_is_republished(self):
        self.run_verb("apply", "signers")
        before = self.merged()
        self.assertEqual(self.run_verb("plan", "signers")["actions"], [])
        self.assertEqual(self.run_verb("apply", "signers")["actions"], [])
        self.assertEqual(self.merged(), before)

        member = GROUP_MEMBERS[0]
        request = self.request("plan", "signers")
        request["promised"] = [f"{member}.public"]
        planned = plugin_pgp.verbs.plan(request)
        self.assertNotIn("commands", planned["actions"][0])

        box = self.home.artifact("public", "pgp", member)
        certificate = generations.current(box).path / "cert.pgp"
        with generations.stage(box) as stage:
            shutil.copyfile(certificate, stage.path / "cert.pgp")

        self.assertTrue(
            any(
                f["level"] == "problem"
                for f in self.run_verb("probe", "signers")["findings"]
            )
        )
        self.run_verb("apply", "signers")
        self.assertGreater(self.merged().number, before.number)

    def test_apply_merges_every_member_certificate(self):
        applied = self.run_verb("apply", "signers")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        merged = (self.merged().path / "signers.asc").read_text()

        # `sq keyring merge` writes one armored block holding every certificate, not one
        # block per certificate — the fingerprint count is `probe`'s to report, not text
        # this test should be parsing.
        self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", merged)
        self.assertNotIn("PRIVATE KEY", merged)

        observed = self.run_verb("probe", "signers")["observed"]
        self.assertEqual(len(observed["fingerprints"]), len(GROUP_MEMBERS))

    def test_explicit_public_members_resolve_to_their_certificate_boxes(self):
        self.schema["groups"]["signers"]["members"] = [
            {"name": f"{member}.public"} for member in GROUP_MEMBERS
        ]
        self.manifest = manifest.Manifest(self.schema)

        planned = self.run_verb("plan", "signers")
        applied = self.run_verb("apply", "signers")

        self.assertIn("merge 2 member", planned["actions"][0]["summary"])
        self.assertIn("merged 2 member certificate", applied["actions"][0]["summary"])
        self.assertEqual(
            len(self.run_verb("probe", "signers")["observed"]["fingerprints"]),
            len(GROUP_MEMBERS),
        )

    def test_apply_defers_the_merge_when_a_member_has_no_certificate_yet(self):
        """A group is a DAG a member at a time, not a batch: a member that has
        simply never been minted yet defers the merge rather than refusing outright, so
        naming a bare member cascades into this without also aborting that member's own
        mint in the same `apply`.
        """
        self.schema["credentials"]["group/three"] = credential(
            "Three <three@example.org>"
        )
        self.schema["groups"]["signers"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)

        applied = self.run_verb("apply", "signers")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        self.assertIn("group/three", applied["actions"][0]["summary"])
        self.assertIsNone(self.merged())

    def test_probe_reports_a_fresh_merge_as_matching(self):
        self.run_verb("apply", "signers")
        answered = self.run_verb("probe", "signers")

        self.assertEqual(answered["facts"]["exists"], True)
        self.assertTrue(
            any(finding["level"] == "ok" for finding in answered["findings"]),
            answered["findings"],
        )

    def test_probe_reports_drift_when_membership_changes(self):
        self.run_verb("apply", "signers")

        # A member declared after the merge, without a re-`apply`, is exactly the
        # staleness `probe` exists to catch; `verify` never heals it (artifact-model.md).
        self.schema["credentials"]["group/three"] = credential(
            "Three <three@example.org>"
        )
        self.schema["groups"]["signers"]["members"] = [
            *({"name": name} for name in GROUP_MEMBERS),
            {"name": "group/three"},
        ]
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "group/three")

        findings = self.run_verb("probe", "signers")["findings"]

        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )

    def test_probe_before_anything_is_merged_reports_absence(self):
        answered = self.run_verb("probe", "signers")

        self.assertEqual(answered["facts"]["exists"], False)

    def test_recover_describes_the_file_without_naming_cryptid(self):
        self.run_verb("apply", "signers")
        steps = self.run_verb("recover", "signers")["steps"]
        document = "\n".join(
            step["title"]
            + " "
            + step["body"]
            + " ".join(shlex.join(command["argv"]) for command in step["commands"])
            for step in steps
        )

        self.assertIn("signers.asc", document)

    def test_proof_is_not_applicable_for_a_group_too(self):
        # A group here is a merge of certificates, not a joint operation to re-verify —
        # `proof` gives the same answer core's dispatcher never needs to special-case for.
        answered = self.run_verb("proof", "signers")

        self.assertEqual(answered["result"], "not-applicable")

    def test_core_resolves_and_dispatches_a_group(self):
        # The whole loop: core's own `resolve`, its dispatcher, a real executable.
        self.on_path()
        target = self.manifest.resolve("signers")

        self.assertEqual(target.kind, "groups")

        applied = plugins.ask("apply", target, self.manifest, self.home)

        self.assertTrue((self.merged().path / "signers.asc").is_file())
        self.assertFalse(applied.is_generative)


def mechanism_schema() -> dict:
    """`alice/primary`, revoked by its own `pgp-revoke` output -- the simplest shape that
    exercises a real `sq key revoke` round trip through `mechanism.py`."""
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {"alice/primary": credential("Alice <alice@example.org>")},
        "outputs": {
            "revoked": {
                "mechanism": "pgp-revoke",
                "plugin": "pgp",
                "type": "pgp",
                "class": "public",
                "config": {"material": "alice/primary.private"},
            }
        },
    }


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Mechanism(Plugin):
    """`pgp-revoke`: an `outputs`-kind target, dispatched through `mechanism.py` rather
    than `mint.py`/`group.py`."""

    def setUp(self):
        super().setUp()
        self.schema = mechanism_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        self.run_verb("apply", "alice/primary")

    def material(self):
        return generations.current(self.home.artifact("secret", "pgp", "alice/primary"))

    def revoked(self):
        return generations.current(self.home.artifact("public", "pgp", "revoked"))

    def test_plan_before_anything_is_revoked_is_generative_and_needs_the_vault(self):
        planned = self.run_verb("plan", "revoked")

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "generative")

    def test_apply_revokes_material_and_the_certificate_names_it(self):
        with patch.object(plugin_pgp.tool, "run", wraps=plugin_pgp.tool.run) as run:
            applied = self.run_verb("apply", "revoked")

        (invocation,) = [
            call.args[0] for call in run.call_args_list if "revoke" in call.args[0]
        ]
        self.assertEqual(invocation[1], "--home")
        self.assertTrue(Path(invocation[2]).is_relative_to(self.home.private))
        self.assertFalse(Path(invocation[2]).exists())

        self.assertEqual(applied["actions"][0]["kind"], "generative")
        certificate = self.revoked().path / plugin_pgp.constants.REVOCATION
        self.assertTrue(certificate.is_file())
        self.assertIn(b"BEGIN PGP PUBLIC KEY BLOCK", certificate.read_bytes())

    def test_apply_records_the_input_generation_it_revoked(self):
        self.run_verb("apply", "revoked")

        recorded = json.loads(
            (self.revoked().path / plugin_pgp.constants.INPUTS).read_text()
        )
        self.assertEqual(recorded["material"], self.material().name)

    def test_plan_does_not_skip_revocation_if_material_will_change(self):
        self.run_verb("apply", "revoked")
        self.assertEqual(self.run_verb("plan", "revoked")["actions"], [])
        request = self.request("plan", "revoked")
        for selector in ("alice/primary", "alice/primary.private"):
            with self.subTest(selector=selector):
                request["promised"] = [selector]
                self.assertEqual(
                    plugin_pgp.verbs.plan(request)["requires"], ["vault-unlocked"]
                )

    def test_a_re_apply_with_no_change_commits_nothing(self):
        first = self.run_verb("apply", "revoked")
        self.assertEqual(first["actions"][0]["kind"], "generative")
        before = self.revoked().name

        second = self.run_verb("apply", "revoked")

        self.assertEqual(second["actions"], [])
        self.assertEqual(self.revoked().name, before)

    def test_probe_before_revoking_reports_absence(self):
        answered = self.run_verb("probe", "revoked")

        self.assertEqual(answered["facts"]["exists"], False)

    def test_probe_after_revoking_reports_currency(self):
        self.run_verb("apply", "revoked")
        answered = self.run_verb("probe", "revoked")

        self.assertEqual(answered["facts"]["exists"], True)
        self.assertTrue(
            any(finding["level"] == "ok" for finding in answered["findings"]),
            answered["findings"],
        )

    def test_probe_reports_stale_once_material_moves_on(self):
        self.run_verb("apply", "revoked")

        # Rewriting the recorded input underneath the current generation, the same way
        # `test_plugin_age.py`'s own staleness test does -- rather than needing a second
        # real primary to mint.
        stale = json.dumps({"material": "stale-generation"})
        (self.revoked().path / plugin_pgp.constants.INPUTS).write_text(stale)

        findings = self.run_verb("probe", "revoked")["findings"]
        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )

    def test_proof_fails_before_anything_is_revoked(self):
        answered = self.run_verb("proof", "revoked")

        self.assertEqual(answered["result"], "failed")

    def test_proof_validates_revocation_with_a_public_consumer(self):
        self.run_verb("apply", "revoked")
        answered = self.run_verb("proof", "revoked")

        self.assertEqual(answered["result"], "proved")

    def test_ordinary_matching_certificate_is_not_a_revocation(self):
        self.run_verb("apply", "revoked")
        certificate = generations.current(
            self.home.artifact("public", "pgp", "alice/primary")
        )
        shutil.copyfile(
            certificate.path / plugin_pgp.constants.CERT,
            self.revoked().path / plugin_pgp.constants.REVOCATION,
        )
        self.assertEqual(self.run_verb("proof", "revoked")["result"], "failed")

    def test_a_damaged_revocation_signature_does_not_prove(self):
        self.run_verb("apply", "revoked")
        candidate = self.revoked().path / plugin_pgp.constants.REVOCATION
        body = candidate.read_text().split("\n\n", 1)[1].split("-----END", 1)[0]
        data = bytearray(
            base64.b64decode(
                "".join(line for line in body.splitlines() if not line.startswith("="))
            )
        )
        # sq's revocation consists of the primary public packet and its revocation
        # signature. Alter the signature, keeping the fingerprint and packet framing.
        data[-1] ^= 1
        candidate.write_bytes(data)
        self.assertEqual(self.run_verb("proof", "revoked")["result"], "failed")

    def test_another_keys_genuine_revocation_does_not_prove(self):
        self.run_verb("apply", "revoked")
        self.schema["credentials"]["alice/other"] = credential(
            "Other <other@example.org>"
        )
        self.run_verb("apply", "alice/other")
        key = generations.current(self.home.artifact("secret", "pgp", "alice/other"))
        candidate = self.revoked().path / plugin_pgp.constants.REVOCATION
        candidate.unlink()
        plugin_pgp.tool.run(
            [
                "sq",
                "key",
                "revoke",
                "--cert-file",
                str(key.path / plugin_pgp.constants.KEY),
                "--reason",
                "unspecified",
                "--message",
                "",
                "--output",
                str(candidate),
            ]
        )
        self.assertEqual(self.run_verb("proof", "revoked")["result"], "failed")

    def test_recover_describes_the_certificate_without_naming_cryptid(self):
        self.run_verb("apply", "revoked")
        steps = self.run_verb("recover", "revoked")["steps"]
        document = "\n".join(
            step["title"]
            + " "
            + step["body"]
            + " ".join(shlex.join(command["argv"]) for command in step["commands"])
            for step in steps
        )

        self.assertIn(plugin_pgp.constants.REVOCATION, document)

    def test_apply_refuses_with_the_vault_closed(self):
        self.run_verb("apply", "revoked")
        shutil.rmtree(self.home.private)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", "revoked")

        self.assertIn("vault is closed", str(refusal.exception))


CERTIFIER = "alice/primary"
DELEGATE = "alice/agent-primary"
DELEGATE_USERID = "Alice Adams (agents) <alice+agents@example.org>"


def certify_schema() -> dict:
    """Two separate certification primaries, and the `pgp-certify` output linking them --
    the arrangement `tests/schema/valid/pgp-agent-identity.nix` declares, reduced to the
    two credentials the certification itself is made from."""
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {
            CERTIFIER: credential("Alice Adams <alice@example.org>"),
            DELEGATE: credential(DELEGATE_USERID),
        },
        "outputs": {
            "agent-certified": {
                "mechanism": "pgp-certify",
                "plugin": "pgp",
                "type": "pgp",
                "class": "public",
                "config": {"material": DELEGATE, "certifier": CERTIFIER},
            }
        },
    }


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Certify(Plugin):
    """`pgp-certify`: one primary vouching for another's user ID, which is the artifact
    that makes a delegated signing identity verifiable rather than merely asserted."""

    def setUp(self):
        super().setUp()
        self.schema = certify_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        self.run_verb("apply", CERTIFIER)
        self.run_verb("apply", DELEGATE)

    def certified(self):
        return generations.current(
            self.home.artifact("public", "pgp", "agent-certified")
        )

    def certification(self) -> Path:
        return self.certified().path / plugin_pgp.constants.CERTIFICATION

    def test_plan_before_certifying_is_generative_and_needs_the_vault(self):
        # The certifier's secret key is what signs, so unlike a merge this cannot be done
        # with the container shut.
        planned = self.run_verb("plan", "agent-certified")

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "generative")
        self.assertIn(DELEGATE_USERID, planned["actions"][0]["summary"])

    def test_apply_writes_a_certification_carrying_no_secret_material(self):
        with patch.object(plugin_pgp.tool, "run", wraps=plugin_pgp.tool.run) as run:
            applied = self.run_verb("apply", "agent-certified")

        (invocation,) = [
            call.args[0] for call in run.call_args_list if "add" in call.args[0]
        ]
        self.assertEqual(invocation[1], "--home")
        self.assertTrue(Path(invocation[2]).is_relative_to(self.home.private))
        self.assertFalse(Path(invocation[2]).exists())

        self.assertEqual(applied["actions"][0]["kind"], "generative")
        self.assertIn(b"BEGIN PGP PUBLIC KEY BLOCK", self.certification().read_bytes())
        self.assertNotIn(b"PRIVATE KEY", self.certification().read_bytes())

    def test_the_certification_is_the_delegates_certificate_not_the_certifiers(self):
        # It is the material's own certificate with a third-party signature added, so it
        # reads back under the material's fingerprint. A file naming the certifier would
        # mean the two arguments had been transposed.
        self.run_verb("apply", "agent-certified")

        delegate = self.run_verb("probe", DELEGATE)["observed"]["certificate"]
        certifier = self.run_verb("probe", CERTIFIER)["observed"]["certificate"]
        observed = plugin_pgp.outputs.inspect(self.certification())

        self.assertEqual(observed["fingerprint"], delegate["fingerprint"])
        self.assertNotEqual(observed["fingerprint"], certifier["fingerprint"])

    def test_apply_records_both_input_generations(self):
        # Either side moving on makes the statement stale: a reissued delegate certificate
        # is a different certificate, and a rotated certifier is a different signer.
        self.run_verb("apply", "agent-certified")

        recorded = json.loads(
            (self.certified().path / plugin_pgp.constants.INPUTS).read_text()
        )

        self.assertEqual(
            json.loads(recorded.pop("config")),
            {
                "material": DELEGATE,
                "certifier": CERTIFIER,
                "userids": self.schema["credentials"][DELEGATE]["config"]["userids"],
            },
        )

        self.assertEqual(
            recorded,
            {
                "material": generations.current(
                    self.home.artifact("public", "pgp", DELEGATE)
                ).name,
                "certifier": generations.current(
                    self.home.artifact("secret", "pgp", CERTIFIER)
                ).name,
            },
        )

    def test_plan_does_not_skip_certification_if_either_input_will_change(self):
        self.run_verb("apply", "agent-certified")
        self.assertEqual(self.run_verb("plan", "agent-certified")["actions"], [])
        request = self.request("plan", "agent-certified")
        for selector in (f"{DELEGATE}.public", f"{CERTIFIER}.private"):
            with self.subTest(selector=selector):
                request["promised"] = [selector]
                self.assertEqual(
                    plugin_pgp.verbs.plan(request)["requires"], ["vault-unlocked"]
                )

    def test_a_re_apply_with_no_change_commits_nothing(self):
        self.run_verb("apply", "agent-certified")
        before = self.certified().name

        again = self.run_verb("apply", "agent-certified")

        self.assertEqual(again["actions"], [])
        self.assertEqual(self.certified().name, before)

    def test_proof_authenticates_the_binding_under_the_certifier(self):
        self.run_verb("apply", "agent-certified")

        self.assertEqual(self.run_verb("proof", "agent-certified")["result"], "proved")

    def test_certifies_the_published_certificate_of_a_card_generated_subject(self):
        producer = f"{DELEGATE}/token"
        self.schema["landings"] = {
            producer: {
                "credential": DELEGATE,
                "recipe": "generate-on-card",
                "type": "pgp",
                "artifacts": {"public": {"class": "public", "payload": "cert.pgp"}},
            }
        }
        self.schema["outputs"]["agent-certified"]["config"]["material"] = (
            f"{DELEGATE}.public"
        )
        certificate = (
            generations.current(self.home.artifact("public", "pgp", DELEGATE)).path
            / "cert.pgp"
        )
        with generations.stage(self.home.artifact("public", "pgp", producer)) as stage:
            certificate.rename(stage.path / "cert.pgp")
        shutil.rmtree(self.home.artifact("secret", "pgp", DELEGATE))

        with patch.object(
            plugin_pgp.tool, "oct", side_effect=AssertionError("token access")
        ):
            selector = f"{DELEGATE}.public"
            observed = self.run_verb("probe", selector)
            self.assertTrue(observed["facts"]["exists"])
            self.assertFalse(any(f["level"] == "problem" for f in observed["findings"]))
            public_gen = generations.current(
                self.home.artifact("public", "pgp", producer)
            )
            self.assertIn(
                str(public_gen.path / "cert.pgp"),
                self.run_verb("recover", selector)["steps"][0]["body"],
            )

            self.run_verb("apply", "agent-certified")
            self.assertEqual(
                self.run_verb("proof", "agent-certified")["result"], "proved"
            )

    def test_proof_fails_before_anything_is_certified(self):
        self.assertEqual(self.run_verb("proof", "agent-certified")["result"], "failed")

    def test_proof_rejects_the_uncertified_certificate_it_was_made_from(self):
        """The proof this mechanism owes is that the file *binds* the user ID to the
        certifier, not that `sq` exited zero writing it.

        Swapping in the delegate's own certificate is the exact near-miss that would pass a
        weaker check: same fingerprint, same user ID, same armor, one missing third-party
        signature. A proof reading only the exit code, or only listing certifications,
        would call this proved.
        """
        self.run_verb("apply", "agent-certified")
        delegate = generations.current(self.home.artifact("public", "pgp", DELEGATE))
        self.certification().write_bytes(
            (delegate.path / plugin_pgp.constants.CERT).read_bytes()
        )

        answered = self.run_verb("proof", "agent-certified")

        self.assertEqual(answered["result"], "failed")
        self.assertIn(DELEGATE_USERID, answered["reason"])

    def test_probe_before_certifying_reports_absence(self):
        answered = self.run_verb("probe", "agent-certified")

        self.assertEqual(answered["facts"]["exists"], False)

    def test_probe_after_certifying_reports_currency(self):
        self.run_verb("apply", "agent-certified")
        answered = self.run_verb("probe", "agent-certified")

        self.assertEqual(answered["facts"]["exists"], True)
        self.assertTrue(
            any(finding["level"] == "ok" for finding in answered["findings"]),
            answered["findings"],
        )

    def test_probe_reports_stale_once_an_input_moves_on(self):
        self.run_verb("apply", "agent-certified")

        stale = json.dumps({"material": "stale-generation", "certifier": "stale"})
        (self.certified().path / plugin_pgp.constants.INPUTS).write_text(stale)

        findings = self.run_verb("probe", "agent-certified")["findings"]

        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )

    def test_a_certifier_that_cannot_certify_is_refused(self):
        # The schema refuses this at evaluation too, but the plugin is handed JSON it did
        # not evaluate, so it forms its own judgment rather than trusting the shape.
        self.schema["credentials"]["alice/sign"] = subkey(CERTIFIER, "signing")
        self.schema["outputs"]["agent-certified"]["config"]["certifier"] = "alice/sign"
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", "agent-certified")

        self.assertIn("signing", str(refusal.exception))

    def test_certifying_a_subkey_is_refused(self):
        # A subkey carries no user IDs of its own, so there is no binding to certify.
        self.schema["credentials"]["alice/agent-sign"] = subkey(DELEGATE, "signing")
        self.schema["outputs"]["agent-certified"]["config"]["material"] = (
            "alice/agent-sign"
        )
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", "agent-certified")

        self.assertIn(DELEGATE, str(refusal.exception))

    def test_certifying_itself_is_refused(self):
        self.schema["outputs"]["agent-certified"]["config"]["certifier"] = DELEGATE
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", "agent-certified")

        self.assertIn("self-signature", str(refusal.exception))

    def test_recover_describes_the_certification_without_naming_cryptid(self):
        self.run_verb("apply", "agent-certified")
        steps = self.run_verb("recover", "agent-certified")["steps"]
        document = "\n".join(
            step["title"]
            + " "
            + step["body"]
            + " ".join(shlex.join(command["argv"]) for command in step["commands"])
            for step in steps
        )

        self.assertIn(plugin_pgp.constants.CERTIFICATION, document)

    def test_apply_refuses_with_the_vault_closed(self):
        shutil.rmtree(self.home.private)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("apply", "agent-certified")

        self.assertIn("vault is closed", str(refusal.exception))


class MechanismDispatch(Plugin):
    """Two mechanisms are siblings, not one plus a default: an output naming neither is
    refused by name rather than silently answered by whichever came first."""

    def test_an_unpublished_mechanism_is_refused_by_name(self):
        self.schema = certify_schema()
        self.schema["outputs"]["agent-certified"]["mechanism"] = "pgp-notarize"
        self.manifest = manifest.Manifest(self.schema)

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            self.run_verb("plan", "agent-certified")

        self.assertIn("pgp-notarize", str(refusal.exception))
        self.assertIn("pgp-certify", str(refusal.exception))
        self.assertIn("pgp-revoke", str(refusal.exception))


LANDING_DEVICE = "yubikey-primary"
LANDING_SERIAL = "4660"
LANDING_SERIAL_AID = "00004660"
LANDING_IDENT = "D276000124010304F5F500004660"
LANDING_USERIDS = ["Alice Adams <alice@example.org>"]


def landing_schema() -> dict:
    """A certification primary (`alice/primary`, the SIG slot) and its encryption subkey
    (`alice/card-decrypt`, DEC), co-resident on the same device -- a shape correlated
    through `certifiedBy`, not through matching `userids`. Built by
    hand rather than through `landing-pgp.nix`, which declares only one credential and a
    `null` serial (schema.md's `serial` follows the device, and that fixture's
    `devices.yubikey-primary` declares none)."""
    credentials = {
        "alice/primary": {
            "type": "pgp",
            "purpose": "certification",
            "policy": {"maxExposure": "hardware"},
            "config": {
                "algorithm": "ed25519",
                "canSign": True,
                "userids": LANDING_USERIDS,
            },
        },
        "alice/card-decrypt": {
            "type": "pgp",
            "purpose": "encryption",
            "policy": {"maxExposure": "hardware"},
            "config": {
                "algorithm": "ed25519",
                "userids": [],
                "certifiedBy": "alice/primary",
            },
        },
    }
    landings = {
        f"{credential}/{LANDING_DEVICE}": {
            "type": "pgp",
            "credential": credential,
            "device": LANDING_DEVICE,
            "recipe": "generate-on-card",
            "serial": LANDING_SERIAL,
            "config": {"touchPolicy": "Cached"},
        }
        for credential in credentials
    }
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "devices": {
            LANDING_DEVICE: {"meta": {"description": ""}, "serial": LANDING_SERIAL}
        },
        "credentials": credentials,
        "landings": landings,
    }


def wait_phases(answer):
    return [
        r["touch"]["phase"].split(" (non-cached")[0]
        for r in answer["requires"]
        if isinstance(r, dict) and "touch" in r
    ]


def landing_slot(
    fingerprint="AAAABBBBCCCCDDDDEEEEFFFF0000111122223333", touch_policy="Off"
):
    return {
        "fingerprint": fingerprint,
        "algorithm": "ed25519",
        "touch_policy": touch_policy,
    }


def landing_inspect(fingerprint: str, *, primary: bool = False) -> str:
    if primary:
        return f"Fingerprint: {fingerprint}\n  Key flags: certification\n"
    return (
        "Fingerprint: FFFF000000000000000000000000000000000000\n"
        "  Key flags: certification\n"
        f"\nSubkey: {fingerprint}\n"
        "  Key flags: signing, transport encryption, "
        "data-at-rest encryption, authentication\n"
    )


class LandingFixtures:
    """Shared helpers for `Landing` and `LandingProof` below -- a plain mixin, not a
    `unittest.TestCase` itself, so its methods don't also register as inherited test
    cases under both class names."""

    def setUp(self):
        super().setUp()
        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)

    def target(self, name: str):
        return self.manifest.resolve(name)

    def request(self, verb: str, name: str, secrets: dict | None = None) -> dict:
        target = self.target(name)
        encoded = plugins.request(verb, target, self.manifest, self.home, secrets or {})
        return json.loads(encoded)

    def run_verb(self, verb: str, name: str, secrets: dict | None = None) -> dict:
        return plugin_pgp.verbs.VERBS[verb](self.request(verb, name, secrets))

    def mock_oct(self, status_sequence: dict):
        """A `tool.oct` stand-in: `list --idents-only` names `LANDING_IDENT`, `info
        --card` reports the application ID this plugin's own `resolve_identifier` parses
        a serial out of, and `status --card` answers from `status_sequence` -- a dict
        keyed by call order (`0`, `1`, ...) so a generate `apply`'s before/after pair gets
        two different observations, or by nothing but `0` for a single read.
        """
        calls = {"status": 0}

        def answer(*args):
            if "list" in args:
                return json.dumps({"idents": [LANDING_IDENT]})
            if "info" in args:
                return json.dumps(
                    {
                        "application_id": (
                            f"D276000124 01 0304 F5F5 {LANDING_SERIAL_AID} 0000"
                        )
                    }
                )
            if "status" in args:
                observed = status_sequence[calls["status"]]
                calls["status"] += 1
                return json.dumps(observed)
            raise AssertionError(f"unexpected oct call: {args}")

        return patch.object(plugin_pgp.tool, "oct", side_effect=answer)

    def declare_copy_to_card(self) -> None:
        """`alice/card-auth`: a vault-minted authentication subkey copied to hardware."""
        self.schema["credentials"]["alice/card-auth"] = {
            "type": "pgp",
            "purpose": "authentication",
            "policy": {"maxExposure": "hardware"},
            "config": {
                "algorithm": "ed25519",
                "userids": [],
                "certifiedBy": "alice/primary",
            },
        }
        self.schema["landings"]["alice/card-auth/yubikey-primary"] = {
            "type": "pgp",
            "credential": "alice/card-auth",
            "device": LANDING_DEVICE,
            "recipe": "copy-to-card",
            "serial": LANDING_SERIAL,
            "config": {"touchPolicy": "Off"},
        }
        self.manifest = manifest.Manifest(self.schema)

    def mock_sq(self, fingerprint: str, *, primary: bool = False):
        """`plugin_pgp.tool.sq` stand-in: enough of `sq inspect`'s prose for
        `scope.inspect` to read a fingerprint back out, for `copy-to-card`'s own read of
        the source credential's certificate -- the same idiom `mock_oct` uses for `oct`."""
        return patch.object(
            plugin_pgp.tool,
            "sq",
            return_value=landing_inspect(fingerprint, primary=primary),
        )

    def seed_credential(self, name: str, fingerprint: str) -> None:
        """A vault-resident secret and certificate for `name`, as `apply` on the
        credential itself would leave behind -- `copy-to-card`'s own source material.
        Content is unread except by the mocked `sq`/`oct` above, so placeholders stand in
        for real key/certificate bytes."""
        self.open_vault()
        secret = plugin_pgp.scope.secret_artifact(self.home, name)
        with generations.stage(secret) as staged:
            (staged.path / plugin_pgp.constants.KEY).write_text("secret key material")
            staged.commit()

        public = plugin_pgp.scope.public_artifact(self.home, name)
        with generations.stage(public) as staged:
            (staged.path / plugin_pgp.constants.CERT).write_text("certificate material")
            staged.commit()

    def seed_record(
        self, name: str, fingerprint: str, touch_policy: str = "Off"
    ) -> None:
        box = plugin_pgp.scope.public_artifact(self.home, name)
        with generations.stage(box) as staged:
            (staged.path / plugin_pgp.landing.LANDING_RECORD).write_text(
                json.dumps(
                    {
                        "fingerprint": fingerprint,
                        "algorithm": "ed25519",
                        "touch_policy": touch_policy,
                    }
                )
            )
            staged.commit()


class Landing(LandingFixtures, Plugin):
    """`landings`-kind `plan`/`apply`/`probe`, driven against a mocked
    `oct` -- there is no hardware double reachable from a unit run, so `tool.oct`/
    `tool.run`/`tool.run_fd_paths` stand in, the same idiom `Tool`'s own mocks use in
    `test_plugin_yubikey.py` for `ykman`. Covers the certification-primary-mints-the-
    keyset design.
    """

    def test_resolve_identifier_matches_by_serial(self):
        with self.mock_oct({0: {}}):
            self.assertEqual(
                plugin_pgp.landing.resolve_identifier(f"00{LANDING_SERIAL}"),
                LANDING_IDENT,
            )

    def test_generation_refuses_unsupported_keyset_options_before_card_access(self):
        child = self.schema["credentials"]["alice/card-decrypt"]["config"]
        for change, message in (
            ({"expiry": "1d"}, "cannot enforce expiry"),
            ({"algorithm": "rsa4096"}, "one algorithm family"),
        ):
            original = dict(child)
            child.update(change)
            with (
                self.subTest(change=change),
                patch.object(
                    plugin_pgp.tool, "oct", side_effect=AssertionError("no card access")
                ),
            ):
                for name in (
                    "alice/primary/yubikey-primary",
                    "alice/card-decrypt/yubikey-primary",
                ):
                    for verb in ("plan", "apply"):
                        with self.assertRaisesRegex(plugin_pgp.errors.Refused, message):
                            self.run_verb(verb, name)
            child.clear()
            child.update(original)

    def test_subkey_plan_accepts_promised_public_artifact_from_primary_landing(self):
        self.open_vault()
        request = self.request("plan", "alice/card-decrypt/yubikey-primary")
        request["promised"] = ["alice/primary.public"]
        with patch.object(
            plugin_pgp.tool,
            "oct",
            side_effect=AssertionError("must defer until primary"),
        ):
            answer = plugin_pgp.landing.landing_plan(request)
        self.assertIn("jointly", answer["actions"][0]["summary"])

    def test_resolve_identifier_refuses_an_unmatched_serial(self):
        with self.mock_oct({0: {}}):
            with self.assertRaises(plugin_pgp.errors.Refused):
                plugin_pgp.landing.resolve_identifier("9999999")

    def test_an_empty_slot_plans_a_joint_generate_with_its_sibling(self):
        self.open_vault()
        with self.mock_oct({0: {}}):
            planned = self.run_verb("plan", "alice/primary/yubikey-primary")

        self.assertEqual(planned["actions"][0]["kind"], "generative")
        self.assertIn("jointly with encryption", planned["actions"][0]["summary"])
        self.assertTrue(planned["actions"][0]["destructive"])

    def test_apply_generates_jointly_and_records_only_its_own_slot(self):
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.openpgp.admin": b"12345678",
                f"pin:{LANDING_DEVICE}.openpgp.user": b"123456",
            }
        )
        after = {
            "signature_key": landing_slot("51600000000000000000000000000000000000AA"),
            "decryption_key": landing_slot("DEC0000000000000000000000000000000000BB"),
        }
        after_touch = {
            name: slot | {"touch_policy": "Cached"} for name, slot in after.items()
        }

        def answer_run_fd_paths(argv, *_args, **_kwargs):
            # `oct admin generate --output PATH ...` writes the certificate to PATH as a
            # side effect of the real tool -- this stand-in does the same, since
            # `landing_apply`'s "generate" shape now renames that file into place
            # (`cert.pgp`, task 15) rather than discarding it.
            if "--output" in argv:
                Path(argv[argv.index("--output") + 1]).write_text(
                    "certificate material"
                )
            return ""

        with (
            self.mock_oct({0: {}, 1: after, 2: after, 3: after_touch}),
            self.mock_sq(after["signature_key"]["fingerprint"], primary=True),
            patch.object(plugin_pgp.tool, "run") as run,
            patch.object(
                plugin_pgp.tool, "run_fd_paths", side_effect=answer_run_fd_paths
            ) as run_fd_paths,
        ):
            applied = self.run_verb("apply", "alice/primary/yubikey-primary", secrets)

        # `run_fd_paths` is also hit by `landing_proof`'s own `oct pubkey`/`oct sign`
        # calls (this landing's purpose is `certification`, i.e. the SIG functional
        # check) after `apply`'s own generate -- read the first call, not the last.
        argv = run_fd_paths.call_args_list[0].args[0]
        self.assertTrue(any(arg.startswith("--userid=") for arg in argv))
        self.assertNotIn("--no-dec", argv)
        self.assertIn("--no-aut", argv)
        run.assert_not_called()
        # `touch` needs the Admin PIN too, so it travels through `run_fd_paths` like
        # `generate`/`import`/`proof`'s own calls do, not bare `run`.
        touch_calls = run_fd_paths.call_args_list[-2:]
        self.assertEqual(
            {call.args[0][call.args[0].index("--key") + 1] for call in touch_calls},
            {"SIG", "DEC"},
        )
        for call in touch_calls:
            touch_argv, touch_secrets = call.args
            self.assertIn("touch", touch_argv)
            self.assertIn("--admin-pin", touch_argv)
            self.assertEqual(set(touch_secrets), {"{admin}"})

        self.assertEqual(
            applied["observed"]["fingerprint"], after["signature_key"]["fingerprint"]
        )

        record = json.loads(
            (
                generations.current(
                    plugin_pgp.scope.public_artifact(
                        self.home, "alice/primary/yubikey-primary"
                    )
                ).path
                / plugin_pgp.landing.LANDING_RECORD
            ).read_text()
        )
        self.assertEqual(record["fingerprint"], after["signature_key"]["fingerprint"])
        self.assertEqual(record["touch_policy"], "Cached")

        # Task 15: `export` is touchless (a describe-time ceiling) and has no PIN to spend
        # reconstructing a certificate live the way `landing_proof`'s own `oct pubkey`
        # readback does -- so `oct admin generate --output`'s own certificate must be
        # persisted into the landing's public generation as `cert.pgp`, not discarded,
        # or `verbs.export` has nothing to read.
        certificate = (
            generations.current(
                plugin_pgp.scope.public_artifact(
                    self.home, "alice/primary/yubikey-primary"
                )
            ).path
            / plugin_pgp.constants.CERT
        )
        self.assertTrue(certificate.is_file())
        self.assertEqual(certificate.read_text(), "certificate material")

    def test_generate_refuses_fixed_sibling_policy_without_local_opt_in(self):
        self.open_vault()
        sibling = self.schema["landings"]["alice/card-decrypt/yubikey-primary"]
        sibling["config"]["touchPolicy"] = "Fixed"
        for verb in ("plan", "apply"):
            with (
                self.subTest(verb=verb),
                self.mock_oct({0: {}}),
                patch.object(plugin_pgp.tool, "run_fd_paths") as mutate,
                self.assertRaisesRegex(
                    plugin_pgp.errors.Refused, "card-decrypt.*allowIrreversible"
                ),
            ):
                self.run_verb(verb, "alice/primary/yubikey-primary")
            mutate.assert_not_called()

    def test_generate_refuses_unverified_sibling_policy_without_publishing(self):
        name = "alice/primary/yubikey-primary"
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.openpgp.admin": b"12345678",
                f"pin:{LANDING_DEVICE}.openpgp.user": b"123456",
            }
        )
        after = {
            "signature_key": landing_slot("primary", "Cached"),
            "decryption_key": landing_slot("sibling", "Off"),
        }

        def mutate(argv, _secrets):
            if "generate" in argv:
                Path(argv[argv.index("--output") + 1]).write_text("certificate")

        with (
            self.mock_oct({0: {}, 1: after, 2: after}),
            patch.object(plugin_pgp.tool, "run_fd_paths", side_effect=mutate),
            patch.object(
                plugin_pgp.landing, "landing_proof", return_value={"result": "proved"}
            ),
            self.assertRaisesRegex(
                plugin_pgp.errors.Refused,
                "encryption touch policy.*nothing was recorded",
            ),
        ):
            self.run_verb("apply", name, secrets)
        self.assertIsNone(
            generations.current(plugin_pgp.scope.public_artifact(self.home, name))
        )

    def test_apply_warns_the_slot_already_mutated_when_generate_leaves_no_key(self):
        # `oct admin generate` is a real hardware mutation that cannot be undone by a
        # retry -- if the card still reports nothing afterwards, the `Refused` has to say
        # so, not just "nothing was recorded" (T17).
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.openpgp.admin": b"12345678",
                f"pin:{LANDING_DEVICE}.openpgp.user": b"123456",
            }
        )

        with (
            self.mock_oct({0: {}, 1: {}}),
            patch.object(plugin_pgp.tool, "run_fd_paths", return_value=""),
        ):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("apply", "alice/primary/yubikey-primary", secrets)

        self.assertIn("cannot be undone by cryptid", str(refusal.exception))

    def test_a_slot_already_recorded_and_matching_is_a_noop(self):
        self.open_vault()
        fingerprint = "51600000000000000000000000000000000000AA"
        self.seed_record("alice/primary/yubikey-primary", fingerprint)

        observed = {"signature_key": landing_slot(fingerprint, "Cached")}
        with self.mock_oct({0: observed, 1: observed, 2: observed}):
            planned = self.run_verb("plan", "alice/primary/yubikey-primary")
            proof = self.run_verb("proof-plan", "alice/primary/yubikey-primary")
            applied = self.run_verb("apply", "alice/primary/yubikey-primary")

        self.assertEqual(planned, {"requires": [], "actions": []})
        self.assertIn({"pin": f"{LANDING_DEVICE}.openpgp.user"}, proof["requires"])
        self.assertIn({"card-present": LANDING_DEVICE}, proof["requires"])
        self.assertEqual(
            wait_phases(proof),
            ["OpenPGP public key readback (SIG)", "OpenPGP signing proof (SIG)"],
        )
        self.assertEqual(applied["actions"], [])

    def test_a_populated_slot_with_no_record_is_adopted_without_regenerating(self):
        fingerprint = "51600000000000000000000000000000000000AA"
        # The proof gate now covers `adopt` too, so this landing's own proof runs --
        # it needs the User PIN (for `oct pubkey`/`oct sign`) even though adoption
        # itself writes nothing to the card.
        secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.openpgp.user": b"123456"})
        after = {"signature_key": landing_slot(fingerprint, "Cached")}

        with (
            self.mock_oct({0: after, 1: after}),
            self.mock_sq(fingerprint, primary=True),
            patch.object(
                plugin_pgp.tool, "run_fd_paths", return_value=""
            ) as run_fd_paths,
        ):
            applied = self.run_verb("apply", "alice/primary/yubikey-primary", secrets)

        # No `generate`/`import` argv reaches `run_fd_paths` -- adoption never writes
        # to the card; only `landing_proof`'s own `oct pubkey`/`oct sign` calls do.
        for call in run_fd_paths.call_args_list:
            self.assertNotIn("generate", call.args[0])
            self.assertNotIn("import", call.args[0])
        self.assertIn("adopted", applied["actions"][0]["summary"])

        record = json.loads(
            (
                generations.current(
                    plugin_pgp.scope.public_artifact(
                        self.home, "alice/primary/yubikey-primary"
                    )
                ).path
                / plugin_pgp.landing.LANDING_RECORD
            ).read_text()
        )
        self.assertEqual(record["fingerprint"], fingerprint)

        adopted = generations.current(
            plugin_pgp.scope.public_artifact(self.home, "alice/primary/yubikey-primary")
        )
        self.assertTrue((adopted.path / plugin_pgp.constants.CERT).is_file())

    def test_a_recorded_fingerprint_disagreeing_with_the_card_is_drifted_not_healed(
        self,
    ):
        self.seed_record(
            "alice/primary/yubikey-primary", "OLD0000000000000000000000000000000000AA"
        )

        with self.mock_oct(
            {
                0: {
                    "signature_key": landing_slot(
                        "NEW0000000000000000000000000000000000BB"
                    )
                }
            }
        ):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("apply", "alice/primary/yubikey-primary")

        self.assertIn("investigation", str(refusal.exception))

    def test_adopted_subkey_publishes_the_proved_certificate_for_consumers(self):
        self.schema["landings"]["alice/card-decrypt/yubikey-primary"]["artifacts"] = {
            "public": {"payload": "landing.json"}
        }
        fingerprint = "DEC0000000000000000000000000000000000BB"
        observed = {"decryption_key": landing_slot(fingerprint, "Cached")}
        certificate = "reconstructed public certificate"
        secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.openpgp.user": b"123456"})

        def native(argv, _pins):
            return (
                certificate
                if "pubkey" in argv
                else plugin_pgp.landing.PROOF_SAMPLE.decode()
            )

        with (
            self.mock_oct({0: observed, 1: observed}),
            self.mock_sq(fingerprint),
            patch.object(plugin_pgp.tool, "run_fd_paths", side_effect=native),
            patch.object(plugin_pgp.tool, "gpg", return_value="ciphertext"),
        ):
            self.run_verb("apply", "alice/card-decrypt/yubikey-primary", secrets)

        paths = plugin_pgp.group.group_certificates(
            self.home, ["alice/card-decrypt"], self.schema
        )
        self.assertEqual(paths[0].read_text(), certificate)

    def test_generating_the_primary_refuses_when_a_sibling_slot_is_occupied(self):
        self.open_vault()
        # SIG is empty; DEC's own slot is already populated, and unrecorded. The primary's
        # `generate` would write DEC too (`--no-dec` follows from `keyset_members`, which
        # sees `alice/card-decrypt` declared here), so `apply`/`plan` refuse outright
        # rather than overwrite material cryptid did not put there.
        dec_fingerprint = "DEC0000000000000000000000000000000000BB"

        with self.mock_oct({0: {"decryption_key": landing_slot(dec_fingerprint)}}):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("plan", "alice/primary/yubikey-primary")

        self.assertIn("reprovision", str(refusal.exception))
        self.assertIn("alice/card-decrypt", str(refusal.exception))

    def test_a_subkey_landing_never_mints_on_an_empty_slot(self):
        self.open_vault()
        # `alice/card-decrypt` can adopt or drift, but it never calls `generate` itself
        # -- an empty slot with nothing else to do is a refusal, not a plan.
        with self.mock_oct({0: {}}):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("plan", "alice/card-decrypt/yubikey-primary")

        self.assertIn("never mints", str(refusal.exception))

    def test_check_landing_scope_refuses_a_signing_purpose_landing(self):
        self.schema["credentials"]["alice/card-sign"] = {
            "type": "pgp",
            "purpose": "signing",
            "policy": {"maxExposure": "hardware"},
            "config": {"algorithm": "ed25519", "userids": LANDING_USERIDS},
        }
        self.schema["landings"]["alice/card-sign/yubikey-primary"] = {
            "type": "pgp",
            "credential": "alice/card-sign",
            "device": LANDING_DEVICE,
            "recipe": "generate-on-card",
            "serial": LANDING_SERIAL,
            "config": {"touchPolicy": "Cached"},
        }
        self.manifest = manifest.Manifest(self.schema)
        target = self.request("plan", "alice/card-sign/yubikey-primary")["target"]

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            plugin_pgp.landing.check_landing_scope(target, self.schema)

        self.assertIn("certification primary", str(refusal.exception))

    def test_check_landing_scope_accepts_a_signing_purpose_copy_to_card_landing(self):
        # `sq` cannot author the embedded backsig `generate-on-card` would need, but
        # `copy-to-card` mints the subkey in the vault under an offline primary first --
        # both secrets are in the room at that moment, so the backsig is no obstacle.
        # This is the shape `protocol-v0.1.0.nix`'s `alice/card-sign` uses.
        self.schema["credentials"]["alice/card-sign"] = {
            "type": "pgp",
            "purpose": "signing",
            "policy": {"maxExposure": "hardware"},
            "config": {
                "algorithm": "ed25519",
                "userids": [],
                "certifiedBy": "alice/primary",
            },
        }
        self.schema["landings"]["alice/card-sign/yubikey-primary"] = {
            "type": "pgp",
            "credential": "alice/card-sign",
            "device": LANDING_DEVICE,
            "recipe": "copy-to-card",
            "serial": LANDING_SERIAL,
            "config": {"touchPolicy": "Cached"},
        }
        self.manifest = manifest.Manifest(self.schema)
        target = self.request("plan", "alice/card-sign/yubikey-primary")["target"]

        scoped = plugin_pgp.landing.check_landing_scope(target, self.schema)

        self.assertEqual(scoped["purpose"], "signing")

    def test_import_command_selects_the_sig_slot_for_a_signing_purpose_landing(self):
        argv = plugin_pgp.landing.import_command(
            LANDING_IDENT, Path("/key.pgp"), "signing", "AAAA"
        )

        self.assertIn("--sig-fp", argv)

    def test_probe_reports_a_key_the_plugin_has_no_record_of(self):
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            probed = self.run_verb("probe", "alice/primary/yubikey-primary")

        self.assertTrue(probed["facts"]["exists"])
        self.assertTrue(
            any(finding["level"] == "warning" for finding in probed["findings"])
        )

    def test_probe_reports_an_undeclared_key_on_a_sibling_slot(self):
        # AUT is populated but no landing on this device declares an authentication
        # credential -- `alice/primary`'s own probe should surface it, since it
        # is the only `certification`-purpose landing on the device.
        sig_fingerprint = "51600000000000000000000000000000000000AA"
        self.seed_record("alice/primary/yubikey-primary", sig_fingerprint)
        aut_fingerprint = "AA700000000000000000000000000000000000CC"

        with self.mock_oct(
            {
                0: {
                    "signature_key": landing_slot(sig_fingerprint),
                    "authentication_key": landing_slot(aut_fingerprint),
                }
            }
        ):
            probed = self.run_verb("probe", "alice/primary/yubikey-primary")

        undeclared = [
            finding
            for finding in probed["findings"]
            if finding["name"] == "undeclared-on-card-key"
        ]
        self.assertEqual(len(undeclared), 1)
        self.assertEqual(undeclared[0]["level"], "info")
        self.assertIn(aut_fingerprint, undeclared[0]["message"])

    def test_copy_to_card_refuses_an_offline_only_credential(self):
        self.declare_copy_to_card()
        self.schema["credentials"]["alice/card-auth"]["policy"]["maxExposure"] = (
            "offline"
        )
        self.manifest = manifest.Manifest(self.schema)
        target = self.request("plan", "alice/card-auth/yubikey-primary")["target"]

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            plugin_pgp.landing.check_landing_scope(target, self.schema)

        self.assertIn("offline", str(refusal.exception))

    def test_generate_on_card_refuses_an_offline_exposure_credential(self):
        self.schema["credentials"]["alice/card-decrypt"]["policy"]["maxExposure"] = (
            "offline"
        )
        self.manifest = manifest.Manifest(self.schema)
        target = self.request("plan", "alice/card-decrypt/yubikey-primary")["target"]

        with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
            plugin_pgp.landing.check_landing_scope(target, self.schema)

        self.assertIn("offline", str(refusal.exception))

    def test_copy_to_card_refuses_before_the_source_credential_has_a_secret(self):
        self.declare_copy_to_card()
        self.open_vault()

        with self.mock_oct({0: {}}):
            with self.assertRaises(plugin_pgp.errors.Refused) as refusal:
                self.run_verb("plan", "alice/card-auth/yubikey-primary")

        self.assertIn("no vault-resident secret", str(refusal.exception))

    def test_copy_to_card_plans_without_card_access_while_closed(self):
        self.declare_copy_to_card()
        request = self.request("plan", "alice/card-auth/yubikey-primary")
        with patch.object(
            plugin_pgp.tool, "oct", side_effect=AssertionError("no card access")
        ):
            for promised in ([], ["alice/card-auth"]):
                with self.subTest(promised=promised):
                    request["promised"] = promised
                    with self.assertRaisesRegex(
                        plugin_pgp.errors.Refused, "vault is shut"
                    ):
                        plugin_pgp.landing.landing_plan(request)

    def test_copy_to_card_plans_against_a_credential_this_batch_promises(self):
        # A batch that mints the credential and lands it plans both before either runs,
        # so the refusal above would make the pair impossible to apply in one go.
        self.declare_copy_to_card()
        self.open_vault()
        request = self.request("plan", "alice/card-auth/yubikey-primary")
        request["promised"] = ["alice/card-auth"]

        planned = plugin_pgp.landing.landing_plan(request)

        self.assertIn("once it has been minted", planned["actions"][0]["summary"])
        self.assertNotIn({"pin": f"{LANDING_DEVICE}.openpgp.user"}, planned["requires"])
        self.assertIn({"pin": f"{LANDING_DEVICE}.openpgp.admin"}, planned["requires"])
        self.assertIn({"card-present": LANDING_DEVICE}, planned["requires"])

    def test_an_empty_slot_plans_a_copy_from_the_vault(self):
        self.declare_copy_to_card()
        fingerprint = "AA700000000000000000000000000000000000DD"
        self.seed_credential("alice/card-auth", fingerprint)

        with self.mock_oct({0: {}}), self.mock_sq(fingerprint):
            planned = self.run_verb("plan", "alice/card-auth/yubikey-primary")

        self.assertEqual(planned["actions"][0]["kind"], "derived")
        self.assertIn("copy", planned["actions"][0]["summary"])
        self.assertTrue(planned["actions"][0]["destructive"])
        # AUT verifies the binding without asking the key to sign or decrypt.
        self.assertEqual(
            planned["requires"],
            [
                "vault-unlocked",
                {"card-present": LANDING_DEVICE},
                {"pin": f"{LANDING_DEVICE}.openpgp.admin"},
            ],
        )

    def test_apply_imports_the_named_fingerprint_into_its_own_slot_only(self):
        self.declare_copy_to_card()
        fingerprint = "A123456789ABCDEF0123456789ABCDEF0123456D"
        self.seed_credential("alice/card-auth", fingerprint)

        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.openpgp.admin": b"12345678",
                f"pin:{LANDING_DEVICE}.openpgp.user": b"123456",
            }
        )
        before_touch = {"authentication_key": landing_slot(fingerprint.lower(), "On")}
        after = {"authentication_key": landing_slot(fingerprint.lower(), "Off")}

        with (
            self.mock_oct({0: {}, 1: before_touch, 2: before_touch, 3: after}),
            self.mock_sq(fingerprint),
            patch.object(plugin_pgp.tool, "run") as run,
            patch.object(
                plugin_pgp.tool, "run_fd_paths", return_value=""
            ) as run_fd_paths,
        ):
            applied = self.run_verb("apply", "alice/card-auth/yubikey-primary", secrets)

        # This is the `copy-to-card` (AUT) shape: `landing_proof` reads binding from the
        # vault-resident certificate rather than `oct pubkey` (the certifying primary is
        # `offline`, not co-resident), and AUT skips the functional check
        # -- so `import` itself is the only call `run_fd_paths` sees.
        argv = run_fd_paths.call_args_list[0].args[0]
        self.assertIn("import", argv)
        self.assertIn("--aut-fp", argv)
        self.assertIn(fingerprint, argv)
        self.assertNotIn("--sig-fp", argv)
        self.assertNotIn("--dec-fp", argv)
        run.assert_not_called()
        # `touch` needs the Admin PIN too, so it travels through `run_fd_paths` like
        # `import`'s own call does, not bare `run`.
        touch_argv, touch_secrets = run_fd_paths.call_args_list[-1].args
        self.assertIn("touch", touch_argv)
        self.assertIn("--admin-pin", touch_argv)
        self.assertEqual(set(touch_secrets), {"{admin}"})

        self.assertEqual(applied["observed"]["fingerprint"], fingerprint)

        record = json.loads(
            (
                generations.current(
                    plugin_pgp.scope.public_artifact(
                        self.home, "alice/card-auth/yubikey-primary"
                    )
                ).path
                / plugin_pgp.landing.LANDING_RECORD
            ).read_text()
        )
        self.assertEqual(record["fingerprint"], fingerprint)
        self.assertEqual(record["touch_policy"], "Off")

    def test_a_copy_to_card_slot_already_matching_is_a_noop(self):
        self.declare_copy_to_card()
        fingerprint = "AA700000000000000000000000000000000000DD"
        self.seed_credential("alice/card-auth", fingerprint)
        self.seed_record("alice/card-auth/yubikey-primary", fingerprint)

        with (
            self.mock_oct({0: {"authentication_key": landing_slot(fingerprint)}}),
            self.mock_sq(fingerprint),
        ):
            applied = self.run_verb("apply", "alice/card-auth/yubikey-primary")

        self.assertEqual(applied["actions"], [])

    def test_source_rotation_requires_explicit_slot_replacement(self):
        self.declare_copy_to_card()
        old = "1111111111111111111111111111111111111111"
        new = "2222222222222222222222222222222222222222"
        self.seed_credential("alice/card-auth", new)
        self.seed_record("alice/card-auth/yubikey-primary", old)
        for verb in ("plan", "apply"):
            with (
                self.subTest(verb=verb),
                self.mock_oct({0: {"authentication_key": landing_slot(old)}}),
                self.mock_sq(new),
                patch.object(plugin_pgp.tool, "run_fd_paths") as mutate,
                self.assertRaisesRegex(
                    plugin_pgp.errors.Refused, "replacing this slot"
                ),
            ):
                self.run_verb(verb, "alice/card-auth/yubikey-primary")
            mutate.assert_not_called()

    def test_matching_key_does_not_hide_a_touch_policy_change(self):
        self.open_vault()
        fingerprint = "OLD-FINGERPRINT"
        self.seed_record("alice/primary/yubikey-primary", fingerprint)
        for verb in ("plan", "apply"):
            with (
                self.subTest(verb=verb),
                self.mock_oct({0: {"signature_key": landing_slot(fingerprint, "Off")}}),
                self.assertRaisesRegex(
                    plugin_pgp.errors.Refused, "explicitly change the policy"
                ),
            ):
                self.run_verb(verb, "alice/primary/yubikey-primary")


class LandingProof(LandingFixtures, Plugin):
    """`landing_proof` itself, called directly via `verbs.proof` rather than
    through `apply`'s own gate -- `Landing`'s own `apply`/`plan` tests above only ever
    exercise `landing_proof` as a side effect of the gate; these drive it head-on."""

    def user_secrets(self) -> dict:
        secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.openpgp.user": b"123456"})
        return secrets

    def test_nothing_on_the_card_yet_fails(self):
        with self.mock_oct({0: {}}):
            proved = self.run_verb(
                "proof", "alice/primary/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "failed")
        self.assertIn("nothing to prove", proved["reason"])

    def test_a_subkey_whose_primary_declares_no_userids_fails(self):
        self.schema["credentials"]["alice/primary"]["config"]["userids"] = []
        self.manifest = manifest.Manifest(self.schema)
        fingerprint = "DEC0000000000000000000000000000000000BB"

        with self.mock_oct({0: {"decryption_key": landing_slot(fingerprint)}}):
            with self.assertRaisesRegex(plugin_pgp.errors.Refused, "userids"):
                self.run_verb(
                    "proof", "alice/card-decrypt/yubikey-primary", self.user_secrets()
                )

    def test_a_bad_binding_signature_fails(self):
        fingerprint = "51600000000000000000000000000000000000AA"
        prose = f"Fingerprint: {fingerprint}\nInvalid: no binding\nBad Signatures: 1\n"

        with (
            self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}),
            patch.object(plugin_pgp.tool, "sq", return_value=prose),
            patch.object(plugin_pgp.tool, "run_fd_paths", return_value=""),
        ):
            proved = self.run_verb(
                "proof", "alice/primary/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "failed")
        self.assertIn("invalid binding signature", proved["reason"])

    def test_authentication_gets_binding_only(self):
        # `alice/card-auth` is `copy-to-card`, so its certifying primary is `offline`
        # rather than co-resident -- binding reads the credential's own
        # vault-resident certificate (`mint_subkey`'s real, already-made self-signature)
        # instead of asking the card to reconstruct one, since there is no primary
        # secret on this card to do that reconstruction with.
        self.declare_copy_to_card()
        fingerprint = "AA700000000000000000000000000000000000DD"
        self.seed_credential("alice/card-auth", fingerprint)

        with (
            self.mock_oct({0: {"authentication_key": landing_slot(fingerprint)}}),
            self.mock_sq(fingerprint),
            patch.object(
                plugin_pgp.tool, "run_fd_paths", return_value=""
            ) as run_fd_paths,
        ):
            proved = self.run_verb(
                "proof", "alice/card-auth/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "proved")
        self.assertIn(plugin_pgp.constants.AUT_PROOF_UNSUPPORTED, proved["reason"])
        # No PIN-spending call at all: AUT skips the functional check, and the offline-
        # primary binding check reads the vault certificate rather than `oct pubkey`.
        run_fd_paths.assert_not_called()

    def test_authentication_requires_a_valid_binding_for_the_exact_slot_key(self):
        self.declare_copy_to_card()
        fingerprint = "AA700000000000000000000000000000000000DD"
        self.seed_credential("alice/card-auth", fingerprint)
        primary = "Fingerprint: OTHER\n  Key flags: certification\n\n"
        for block in (
            f"Subkey: {fingerprint}\n  Invalid: No binding signature at time T\n",
            f"Subkey: {fingerprint}\n  Key flags: signing\n",
            f"Subkey: {fingerprint}00\n  Key flags: authentication\n",
            f"Subkey: {fingerprint}\n  Revoked on: T\n  Key flags: authentication\n",
            f"Subkey: {fingerprint}\n  Expired on: T\n  Key flags: authentication\n",
            f"UserID: {fingerprint}\n",
        ):
            with (
                self.subTest(block=block),
                self.mock_oct({0: {"authentication_key": landing_slot(fingerprint)}}),
                patch.object(plugin_pgp.tool, "sq", return_value=primary + block),
            ):
                proved = self.run_verb("proof", "alice/card-auth/yubikey-primary")
            self.assertEqual(proved["result"], "failed")

    def test_certification_signs_and_verifies(self):
        fingerprint = "51600000000000000000000000000000000000AA"

        with (
            self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}),
            self.mock_sq(fingerprint, primary=True) as sq,
            patch.object(
                plugin_pgp.tool, "run_fd_paths", return_value=""
            ) as run_fd_paths,
        ):
            proved = self.run_verb(
                "proof", "alice/primary/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "proved")
        self.assertIn("a real signature verified", proved["reason"])
        self.assertEqual(run_fd_paths.call_count, 2)  # `oct pubkey`, `oct sign`
        self.assertIn("verify", sq.call_args.args)

    def test_signing_subkey_signs_and_verifies(self):
        self.declare_copy_to_card()
        self.schema["credentials"]["alice/card-auth"]["purpose"] = "signing"
        self.manifest = manifest.Manifest(self.schema)
        fingerprint = "51600000000000000000000000000000000000CC"
        self.seed_credential("alice/card-auth", fingerprint)
        with (
            self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}),
            self.mock_sq(fingerprint) as sq,
            patch.object(
                plugin_pgp.tool, "run_fd_paths", return_value=""
            ) as run_fd_paths,
        ):
            proved = self.run_verb(
                "proof", "alice/card-auth/yubikey-primary", self.user_secrets()
            )
        self.assertEqual(proved["result"], "proved")
        self.assertIn("a real signature verified", proved["reason"])
        self.assertEqual(run_fd_paths.call_count, 1)  # `oct sign`
        self.assertIn("verify", sq.call_args.args)

    def test_encryption_encrypts_and_decrypts(self):
        fingerprint = "DEC0000000000000000000000000000000000BB"

        with (
            self.mock_oct({0: {"decryption_key": landing_slot(fingerprint)}}),
            patch.object(
                plugin_pgp.tool,
                "sq",
                side_effect=[landing_inspect(fingerprint)],
            ),
            # DEC's sample is sealed by `gpg`, not `sq` -- `tool.gpg_invocation`'s own
            # note on why (`oct decrypt` reads only v3 PKESKs; `sq` emits v6).
            patch.object(plugin_pgp.tool, "gpg", return_value="encrypted material"),
            patch.object(
                plugin_pgp.tool,
                "run_fd_paths",
                side_effect=["", plugin_pgp.constants.PROOF_SAMPLE.decode()],
            ) as run_fd_paths,
        ):
            proved = self.run_verb(
                "proof", "alice/card-decrypt/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "proved")
        self.assertIn("a real round trip decrypted", proved["reason"])
        self.assertEqual(run_fd_paths.call_count, 2)  # `oct pubkey`, `oct decrypt`

    def test_copy_to_card_encryption_round_trips_against_the_vault_certificate(self):
        # `alice/card-auth` is declared `authentication` by `declare_copy_to_card`;
        # reused here as `encryption` so the functional half of the offline-primary
        # path (not just AUT's binding-only one, covered above) gets a real exercise:
        # `landing_proof` has to encrypt against the vault-resident certificate rather
        # than a live `oct pubkey` readback, since the certifying primary never touches
        # this card at all.
        self.declare_copy_to_card()
        self.schema["credentials"]["alice/card-auth"]["purpose"] = "encryption"
        self.manifest = manifest.Manifest(self.schema)
        fingerprint = "DEC0000000000000000000000000000000000BB"
        self.seed_credential("alice/card-auth", fingerprint)

        with (
            self.mock_oct({0: {"decryption_key": landing_slot(fingerprint)}}),
            patch.object(
                plugin_pgp.tool,
                "sq",
                side_effect=[landing_inspect(fingerprint)],  # the vault cert
            ) as sq,
            patch.object(plugin_pgp.tool, "gpg", return_value="encrypted material"),
            patch.object(
                plugin_pgp.tool,
                "run_fd_paths",
                return_value=plugin_pgp.constants.PROOF_SAMPLE.decode(),
            ) as run_fd_paths,
        ):
            proved = self.run_verb(
                "proof", "alice/card-auth/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "proved")
        self.assertIn("a real round trip decrypted", proved["reason"])
        # No `oct pubkey` here -- only `oct decrypt`, the functional check itself.
        run_fd_paths.assert_called_once()
        self.assertIn("decrypt", run_fd_paths.call_args.args[0])
        # `sq`'s two calls (`inspect`, `encrypt --for-file`) both name the vault
        # certificate path, not a scratch file `oct pubkey` would have written.
        for call in sq.call_args_list:
            self.assertNotIn("pubkey.pgp", " ".join(str(a) for a in call.args))

    def test_copy_to_card_binding_fails_without_a_vault_certificate(self):
        # The credential's own `apply` has never run, so there is nothing to prove
        # this card's key against yet -- distinct from `_decide`'s own pre-`import`
        # check (`copy_to_card_refuses_before_the_source_credential_has_a_secret`),
        # since `proof` can be invoked standalone against an already-adopted slot.
        self.declare_copy_to_card()
        fingerprint = "AA700000000000000000000000000000000000DD"

        with self.mock_oct({0: {"authentication_key": landing_slot(fingerprint)}}):
            proved = self.run_verb(
                "proof", "alice/card-auth/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "failed")
        self.assertIn("no vault-resident certificate", proved["reason"])

    def test_a_decrypted_mismatch_fails(self):
        fingerprint = "DEC0000000000000000000000000000000000BB"

        with (
            self.mock_oct({0: {"decryption_key": landing_slot(fingerprint)}}),
            patch.object(
                plugin_pgp.tool,
                "sq",
                side_effect=[landing_inspect(fingerprint)],
            ),
            patch.object(plugin_pgp.tool, "gpg", return_value="encrypted material"),
            patch.object(
                plugin_pgp.tool, "run_fd_paths", side_effect=["", "not the sample"]
            ),
        ):
            proved = self.run_verb(
                "proof", "alice/card-decrypt/yubikey-primary", self.user_secrets()
            )

        self.assertEqual(proved["result"], "failed")
        self.assertIn("decrypted something other than", proved["reason"])


class LandingRecover(LandingFixtures, Plugin):
    """`landing_recover` (task 06): PIN-less, `oct status`-only, no vault
    artifact of its own to name unlike a lone credential's `recover`."""

    def test_nothing_landed_says_so_plainly(self):
        with self.mock_oct({0: {}}):
            steps = self.run_verb("recover", "alice/primary/yubikey-primary")["steps"]

        self.assertIn("nothing here to recover", steps[0]["body"])

    def test_it_names_no_cryptid_verb(self):
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            commands = [
                command
                for step in self.run_verb("recover", "alice/primary/yubikey-primary")[
                    "steps"
                ]
                for command in step["commands"]
            ]
        self.assertTrue(commands)
        self.assertTrue(
            all(Path(command["argv"][0]).name != "cryptid" for command in commands)
        )

    def test_the_certification_primary_names_oct_sign(self):
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            rendered = json.dumps(
                self.run_verb("recover", "alice/primary/yubikey-primary")
            )

        self.assertIn("oct", rendered)
        self.assertIn("sign", rendered)
        self.assertIn(fingerprint, rendered)

    def test_the_encryption_subkey_names_oct_decrypt(self):
        fingerprint = "DEC0000000000000000000000000000000000BB"

        with self.mock_oct({0: {"decryption_key": landing_slot(fingerprint)}}):
            rendered = json.dumps(
                self.run_verb("recover", "alice/card-decrypt/yubikey-primary")
            )

        self.assertIn("decrypt", rendered)

    def test_a_copied_signing_subkey_names_its_vault_source_and_sig_slot(self):
        self.declare_copy_to_card()
        self.schema["credentials"]["alice/card-auth"]["purpose"] = "signing"
        self.manifest = manifest.Manifest(self.schema)
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            steps = self.run_verb("recover", "alice/card-auth/yubikey-primary")["steps"]

        self.assertIn("holds a copy", steps[0]["body"])
        self.assertIn("private/pgp/alice/card-auth", steps[0]["body"])
        self.assertNotIn("only copy", steps[0]["body"])
        self.assertIn("SIG slot", steps[2]["body"])
        self.assertEqual(
            steps[2]["commands"][0]["argv"][:4],
            ["oct", "sign", "--card", LANDING_IDENT],
        )
        self.assertIn("vault source 'alice/card-auth'", steps[3]["body"])
        self.assertIn("replacement card", steps[3]["body"])

    def test_a_certification_primary_with_no_recovery_pair_is_not_recoverable(self):
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            rendered = json.dumps(
                self.run_verb("recover", "alice/primary/yubikey-primary")
            )

        self.assertIn("Not recoverable", rendered)
        self.assertIn("by design", rendered)

    def test_a_declared_recovery_pair_is_named_instead(self):
        self.schema["credentials"]["alice/primary"]["meta"] = {
            "recovery": "alice/laptop-pgp-bg"
        }
        self.manifest = manifest.Manifest(self.schema)
        fingerprint = "51600000000000000000000000000000000000AA"

        with self.mock_oct({0: {"signature_key": landing_slot(fingerprint)}}):
            rendered = json.dumps(
                self.run_verb("recover", "alice/primary/yubikey-primary")
            )

        self.assertIn("alice/laptop-pgp-bg", rendered)
        self.assertNotIn("Not recoverable", rendered)


class Audit3Regressions(LandingFixtures, Plugin):
    """Regressions for Audit 03 PGP fixes (`canSign`, traps, probes, proofs, recipes)."""

    def test_mint_passes_can_sign_or_cannot_sign(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_target = {
                "kind": "credentials",
                "name": "alice/primary",
                "attributes": credential("Alice <alice@example.org>"),
            }
            default_attrs = plugin_pgp.scope.check_scope(base_target)
            default_cmd = plugin_pgp.mint.mint(
                root,
                root / "k",
                root / "c",
                root / "r",
                default_attrs,
                default_attrs["userids"],
            )[0]
            self.assertIn("--cannot-sign", default_cmd)
            self.assertNotIn("--can-sign", default_cmd)

            signing_target = {
                "kind": "credentials",
                "name": "alice/primary",
                "attributes": {
                    **credential("Alice <alice@example.org>"),
                    "config": {
                        **credential("Alice <alice@example.org>")["config"],
                        "canSign": True,
                    },
                },
            }
            signing_attrs = plugin_pgp.scope.check_scope(signing_target)
            signing_cmd = plugin_pgp.mint.mint(
                root,
                root / "k",
                root / "c",
                root / "r",
                signing_attrs,
                signing_attrs["userids"],
            )[0]
            self.assertIn("--can-sign", signing_cmd)
            self.assertNotIn("--cannot-sign", signing_cmd)

    def test_mint_subkey_trap_kills_safely_cleans_dollar_two_and_armors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = plugin_pgp.mint.mint_subkey(
                root,
                root / "primary.pgp",
                root / "key.pgp",
                root / "cert.pgp",
                {"algorithm": "ed25519", "purpose": "encryption", "expiry": None},
            )
            script = commands[1][3]
            self.assertIn("|| true; rm -rf --", script)
            self.assertIn('"$2"', script.split("EXIT", 1)[0])
            self.assertIn("--armor", script)

    def test_scope_enforces_can_sign_rules(self):
        schema = landing_schema()
        schema["credentials"]["alice/primary"]["config"]["canSign"] = False
        landing_target = {
            "kind": "landings",
            "name": "alice/primary/yubikey-primary",
            "attributes": schema["landings"]["alice/primary/yubikey-primary"],
        }
        with self.assertRaises(plugin_pgp.errors.Refused):
            plugin_pgp.landing.check_landing_scope(landing_target, schema)

        sub = {
            "kind": "credentials",
            "name": "alice/sub",
            "attributes": {
                **subkey("alice/primary"),
                "config": {**subkey("alice/primary")["config"], "canSign": True},
            },
        }
        with self.assertRaises(plugin_pgp.errors.Refused):
            plugin_pgp.scope.check_scope(sub)

    def test_sole_certifier_warns_only_on_certification_primary(self):
        schema = landing_schema()
        primary_target = {
            "kind": "credentials",
            "name": "alice/primary",
            "attributes": schema["credentials"]["alice/primary"],
        }
        subkey_target = {
            "kind": "credentials",
            "name": "alice/card-decrypt",
            "attributes": schema["credentials"]["alice/card-decrypt"],
        }
        primary_findings = plugin_pgp.credential.sole_certifier(primary_target, schema)
        self.assertEqual([f["name"] for f in primary_findings], ["sole-certifier"])
        self.assertEqual(
            plugin_pgp.credential.sole_certifier(subkey_target, schema), []
        )

    def test_declared_purposes_includes_copy_to_card_and_touch_filters_signing(self):
        self.declare_copy_to_card()
        self.assertIn(
            "authentication",
            plugin_pgp.card.declared_purposes(self.schema, "yubikey-primary"),
        )
        # A signing subkey pointing at the same primary must not overwrite SIG touch policy.
        self.schema["credentials"]["alice/card-sign"] = {
            **subkey("alice/primary", purpose="signing"),
            "policy": {"maxExposure": "hardware"},
        }
        self.schema["landings"]["alice/card-sign/yubikey-primary"] = {
            "type": "pgp",
            "credential": "alice/card-sign",
            "device": "yubikey-primary",
            "recipe": "generate-on-card",
            "config": {"touchPolicy": "Off"},
        }
        policies = plugin_pgp.card.keyset_touch_policies(
            self.schema, "alice/primary", "yubikey-primary"
        )
        self.assertEqual(policies["certification"], "Cached")

    def test_purpose_block_ignores_subkey_in_userid_and_rejects_short_fingerprint(self):
        fp = "AABBCCDD00112233445566778899AABBCCDDEEFF"
        prose = (
            "OpenPGP Certificate.\n\n"
            f"    Fingerprint: {fp}\n"
            "    Key flags: certification\n"
            "    UserID: Alice Subkey: fake <alice@example.org>\n"
        )
        block = plugin_pgp.scope.purpose_block(prose, Path("cert.pgp"), "certification")
        self.assertIn("UserID: Alice Subkey: fake", block)
        with patch.object(plugin_pgp.tool, "sq", return_value=prose):
            self.assertEqual(
                plugin_pgp.scope.purpose_fingerprint(
                    Path("work"), Path("cert.pgp"), "certification"
                ),
                fp,
            )
        bad_prose = (
            "OpenPGP Certificate.\n\n"
            "    Fingerprint: NOTAHEXFP\n"
            "    Key flags: certification\n"
        )
        with (
            patch.object(plugin_pgp.tool, "sq", return_value=bad_prose),
            self.assertRaises(plugin_pgp.errors.Refused),
        ):
            plugin_pgp.scope.purpose_fingerprint(
                Path("work"), Path("cert.pgp"), "certification"
            )

    def test_copy_to_card_primary_proof_respects_can_sign(self):
        fp = "11223344556677889900AABBCCDDEEFF11223344"
        self.schema["credentials"]["alice/primary"] = {
            **credential("Alice <alice@example.org>"),
            "policy": {"maxExposure": "hardware"},
            "config": {
                **credential("Alice <alice@example.org>")["config"],
                "canSign": False,
            },
        }
        self.schema["landings"]["alice/primary/yubikey-primary"] = {
            "type": "pgp",
            "credential": "alice/primary",
            "device": "yubikey-primary",
            "recipe": "copy-to-card",
            "serial": LANDING_SERIAL,
            "config": {"touchPolicy": "On"},
        }
        self.manifest = manifest.Manifest(self.schema)
        with generations.stage(
            self.home.artifact("public", "pgp", "alice/primary"),
            written="20260101T000000",
        ) as staged:
            (staged.path / plugin_pgp.constants.CERT).write_text(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n"
            )

        with self.mock_oct({0: {"signature_key": landing_slot(fp, touch_policy="On")}}):
            plan_no_sign = self.run_verb("proof-plan", "alice/primary/yubikey-primary")
        self.assertEqual(
            wait_phases(plan_no_sign),
            ["OpenPGP certification proof (SIG)"],
        )

        oct_calls: list[list[str]] = []

        def fake_run_fd_paths(argv, secrets):
            oct_calls.append(list(argv))
            if argv[1] == "pubkey":
                return "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n"
            if argv[1] == "sign":
                return "signature"
            raise AssertionError(f"unexpected oct fd-path call: {argv}")

        secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.openpgp.user": b"123456"})
        with (
            self.mock_oct({0: {"signature_key": landing_slot(fp, touch_policy="On")}}),
            patch.object(
                plugin_pgp.tool, "run_fd_paths", side_effect=fake_run_fd_paths
            ),
            patch.object(
                plugin_pgp.tool, "sq", return_value=landing_inspect(fp, primary=True)
            ),
        ):
            proved = self.run_verb("proof", "alice/primary/yubikey-primary", secrets)
        self.assertEqual(proved["result"], "proved")
        self.assertEqual([call[1] for call in oct_calls], ["pubkey"])

        # Enabling canSign adds the detached signature proof (2 touches).
        self.schema["credentials"]["alice/primary"]["config"]["canSign"] = True
        self.manifest = manifest.Manifest(self.schema)
        with self.mock_oct({0: {"signature_key": landing_slot(fp, touch_policy="On")}}):
            plan_can_sign = self.run_verb("proof-plan", "alice/primary/yubikey-primary")
        self.assertEqual(
            wait_phases(plan_can_sign),
            ["OpenPGP certification proof (SIG)", "OpenPGP signing proof (SIG)"],
        )

        oct_calls.clear()
        secrets, _ = plugins.deliver({f"pin:{LANDING_DEVICE}.openpgp.user": b"123456"})
        with (
            self.mock_oct({0: {"signature_key": landing_slot(fp, touch_policy="On")}}),
            patch.object(
                plugin_pgp.tool, "run_fd_paths", side_effect=fake_run_fd_paths
            ),
            patch.object(
                plugin_pgp.tool, "sq", return_value=landing_inspect(fp, primary=True)
            ),
        ):
            proved = self.run_verb("proof", "alice/primary/yubikey-primary", secrets)
        self.assertEqual(proved["result"], "proved")
        self.assertEqual([call[1] for call in oct_calls], ["pubkey", "sign"])

    def test_copy_to_card_authentication_proof_plan_needs_no_vault_or_pin(self):
        self.declare_copy_to_card()
        fp = "AABBCCDD00112233445566778899AABBCCDDEEFF"
        with self.mock_oct({0: {"authentication_key": landing_slot(fp)}}):
            planned = self.run_verb("proof-plan", "alice/card-auth/yubikey-primary")
        self.assertEqual(planned, {"requires": [{"card-present": "yubikey-primary"}]})

    def test_absent_token_landing_probe_and_recover_do_not_crash(self):
        fp = "AABBCCDD00112233445566778899AABBCCDDEEFF"
        with generations.stage(
            self.home.artifact("public", "pgp", "alice/primary/yubikey-primary"),
            written="20260101T000000",
        ) as staged:
            plugin_pgp.card.write_record(staged.path, landing_slot(fp))

        with patch.object(
            plugin_pgp.card,
            "resolve_identifier",
            side_effect=plugin_pgp.errors.Refused("no OpenPGP card attached"),
        ):
            probed = self.run_verb("probe", "alice/primary/yubikey-primary")
            self.assertIsNone(probed["facts"]["exists"])
            self.assertEqual(probed["findings"], [])

            recovered = self.run_verb("recover", "alice/primary/yubikey-primary")
            rendered = json.dumps(recovered)
            self.assertIn("CARD-ID", rendered)
            self.assertIn(fp, rendered)

    def test_copy_to_card_recover_uses_sq_inspect_not_oct_pubkey(self):
        self.declare_copy_to_card()
        fp = "AABBCCDD00112233445566778899AABBCCDDEEFF"
        with self.mock_oct({0: {"authentication_key": landing_slot(fp)}}):
            steps = self.run_verb("recover", "alice/card-auth/yubikey-primary")["steps"]
        read_step = steps[1]
        self.assertEqual(read_step["commands"][0]["argv"][:2], ["sq", "inspect"])
        self.assertNotIn("oct pubkey", json.dumps(read_step))

    def test_landing_probe_flags_algorithm_mismatch(self):
        fp = "AABBCCDD00112233445566778899AABBCCDDEEFF"
        slot = {
            "fingerprint": fp,
            "algorithm": "RSA 4096",
            "touch_policy": "On",
        }
        with generations.stage(
            self.home.artifact("public", "pgp", "alice/primary/yubikey-primary"),
            written="20260101T000000",
        ) as staged:
            plugin_pgp.card.write_record(staged.path, slot)

        with self.mock_oct({0: {"signature_key": slot}}):
            probed = self.run_verb("probe", "alice/primary/yubikey-primary")
        problems = [f for f in probed["findings"] if f["level"] == "problem"]
        self.assertTrue(any("algorithm" in f["message"] for f in problems))

    def test_closed_vault_certify_and_revoke_probes_emit_info_not_warning(self):
        schema = {
            "credentials": {
                "alice/primary": credential("Alice <alice@example.org>"),
                "bob/primary": credential("Bob <bob@example.org>"),
            },
            "outputs": {
                "cert-out": {
                    "type": "pgp",
                    "mechanism": "pgp-certify",
                    "class": "public",
                    "config": {
                        "material": "bob/primary.public",
                        "certifier": "alice/primary.private",
                    },
                },
                "rev-out": {
                    "type": "pgp",
                    "mechanism": "pgp-revoke",
                    "class": "public",
                    "config": {"material": "alice/primary.private"},
                },
            },
        }
        self.manifest = manifest.Manifest(schema)
        self.schema = schema
        with generations.stage(
            self.home.artifact("public", "pgp", "cert-out"), written="20260101T000000"
        ) as staged:
            (staged.path / plugin_pgp.constants.CERTIFICATION).write_text("placeholder")
        with generations.stage(
            self.home.artifact("public", "pgp", "rev-out"), written="20260101T000000"
        ) as staged:
            (staged.path / plugin_pgp.constants.REVOCATION).write_text("placeholder")

        for name in ("cert-out", "rev-out"):
            probed = self.run_verb("probe", name)
            self.assertEqual(probed["facts"]["exists"], True)
            self.assertFalse(
                [f for f in probed["findings"] if f["level"] == "warning"],
                probed["findings"],
            )
            self.assertTrue(
                any(
                    f["name"] == "vault-closed-secret-unread" and f["level"] == "info"
                    for f in probed["findings"]
                ),
                probed["findings"],
            )

    def test_recipes_clean_scratch_and_subkey_landing_is_pointer_only(self):
        # For a vault-minted primary, verify no undeclared revocation.pgp and scratch cleanup.
        vault_schema = {
            "credentials": {"alice/primary": credential("Alice <alice@example.org>")}
        }
        self.schema = vault_schema
        self.manifest = manifest.Manifest(vault_schema)
        primary_recipe = self.run_verb("recipe", "alice/primary")
        all_argv = [
            cmd["argv"] for step in primary_recipe["steps"] for cmd in step["commands"]
        ]
        self.assertTrue(any(argv[:3] == ["rm", "-rf", "--"] for argv in all_argv))
        self.assertNotIn(
            "private/pgp/alice/primary/NEXT_GENERATION/revocation.pgp",
            json.dumps(primary_recipe),
        )

        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)
        subkey_landing_recipe = self.run_verb(
            "recipe", "alice/card-decrypt/yubikey-primary"
        )
        self.assertEqual(len(subkey_landing_recipe["steps"]), 1)
        self.assertIn(
            "alice/primary/yubikey-primary", subkey_landing_recipe["steps"][0]["body"]
        )

    def test_mint_subkey_exports_only_newly_added_subkey(self):
        # Primary already carrying a pre-existing secret subkey must not leak it into
        # a newly minted subkey's `key.pgp`.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "sq"
            work.mkdir(mode=0o700)
            primary = root / "primary.pgp"
            rev = root / "rev.pgp"
            plugin_pgp.tool.sq(
                work,
                "key",
                "generate",
                "--own-key",
                "--without-password",
                "--can-sign",
                "--cipher-suite",
                "cv25519",
                "--userid=Alice <alice@example.org>",
                "--output",
                str(primary),
                "--rev-cert",
                str(rev),
            )
            before = plugin_pgp.tool.sq(work, "inspect", str(primary))
            self.assertIn("Subkey:", before)

            out_key = root / "subkey.pgp"
            out_cert = root / "subcert.pgp"
            for argv in plugin_pgp.mint.mint_subkey(
                work,
                primary,
                out_key,
                out_cert,
                {"purpose": "signing", "algorithm": "ed25519"},
            ):
                plugin_pgp.tool.run(argv)

            inspected = plugin_pgp.tool.sq(work, "inspect", str(out_key))
            subkeys = re.findall(r"Subkey:\s+([0-9A-Fa-f]{40})", inspected)
            self.assertEqual(len(subkeys), 1)
            self.assertNotIn(subkeys[0], before)

    def test_purpose_block_skips_revoked_and_refuses_ambiguous_live_subkeys(self):
        revoked_fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        live_fp = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        second_fp = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        prose = (
            "OpenPGP Certificate.\n\n"
            f"    Subkey: {revoked_fp}\n"
            "    Revoked: 2026-01-01\n"
            "    Key flags: signing\n\n"
            f"    Subkey: {live_fp}\n"
            "    Key flags: signing\n"
        )
        block = plugin_pgp.scope.purpose_block(prose, Path("cert.pgp"), "signing")
        self.assertIn(live_fp, block)

        ambiguous = (
            "OpenPGP Certificate.\n\n"
            f"    Subkey: {live_fp}\n"
            "    Key flags: signing\n\n"
            f"    Subkey: {second_fp}\n"
            "    Key flags: signing\n"
        )
        with self.assertRaisesRegex(plugin_pgp.errors.Refused, "2 live signing"):
            plugin_pgp.scope.purpose_block(ambiguous, Path("cert.pgp"), "signing")

    def test_cached_fixed_and_unknown_touch_policy_validation_and_ordering(self):
        with self.assertRaisesRegex(plugin_pgp.errors.Refused, "allowIrreversible"):
            plugin_pgp.card.touch_policy("t", {"touchPolicy": "CachedFixed"})
        self.assertEqual(
            plugin_pgp.card.touch_policy(
                "t", {"touchPolicy": "CachedFixed", "allowIrreversible": True}
            ),
            "CachedFixed",
        )
        with self.assertRaisesRegex(plugin_pgp.errors.Refused, "unknown touchPolicy"):
            plugin_pgp.card.touch_policy("t", {"touchPolicy": "fixed"})

        order: list[str] = []

        def fake_run(argv, _secrets):
            order.append(argv[argv.index("--policy") + 1])
            return ""

        observed = {
            "signature_key": landing_slot("AA", "Fixed"),
            "decryption_key": landing_slot("BB", "On"),
        }
        with (
            patch.object(plugin_pgp.tool, "run_fd_paths", side_effect=fake_run),
            patch.object(plugin_pgp.card, "status", return_value=observed),
        ):
            plugin_pgp.card.set_touch_policies(
                LANDING_IDENT,
                {"certification": "Fixed", "encryption": "On"},
                {"certification": "AA", "encryption": "BB"},
                "12345678",
            )
        self.assertEqual(order, ["On", "Fixed"])

    def test_reprovisioned_generate_on_card_sibling_routes_to_adopt(self):
        self.open_vault()
        old_fp = "DEC00000000000000000000000000000000000AA"
        new_fp = "DEC00000000000000000000000000000000000BB"
        self.seed_record("alice/card-decrypt/yubikey-primary", old_fp)
        request = self.request("apply", "alice/card-decrypt/yubikey-primary")
        request["prior_destructive"] = [f"{LANDING_DEVICE}.openpgp"]
        with self.mock_oct({0: {"decryption_key": landing_slot(new_fp, "Cached")}}):
            decision = plugin_pgp.landing._decide(request)
        self.assertIsInstance(decision, plugin_pgp.landing.Adopt)

    def test_generate_on_card_proves_dec_before_locking_irreversible_policy(self):
        self.open_vault()
        sibling = self.schema["landings"]["alice/card-decrypt/yubikey-primary"]
        sibling["config"] = {"touchPolicy": "Fixed", "allowIrreversible": True}
        self.manifest = manifest.Manifest(self.schema)
        with self.mock_oct({0: {}}):
            planned = self.run_verb("plan", "alice/primary/yubikey-primary")
        self.assertEqual(
            wait_phases(planned),
            ["OpenPGP signing proof (SIG)", "OpenPGP decryption proof (DEC)"],
        )
        secrets, _ = plugins.deliver(
            {
                f"pin:{LANDING_DEVICE}.openpgp.admin": b"12345678",
                f"pin:{LANDING_DEVICE}.openpgp.user": b"123456",
            }
        )
        after = {
            "signature_key": landing_slot("A" * 40, "Off"),
            "decryption_key": landing_slot("B" * 40, "Off"),
        }

        def mutate(argv, _secrets):
            if "generate" in argv:
                Path(argv[argv.index("--output") + 1]).write_text("cert")
            return ""

        with (
            self.mock_oct({0: {}, 1: after}),
            patch.object(plugin_pgp.tool, "run_fd_paths", side_effect=mutate),
            patch.object(
                plugin_pgp.landing, "landing_proof", return_value={"result": "proved"}
            ),
            patch.object(
                plugin_pgp.landing_proof,
                "prove_generated_dec",
                return_value={"result": "failed", "reason": "dec failed"},
            ),
            patch.object(plugin_pgp.card, "set_touch_policies") as lock,
            self.assertRaisesRegex(plugin_pgp.errors.Refused, "nothing was locked"),
        ):
            self.run_verb("apply", "alice/primary/yubikey-primary", secrets)
        lock.assert_not_called()

    def test_revoke_recover_commands_merge_and_import_cleanly_in_gpg(self):
        self.open_vault()
        self.schema = {
            "credentials": {"alice/primary": credential("Alice <alice@example.org>")},
            "outputs": {
                "rev-out": {
                    "mechanism": "pgp-revoke",
                    "plugin": "pgp",
                    "type": "pgp",
                    "class": "public",
                    "config": {"material": "alice/primary"},
                }
            },
        }
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "alice/primary")
        self.run_verb("apply", "rev-out")
        recovered = self.run_verb("recover", "rev-out")
        commands = [cmd["argv"] for cmd in recovered["steps"][1]["commands"]]
        self.assertEqual(commands[0][:3], ["sq", "keyring", "merge"])
        self.assertEqual(commands[1][:2], ["gpg", "--import"])
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            gnupg = work / "gnupg"
            gnupg.mkdir(mode=0o700)
            merged = work / "revoked-cert.pgp"
            plugin_pgp.tool.run([*commands[0][:-1], str(merged)])
            plugin_pgp.tool.gpg(gnupg, "--import", str(merged))
            listed = plugin_pgp.tool.gpg(gnupg, "--list-keys", "--with-colons")
            self.assertIn("pub:r:", listed)

    def test_certify_and_revoke_refuse_generate_on_card_at_plan_time(self):
        self.schema["outputs"] = {
            "rev-card": {
                "mechanism": "pgp-revoke",
                "plugin": "pgp",
                "type": "pgp",
                "class": "public",
                "config": {"material": "alice/primary"},
            },
            "cert-card": {
                "mechanism": "pgp-certify",
                "plugin": "pgp",
                "type": "pgp",
                "class": "public",
                "config": {
                    "certifier": "alice/primary",
                    "material": "bob/primary",
                },
            },
        }
        self.schema["credentials"]["bob/primary"] = credential("Bob <bob@example.org>")
        self.manifest = manifest.Manifest(self.schema)
        with self.assertRaisesRegex(plugin_pgp.errors.Refused, "generated on card"):
            self.run_verb("plan", "rev-card")
        with self.assertRaisesRegex(plugin_pgp.errors.Refused, "generated on card"):
            self.run_verb("plan", "cert-card")

    def test_landing_probe_reports_missing_copy_to_card_source_cert(self):
        self.declare_copy_to_card()
        fp = "AA" * 20
        self.seed_record("alice/card-auth/yubikey-primary", fp)
        with self.mock_oct({0: {"authentication_key": landing_slot(fp, "Cached")}}):
            probed = self.run_verb("probe", "alice/card-auth/yubikey-primary")
        self.assertTrue(
            any(
                f["name"] == "pgp-source-cert-missing" and f["level"] == "problem"
                for f in probed["findings"]
            ),
            probed["findings"],
        )

    def test_group_plan_returns_valid_deferral_when_members_missing(self):
        self.schema["credentials"]["bob/primary"] = credential("Bob <bob@example.org>")
        self.schema["groups"] = {
            "team": {
                "materializedBy": "pgp",
                "class": "public",
                "output": "team.pgp",
                "members": [{"name": "bob/primary"}],
            }
        }
        self.manifest = manifest.Manifest(self.schema)
        target = self.manifest.resolve("team")
        with patch.object(
            plugins,
            "call",
            side_effect=lambda verb, t, m, h, *_: plugin_pgp.verbs.VERBS[verb](
                self.request(verb, t.name)
            ),
        ):
            answered = plugins.ask("plan", target, self.manifest, self.home)
        self.assertIsNotNone(answered.deferred)
        self.assertEqual(answered.actions, ())
        self.assertEqual(answered.requires, ())

    def test_run_fd_paths_redacts_secrets_on_failure(self):
        with self.assertRaises(plugin_pgp.errors.Refused) as err:
            plugin_pgp.tool.run_fd_paths(
                ["sh", "-c", "echo 'leaked 98765432' >&2; exit 1"],
                {"{admin}": "98765432"},
            )
        self.assertNotIn("98765432", str(err.exception))
        self.assertIn("[redacted]", str(err.exception))

    def test_cansign_probe_matches_sq_minted_signing_subkey(self):
        self.home.private.mkdir(parents=True, exist_ok=True)
        signing = credential("Signer <signer@example.org>")
        signing["config"]["canSign"] = True
        self.schema["credentials"]["alice/signer"] = signing
        self.manifest = manifest.Manifest(self.schema)
        self.run_verb("apply", "alice/signer")
        probed = self.run_verb("probe", "alice/signer")
        self.assertFalse(
            any(f["name"] == "pgp-cansign-agrees" for f in probed["findings"]),
            probed["findings"],
        )
        self.schema["credentials"]["alice/signer"]["config"]["canSign"] = False
        self.manifest = manifest.Manifest(self.schema)
        mismatched = self.run_verb("probe", "alice/signer")
        self.assertTrue(
            any(
                f["name"] == "pgp-cansign-agrees" and f["level"] == "problem"
                for f in mismatched["findings"]
            ),
            mismatched["findings"],
        )


if __name__ == "__main__":
    unittest.main()
