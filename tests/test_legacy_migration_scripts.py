"""Exercise offline helpers with disposable keys and a fake ykman, never hardware."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IMPORTER = ROOT / "helpers/legacy-migration.sh"
RESET = ROOT / "helpers/reset-secondary-applets.sh"


def synthetic_mountpoint(root, private):
    """Permit only the test home's fake mount, never a host mount."""
    bindir = root / "bin"
    bindir.mkdir()
    script = bindir / "mountpoint"
    script.write_text(
        "#!/bin/sh\n"
        '[ "$1" = -q ] && [ "$2" = -- ] && [ "$3" = "$TEST_PRIVATE" ] '
        '&& [ "${TEST_MOUNTED:-1}" = 1 ]\n'
    )
    script.chmod(0o755)
    return {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "TEST_PRIVATE": str(private),
    }


class LegacySshImport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.vault = self.root / "vault"
        self.persist = self.root / "persist"
        (self.home / "private").mkdir(parents=True)
        (self.home / "public").mkdir()
        self.env = synthetic_mountpoint(self.root, self.home / "private")
        (self.vault / "breakglass").mkdir(parents=True)
        (self.persist / "breakglass").mkdir(parents=True)
        self.private = self.vault / "breakglass/breakglass-ssh.20260101T000000"
        self.public = self.persist / "breakglass/breakglass-ssh.pub.20260101T000000"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.private)],
            check=True,
        )
        self.private.with_name(self.private.name + ".pub").replace(self.public)

    def run_import(self, env=None):
        return subprocess.run(
            [
                "bash",
                str(IMPORTER),
                "import-ssh-breakglass",
                str(self.home),
                str(self.vault),
                str(self.persist),
            ],
            text=True,
            capture_output=True,
            env=env or self.env,
        )

    def test_imports_matching_pair_once(self):
        result = self.run_import()
        self.assertEqual(result.returncode, 0, result.stderr)
        private = list((self.home / "private/ssh/Alaestor/ssh-resident-bg").glob("*@1"))
        public = list((self.home / "public/ssh/Alaestor/ssh-resident-bg").glob("*@1"))
        self.assertEqual(len(private), 1)
        self.assertEqual(len(public), 1)
        self.assertEqual(private[0].name, public[0].name)
        self.assertEqual(private[0].stat().st_mode & 0o777, 0o700)
        self.assertEqual(public[0].stat().st_mode & 0o777, 0o755)
        self.assertEqual((public[0] / "metadata").stat().st_mode & 0o777, 0o644)
        self.assertEqual((private[0] / "key").read_bytes(), self.private.read_bytes())
        self.assertEqual(
            (public[0] / "key.pub").read_text().split()[:2],
            self.public.read_text().split()[:2],
        )
        self.assertEqual(self.run_import().returncode, 1)

    def test_refuses_mismatched_public_key_and_allows_retry(self):
        original = self.public.read_bytes()
        self.public.write_text("ssh-ed25519 AAAAwrong test\n")
        result = self.run_import()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stderr)
        for side in ("private", "public"):
            self.assertFalse(
                (self.home / side / "ssh/Alaestor/ssh-resident-bg").exists()
            )
        self.public.write_bytes(original)
        self.assertEqual(self.run_import().returncode, 0)

    def test_ignores_non_timestamped_private_neighbor(self):
        (self.vault / "breakglass/breakglass-ssh.pub.backup").write_text("wrong\n")
        self.assertEqual(self.run_import().returncode, 0)

    def test_refuses_conflicting_public_destination(self):
        existing = self.home / "public/ssh/Alaestor/ssh-resident-bg"
        existing.mkdir(parents=True)
        result = self.run_import()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertTrue(existing.is_dir())

    def test_refuses_closed_vault(self):
        (self.home / "private").rmdir()
        self.assertNotEqual(self.run_import().returncode, 0)

    def test_refuses_unmounted_private_directory(self):
        result = self.run_import({**self.env, "TEST_MOUNTED": "0"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a mounted vault", result.stderr)


@unittest.skipUnless(
    shutil.which("gpg") and shutil.which("sq"), "PGP tools unavailable"
)
class LegacyPgpImport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.vault = self.root / "vault"
        self.persist = self.root / "persist"
        self.gnupg = self.root / "source-gnupg"
        for directory in (
            self.home / "private",
            self.home / "public",
            self.vault / "pgp",
            self.persist / "pgp-cert",
            self.gnupg,
        ):
            directory.mkdir(parents=True)
        self.env = synthetic_mountpoint(self.root, self.home / "private")
        self.gnupg.chmod(0o700)
        (self.gnupg / "gpg-agent.conf").write_text("disable-scdaemon\n")
        env = {**os.environ, "GNUPGHOME": str(self.gnupg)}
        subprocess.run(
            [
                "gpg",
                "--quiet",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-gen-key",
                "Synthetic Migrant <synthetic@example.invalid>",
                "ed25519",
                "cert",
                "0",
            ],
            env=env,
            check=True,
        )
        listing = subprocess.check_output(
            ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
            env=env,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        self.fingerprint = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )
        subprocess.run(
            [
                "gpg",
                "--quiet",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-add-key",
                self.fingerprint,
                "ed25519",
                "sign",
                "1y",
            ],
            env=env,
            check=True,
        )
        self.private = self.vault / "pgp/pgp.key.asc.20260101T000000"
        self.public = self.persist / "pgp-cert/pgp.certificate.asc.20260101T000000"
        with self.private.open("wb") as output:
            subprocess.run(
                ["gpg", "--batch", "--export-secret-keys", "--armor", self.fingerprint],
                env=env,
                stdout=output,
                check=True,
            )
        with self.public.open("wb") as output:
            subprocess.run(
                ["gpg", "--batch", "--export", "--armor", self.fingerprint],
                env=env,
                stdout=output,
                check=True,
            )
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=True)

    def run_import(self):
        return subprocess.run(
            [
                "bash",
                str(IMPORTER),
                "import-pgp-primary",
                str(self.home),
                str(self.vault),
                str(self.persist),
            ],
            text=True,
            capture_output=True,
            env=self.env,
        )

    def test_preserves_primary_fingerprint_and_strips_old_subkeys(self):
        result = self.run_import()
        self.assertEqual(result.returncode, 0, result.stderr)
        private = list((self.home / "private/pgp/Alaestor/pgp-primary").glob("*@1"))
        public = list((self.home / "public/pgp/Alaestor/pgp-primary").glob("*@1"))
        self.assertEqual(len(private), 1)
        self.assertEqual(len(public), 1)
        self.assertEqual(private[0].name, public[0].name)
        inspection = subprocess.check_output(
            [
                "sq",
                "--home",
                "none",
                "--key-store",
                "none",
                "--cert-store",
                "none",
                "inspect",
                str(public[0] / "cert.pgp"),
            ],
            text=True,
        )
        self.assertIn(self.fingerprint, inspection)
        self.assertNotIn("Subkey:", inspection)
        added = self.root / "new-signing-subkey.pgp"
        subprocess.run(
            [
                "sq",
                "--home",
                "none",
                "--key-store",
                "none",
                "--cert-store",
                "none",
                "key",
                "subkey",
                "add",
                f"--cert-file={private[0] / 'key.pgp'}",
                "--without-password",
                "--can-sign",
                "--cipher-suite",
                "cv25519",
                "--output",
                str(added),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        added_inspection = subprocess.check_output(
            [
                "sq",
                "--home",
                "none",
                "--key-store",
                "none",
                "--cert-store",
                "none",
                "inspect",
                str(added),
            ],
            text=True,
        )
        self.assertEqual(added_inspection.count("Subkey:"), 1)
        self.assertEqual(self.run_import().returncode, 1)

    def test_refuses_mismatched_legacy_certificate(self):
        self.public.write_text("not a PGP certificate\n")
        result = self.run_import()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(
            list((self.home / "private/pgp/Alaestor/pgp-primary").glob("*@*"))
        )

    def test_long_vault_path_is_preflighted_before_import(self):
        self.home = self.root / ("long-vault-" * 12)
        (self.home / "private").mkdir(parents=True)
        (self.home / "public").mkdir()
        self.env["TEST_PRIVATE"] = str(self.home / "private")
        result = self.run_import()
        if result.returncode:
            self.assertIn(
                "GPG agent socket path exceeds 107 bytes; no key imported",
                result.stderr,
            )
            self.assertFalse(list((self.home / "private").rglob("key.pgp")))
            self.assertFalse(list((self.home / "private").rglob("private-keys-v1.d")))
        else:
            # GnuPG may use a short, hashed runtime socket on some hosts.
            self.assertEqual(len(list((self.home / "private").rglob("key.pgp"))), 1)


class SecondaryReset(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.log = self.root / "calls"
        fake = self.root / "ykman"
        fake.write_text(
            "#!/bin/sh\n"
            'printf \'%s\\n\' "$*" >> "$YTEST_LOG"\n'
            "if [ \"$*\" = 'list' ]; then\n"
            "  printf 'YubiKey 5 [OTP+FIDO+CCID] Serial: %s\\n' \"$YTEST_ATTACHED\"\n"
            '  [ -z "$YTEST_EXTRA" ] || printf "%s\\n" "$YTEST_EXTRA"\n'
            '  exit "$YTEST_LIST_EXIT"\n'
            "fi\n"
            "if [ \"$*\" = '--device 33205814 fido reset' ]; then\n"
            '  exit "${YTEST_FIDO_EXIT:-0}"\n'
            "fi\n"
        )
        fake.chmod(0o755)

    def run_reset(
        self,
        serial="33205814",
        attached="33205814",
        answer="RESET 33205814\n",
        fido_exit="0",
        extra="",
        list_exit="0",
    ):
        return subprocess.run(
            ["bash", str(RESET), serial],
            input=answer,
            text=True,
            capture_output=True,
            env={
                **os.environ,
                "PATH": f"{self.root}:{os.environ['PATH']}",
                "YTEST_LOG": str(self.log),
                "YTEST_ATTACHED": attached,
                "YTEST_EXTRA": extra,
                "YTEST_LIST_EXIT": list_exit,
                "YTEST_FIDO_EXIT": fido_exit,
            },
        )

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_requires_single_expected_serial_and_exact_confirmation(self):
        self.assertNotEqual(self.run_reset(serial="27413718").returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertNotEqual(self.run_reset(attached="27413718").returncode, 0)
        self.assertEqual(self.calls(), ["list"])
        self.log.unlink()
        self.assertNotEqual(self.run_reset(answer="no\n").returncode, 0)
        self.assertEqual(self.calls(), ["list"])

    def test_refuses_a_serialless_yubikey_or_a_failed_listing(self):
        for options in ({"extra": "Security Key [FIDO]"}, {"list_exit": "1"}):
            with self.subTest(options=options):
                self.assertNotEqual(self.run_reset(**options).returncode, 0)
                self.assertEqual(self.calls(), ["list"])
                self.log.unlink()

    def test_stops_after_failed_fido_reset(self):
        self.assertNotEqual(self.run_reset(fido_exit="1").returncode, 0)
        self.assertEqual(self.calls(), ["list", "list", "--device 33205814 fido reset"])

    def test_runs_only_three_scoped_resets(self):
        result = self.run_reset()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.calls(),
            [
                "list",
                "list",
                "--device 33205814 fido reset",
                "list",
                "--device 33205814 piv reset --force",
                "list",
                "--device 33205814 openpgp reset --force",
            ],
        )


if __name__ == "__main__":
    unittest.main()
