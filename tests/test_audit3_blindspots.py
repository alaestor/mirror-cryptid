"""Regression suite for the five Audit 08 blind spots:

1. End-to-end CLI `.pending` cascade (`plan`, `apply`, `verify`, `RECOVERY.md`)
   with `materializations.<device>`.
2. Closed-vault and absent-token `verify` and `RECOVERY.md` rehearsals across all
   four built-in plugins.
3. Schema-vs-plugin diagnostic registry consistency (every emitted diagnostic
   name declared in Nix).
4. Executable `recipe` (`cryptid explain`) checks verifying clean single-payload
   generations with no stray scratch files.
5. Negative/adversarial tests on `hardware-double` CBOR/TLV parsing and plugin
   corrupt-state / FD boundaries.
"""

from __future__ import annotations

import ast
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cbor2

from cryptid import (
    _plugin_io,
    cli,
    generations,
    manifest,
    plugin_age,
    plugin_pgp,
    plugin_ssh,
    plugin_yubikey,
    plugins,
    recovery,
    roles,
    vault,
    verify,
)
from cryptid.home import Home
from cryptid.manual import Step
from test_plugin_age import landing_schema as age_landing_schema
from test_plugin_pgp import (
    credential as pgp_credential,
    landing_schema as pgp_landing_schema,
    subkey as pgp_subkey,
)
from test_plugin_ssh import landing_schema as ssh_landing_schema

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "hardware-double"))

from responder import CommandAPDU, CTAPApplet, PIVApplet  # noqa: E402


def _install_plugin_bins(directory: Path, kinds: tuple[str, ...]) -> Path:
    """Install real executable shims invoking each built-in plugin CLI."""
    bin_dir = directory / "bin"
    bin_dir.mkdir(exist_ok=True)
    src = str(REPO_ROOT / "src")
    for kind in kinds:
        script = bin_dir / f"cryptid-plugin-{kind}"
        script.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"sys.path.insert(0, {src!r})\n"
            f"from cryptid.plugin_{kind}.cli import main\n"
            "raise SystemExit(main())\n"
        )
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return bin_dir


def _install_absent_hardware_stubs(bin_dir: Path) -> None:
    """Shadow hardware tools so every probe/recover sees zero attached tokens."""
    stubs = {
        "oct": (
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *list*) printf '{\"idents\": []}\\n'; exit 0 ;;\n"
            "  *) echo 'no OpenPGP card attached' >&2; exit 1 ;;\n"
            "esac\n"
        ),
        "ykman": (
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *list*) exit 0 ;;\n"
            "  *) echo 'No YubiKey detected' >&2; exit 1 ;;\n"
            "esac\n"
        ),
        "age-plugin-yubikey": (
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *--version*) printf 'age-plugin-yubikey 0.6.0\\n'; exit 0 ;;\n"
            "  *) echo 'No YubiKeys found' >&2; exit 1 ;;\n"
            "esac\n"
        ),
    }
    for name, body in stubs.items():
        tool = bin_dir / name
        tool.write_text(body)
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)


def _have_tools(*names: str) -> bool:
    return all(shutil.which(name) is not None for name in names)


class PendingCascadeCLI(unittest.TestCase):
    """Blind spot 1: `.pending` cascade through CLI `plan`/`apply`/`verify`/`RECOVERY.md`."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root / "home")
        self.home.create()
        self.home.private.mkdir(mode=0o700)

        self.bin_dir = _install_plugin_bins(self.root, ("yubikey",))
        _install_absent_hardware_stubs(self.bin_dir)
        self.enterContext(
            patch.dict(
                os.environ,
                {"PATH": f"{self.bin_dir}:{os.environ.get('PATH', '')}"},
            )
        )
        self.enterContext(patch("cryptid.selftest.exercise", return_value=[]))

        self.schema = {
            "schemaVersion": 1,
            "vault": {"provider": "age-tarball"},
            "devices": {
                "token": {
                    "serial": 12345678,
                    "meta": {"description": "test token"},
                }
            },
            "deviceSecrets": {
                "token.openpgp": {
                    "type": "yubikey",
                    "class": "secret",
                    "device": "token",
                    "applet": "openpgp",
                    "serial": 12345678,
                    "pins": {
                        "admin": {"producer": "diceware"},
                        "user": {"producer": "diceware"},
                    },
                },
                "token.piv": {
                    "type": "yubikey",
                    "class": "secret",
                    "device": "token",
                    "applet": "piv",
                    "serial": 12345678,
                    "pins": {
                        "pin": {"producer": "diceware"},
                        "puk": {"producer": "diceware"},
                        "management-key": {"producer": "hex"},
                    },
                },
            },
            "materializations": {
                "token": {
                    "materializedBy": "yubikey",
                    "device": "token",
                    "serial": "12345678",
                    "members": ["openpgp", "piv"],
                    "output": "token.env",
                }
            },
        }
        self.manifest = manifest.Manifest(self.schema)

        # Provision PIV so materialization has one healthy sibling alongside openpgp's `.pending`.
        piv_box = self.home.artifact("secret", "yubikey", "token/piv")
        with generations.stage(piv_box, written="20260101T000000") as staged:
            (staged.path / roles.BINDING).write_text("12345678:piv\n")
            (staged.path / roles.FILE).write_text(
                roles.render(
                    {
                        "pin": "123456",
                        "puk": "12345678",
                        "management-key": "0102030405060708090a0b0c0d0e0f10",
                    }
                )
            )
            staged.commit()

        self.enterContext(
            patch.object(cli.Manifest, "read", return_value=self.manifest)
        )
        self.enterContext(patch.object(cli, "refresh", return_value=None))
        self.enterContext(patch.object(vault, "validate_lineage", return_value=None))

    def _write_pending(self, *, confirmed: bool) -> Path:
        openpgp_box = self.home.artifact("secret", "yubikey", "token/openpgp")
        labels = ["reset", "admin", "user"]
        pending_dir, record = plugin_yubikey.pending.start(
            openpgp_box,
            "12345678",
            "openpgp",
            labels,
            current={"admin": "12345678", "user": "123456"},
            candidate={"admin": "87654321", "user": "654321"},
            retries={},
        )
        record["steps"] = {
            "reset": "confirmed",
            "admin": "confirmed",
            "user": "confirmed" if confirmed else "attempted",
        }
        plugin_yubikey.pending.write(pending_dir, record)
        return pending_dir

    def test_interrupted_pending_does_not_crash_plan_verify_or_recovery(self):
        self._write_pending(confirmed=False)

        # Whole-schema verify runs materializations before deviceSecrets and must not crash.
        findings = verify.run(
            cli.whole_schema(self.manifest, []), self.manifest, self.home
        )
        self.assertTrue(verify.failed(findings))
        self.assertTrue(
            any(
                f.target == "token.openpgp" and f.level is verify.Level.PROBLEM
                for f in findings
            ),
            findings,
        )

        # RECOVERY.md regeneration must succeed right after an interrupted failure.
        container = vault.backend(self.manifest.provider, self.home)
        recovery.write(self.manifest, self.home, container)
        doc_text = self.home.recovery.read_text()
        self.assertIn("reconcile pending hardware state", doc_text)

        # Cascading `cryptid plan token.openpgp` includes `materializations.token` and refuses cleanly.
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["--home", str(self.home.root), "plan", "token.openpgp"])
        self.assertNotEqual(rc, 0)
        self.assertIn("pending", (out.getvalue() + err.getvalue()).lower())

    def test_confirmed_pending_promotes_and_cascades_materialization_via_cli(self):
        pending_dir = self._write_pending(confirmed=True)

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            plan_rc = cli.run_plan(self.home, ["token.openpgp"])
        self.assertEqual(plan_rc, 0, out.getvalue() + err.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            apply_rc = cli.run_apply(self.home, ["token.openpgp"], assume_yes=True)
        self.assertEqual(apply_rc, 0, out.getvalue() + err.getvalue())

        # Pending journal promoted cleanly and materialization rebuilt with both applets.
        self.assertFalse(pending_dir.exists())
        current_openpgp = generations.current(
            self.home.artifact("secret", "yubikey", "token/openpgp")
        )
        self.assertIsNotNone(current_openpgp)
        self.assertEqual(
            roles.parse((current_openpgp.path / roles.FILE).read_text()),
            {"admin": "87654321", "user": "654321"},
        )
        mat_gen = generations.current(self.home.artifact("secret", "yubikey", "token"))
        self.assertIsNotNone(mat_gen)
        materialized = roles.parse((mat_gen.path / "token.env").read_text())
        self.assertEqual(materialized["OPENPGP_ADMIN"], "87654321")
        self.assertEqual(materialized["PIV_PIN"], "123456")


@unittest.skipUnless(
    _have_tools("sq", "age", "age-keygen", "ssh-keygen"),
    "requires sq, age, age-keygen, and ssh-keygen on PATH",
)
class ClosedVaultAndAbsentTokenRehearsal(unittest.TestCase):
    """Blind spot 2: closed-vault and absent-token `verify` & `RECOVERY.md` across plugins."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root / "home")
        self.home.create()
        self.home.private.mkdir(mode=0o700)

        self.bin_dir = _install_plugin_bins(self.root, ("pgp", "age", "ssh", "yubikey"))
        _install_absent_hardware_stubs(self.bin_dir)
        self.enterContext(
            patch.dict(
                os.environ,
                {"PATH": f"{self.bin_dir}:{os.environ.get('PATH', '')}"},
            )
        )

        self.schema = {
            "schemaVersion": 1,
            "vault": {"provider": "age-tarball"},
            "devices": {
                "token": {"serial": "12345678", "meta": {"description": "absent token"}}
            },
            "deviceSecrets": {
                "token.openpgp": {
                    "type": "yubikey",
                    "class": "secret",
                    "device": "token",
                    "applet": "openpgp",
                    "serial": "12345678",
                    "pins": {"admin": {"producer": "diceware"}},
                }
            },
            "materializations": {
                "token": {
                    "materializedBy": "yubikey",
                    "device": "token",
                    "members": ["openpgp"],
                    "output": "token.env",
                }
            },
            "credentials": {
                "alice/primary": {
                    **pgp_credential("Alice <alice@example.org>"),
                    "policy": {"maxExposure": "offline", "rotationCadence": "never"},
                },
                "bob/primary": {
                    **pgp_credential("Bob <bob@example.org>"),
                    "policy": {"maxExposure": "offline", "rotationCadence": "never"},
                },
                "alice/card-primary": {
                    **pgp_credential("Card <card@example.org>"),
                    "policy": {"maxExposure": "hardware", "rotationCadence": "never"},
                    "config": {
                        **pgp_credential("Card <card@example.org>")["config"],
                        "canSign": True,
                    },
                },
                "alice/laptop-age": {
                    "type": "age",
                    "purpose": "encryption",
                    "policy": {"maxExposure": "offline", "rotationCadence": "never"},
                    "config": {"algorithm": "x25519"},
                },
                "alice/card-age": {
                    "type": "age",
                    "purpose": "encryption",
                    "policy": {"maxExposure": "hardware", "rotationCadence": "never"},
                    "config": {"algorithm": "p256"},
                },
                "alice/laptop-ssh": {
                    "type": "ssh",
                    "purpose": "authentication",
                    "policy": {"maxExposure": "offline", "rotationCadence": "never"},
                    "config": {"algorithm": "ed25519"},
                },
            },
            "landings": {
                "alice/card-primary/token": {
                    "type": "pgp",
                    "credential": "alice/card-primary",
                    "device": "token",
                    "recipe": "generate-on-card",
                    "serial": "12345678",
                    "config": {"touchPolicy": "On"},
                },
                "alice/card-age/token": {
                    "type": "age",
                    "credential": "alice/card-age",
                    "device": "token",
                    "recipe": "generate-on-card",
                    "serial": "12345678",
                    "config": {
                        "type": "tag",
                        "slot": "82",
                        "pinPolicy": "once",
                        "touchPolicy": "cached",
                    },
                },
            },
            "outputs": {
                "revoked": {
                    "type": "pgp",
                    "plugin": "pgp",
                    "mechanism": "pgp-revoke",
                    "class": "public",
                    "config": {"material": "alice/primary.private"},
                },
                "certified": {
                    "type": "pgp",
                    "plugin": "pgp",
                    "mechanism": "pgp-certify",
                    "class": "public",
                    "config": {
                        "material": "bob/primary.public",
                        "certifier": "alice/primary.private",
                    },
                },
                "sealed-public": {
                    "type": "age",
                    "plugin": "age",
                    "mechanism": "age-encrypt",
                    "class": "public",
                    "config": {
                        "material": "alice/primary.private",
                        "recipients": "alice/laptop-age.public",
                    },
                },
                "sealed-secret": {
                    "type": "age",
                    "plugin": "age",
                    "mechanism": "age-encrypt",
                    "class": "secret",
                    "config": {
                        "material": "alice/primary.private",
                        "recipients": "alice/laptop-age.public",
                    },
                },
            },
        }
        self.manifest = manifest.Manifest(self.schema)

        # Apply software targets while vault is open.
        for name, mod in (
            ("alice/primary", plugin_pgp),
            ("bob/primary", plugin_pgp),
            ("alice/laptop-age", plugin_age),
            ("alice/laptop-ssh", plugin_ssh),
            ("revoked", plugin_pgp),
            ("certified", plugin_pgp),
            ("sealed-public", plugin_age),
            ("sealed-secret", plugin_age),
        ):
            req = json.loads(
                plugins.request(
                    "apply", self.manifest.resolve(name), self.manifest, self.home, {}
                )
            )
            mod.verbs.VERBS["apply"](req)

        # Stage recorded landing state for the two absent-token landings.
        card_key = self.root / "card-primary-key.pgp"
        card_cert = self.root / "card-primary-cert.pgp"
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
                "generate",
                "--without-password",
                "--own-key",
                "--cannot-encrypt",
                "--cannot-authenticate",
                "--can-sign",
                "--userid",
                "Card <card@example.org>",
                "--output",
                str(card_key),
                "--rev-cert",
                str(self.root / "card-primary.rev"),
            ],
            check=True,
            capture_output=True,
        )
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
                "delete",
                "--cert-file",
                str(card_key),
                "--output",
                str(card_cert),
            ],
            check=True,
            capture_output=True,
        )
        with generations.stage(
            self.home.artifact("public", "pgp", "alice/card-primary/token"),
            written="20260101T000000",
        ) as staged:
            (staged.path / "cert.pgp").write_bytes(card_cert.read_bytes())
            plugin_pgp.card.write_record(
                staged.path,
                {
                    "fingerprint": "AABBCCDD00112233445566778899AABBCCDDEEFF",
                    "algorithm": "Ed25519",
                    "touch_policy": "On",
                },
            )
            staged.commit()

        with generations.stage(
            self.home.artifact("public", "age", "alice/card-age/token"),
            written="20260101T000000",
        ) as staged:
            (staged.path / "recipient.txt").write_text(
                "age1yubikey1q000000000000000000000000000000000000000000000000000000\n"
            )
            _plugin_io.write_json_record(
                staged.path / "landing.json",
                {
                    "slot": "82",
                    "serial": "12345678",
                    "recipient": "age1yubikey1q000000000000000000000000000000000000000000000000000000",
                    "pin_policy": "once",
                    "touch_policy": "cached",
                },
            )
            staged.commit()

        # Provision device secret & materialization before closing the vault.
        with generations.stage(
            self.home.artifact("secret", "yubikey", "token/openpgp"),
            written="20260101T000000",
        ) as staged:
            (staged.path / roles.FILE).write_text(roles.render({"admin": "12345678"}))
            staged.commit()
        with generations.stage(
            self.home.artifact("secret", "yubikey", "token"),
            written="20260101T000000",
        ) as staged:
            (staged.path / "token.env").write_text(
                roles.render({"OPENPGP_ADMIN": "12345678"})
            )
            staged.commit()

        # Close the vault: private/ disappears completely.
        shutil.rmtree(self.home.private)

    def test_closed_vault_and_absent_token_verify_and_recovery_rehearsal(self):
        findings = verify.run(
            cli.whole_schema(self.manifest, []), self.manifest, self.home
        )
        problems = [f for f in findings if f.level is verify.Level.PROBLEM]
        self.assertEqual(problems, [], problems)

        # Public outputs with secret inputs emit INFO (`vault-closed-secret-unread`), never WARNING.
        for name in ("revoked", "certified", "sealed-public"):
            target_findings = [f for f in findings if f.target == name]
            self.assertFalse(
                [f for f in target_findings if f.level is verify.Level.WARNING],
                target_findings,
            )
            self.assertTrue(
                any(
                    f.name == "vault-closed-secret-unread"
                    and f.level is verify.Level.INFO
                    for f in target_findings
                ),
                target_findings,
            )

        # RECOVERY.md builds cleanly with vault closed and token absent.
        container = vault.backend(self.manifest.provider, self.home)
        recovery.write(self.manifest, self.home, container)
        doc_text = self.home.recovery.read_text()
        for expected in (
            "alice/primary",
            "alice/card-primary/token",
            "alice/card-age/token",
            "sealed-public",
            "sealed-secret",
            "token.openpgp",
            "token.env",
        ):
            self.assertIn(expected, doc_text)


class DiagnosticRegistryConsistency(unittest.TestCase):
    """Blind spot 3: every emitted diagnostic name in Python must be declared in Nix."""

    def _nix_declared_diagnostics(self) -> set[str]:
        declared: set[str] = set()
        nix_files = [
            REPO_ROOT / "modules/lib/_schema/schema.nix",
            *sorted((REPO_ROOT / "modules/plugins/_schema").glob("*.nix")),
        ]
        # Extract `diagnosticNames = [ ... ];` and `diagnostics = [ ... ];` blocks.
        block_re = re.compile(
            r"\b(?:diagnosticNames|diagnostics)\s*=\s*\[(.*?)\];", re.S
        )
        string_re = re.compile(r'"([a-z0-9][a-z0-9-]*)"')
        for path in nix_files:
            text = path.read_text()
            for match in block_re.finditer(text):
                declared.update(string_re.findall(match.group(1)))
        return declared

    def _python_emitted_diagnostics(self) -> set[str]:
        emitted: set[str] = set()
        # Extract core diagnostic names passed to `Finding(..., name=...)` in `verify.py`.
        verify_path = REPO_ROOT / "src/cryptid/verify.py"
        verify_tree = ast.parse(verify_path.read_text(), filename=str(verify_path))
        for node in ast.walk(verify_tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Name) and func.id == "Finding"):
                continue
            name_node = None
            if len(node.args) >= 4:
                name_node = node.args[3]
            for kw in node.keywords:
                if kw.arg == "name":
                    name_node = kw.value
            if isinstance(name_node, ast.Constant) and isinstance(name_node.value, str):
                emitted.add(name_node.value)

        plugin_files = sorted((REPO_ROOT / "src/cryptid").glob("plugin_*/*.py"))

        for path in plugin_files:
            tree = ast.parse(path.read_text(), filename=str(path))
            constants: dict[str, str] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (
                            isinstance(target, ast.Name)
                            and target.id == "FINDING"
                            and isinstance(node.value, ast.Constant)
                            and isinstance(node.value.value, str)
                        ):
                            constants[target.id] = node.value.value
                            emitted.add(node.value.value)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                keys = {
                    k.value: v
                    for k, v in zip(node.keys, node.values, strict=True)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
                if "level" in keys and "name" in keys:
                    val = keys["name"]
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        emitted.add(val.value)
                    elif isinstance(val, ast.Name) and val.id in constants:
                        emitted.add(constants[val.id])
        return emitted

    def test_every_emitted_diagnostic_is_declared_in_nix_schema(self):
        declared = self._nix_declared_diagnostics()
        emitted = self._python_emitted_diagnostics()
        self.assertTrue(declared, "failed to parse declared diagnostics from Nix")
        undeclared = sorted(emitted - declared)
        self.assertEqual(
            undeclared,
            [],
            f"diagnostics emitted in Python but missing from Nix schema: {undeclared}",
        )


@unittest.skipUnless(
    _have_tools("sq", "gpg", "gpgconf", "age", "age-keygen", "ssh-keygen"),
    "requires sq, gpg, age, and ssh-keygen on PATH",
)
class ExecutableCleanRecipes(unittest.TestCase):
    """Blind spot 4: executed recipes leave clean, single-payload generations."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root / "home")
        self.home.create()
        self.home.private.mkdir(mode=0o700)

    def _run_recipe(self, schema: dict, name: str, mod) -> dict[Path, Path]:
        model = manifest.Manifest(schema)
        req = json.loads(
            plugins.request("recipe", model.resolve(name), model, self.home, {})
        )
        answer = mod.verbs.VERBS["recipe"](req)
        commands = [
            cmd for step in answer["steps"] for cmd in Step.parse(step).commands
        ]
        script = "\n".join(cmd.render() for cmd in commands)
        result = subprocess.run(
            ["sh", "-eu", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(
            result.returncode, 0, f"{name} recipe failed:\n{result.stderr}"
        )
        created: dict[Path, Path] = {}
        for cmd in commands:
            if cmd.argv[:3] == ("mkdir", "-m", "700"):
                for arg in cmd.argv[3:]:
                    p = Path(arg)
                    if "@" in p.name:
                        created[p.parent] = p
        return created

    def _replace_and_run_recipe(
        self, schema: dict, name: str, mod, produced: dict[Path, Path]
    ) -> dict[Path, Path]:
        model = manifest.Manifest(schema)
        req = json.loads(
            plugins.request("recipe", model.resolve(name), model, self.home, {})
        )
        answer = mod.verbs.VERBS["recipe"](req)
        serialized = json.dumps(answer)
        for box, gen in produced.items():
            serialized = serialized.replace(str(box / "GENERATION"), str(gen))
        commands = [
            cmd
            for step in json.loads(serialized)["steps"]
            for cmd in Step.parse(step).commands
        ]
        script = "\n".join(cmd.render() for cmd in commands)
        result = subprocess.run(
            ["sh", "-eu", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(
            result.returncode, 0, f"{name} recipe failed:\n{result.stderr}"
        )
        created: dict[Path, Path] = {}
        for cmd in commands:
            if cmd.argv[:3] == ("mkdir", "-m", "700"):
                for arg in cmd.argv[3:]:
                    p = Path(arg)
                    if "@" in p.name:
                        created[p.parent] = p
        return created

    def test_executed_recipes_produce_only_declared_payloads(self):
        schema = {
            "schemaVersion": 1,
            "vault": {"provider": "age-tarball"},
            "artifacts": {
                "alice/primary.private": {
                    "type": "pgp",
                    "class": "secret",
                    "credential": "alice/primary",
                    "side": "private",
                    "payload": "key.pgp",
                },
                "alice/primary.public": {
                    "type": "pgp",
                    "class": "public",
                    "credential": "alice/primary",
                    "side": "public",
                    "payload": "cert.pgp",
                },
                "bob/primary.public": {
                    "type": "pgp",
                    "class": "public",
                    "credential": "bob/primary",
                    "side": "public",
                    "payload": "cert.pgp",
                },
                "alice/age.public": {
                    "type": "age",
                    "class": "public",
                    "credential": "alice/age",
                    "side": "public",
                    "payload": "recipient.txt",
                },
                "alice/ssh.public": {
                    "type": "ssh",
                    "class": "public",
                    "credential": "alice/ssh",
                    "side": "public",
                    "payload": "key.pub",
                },
            },
            "credentials": {
                "alice/primary": pgp_credential("Alice <alice@example.org>"),
                "bob/primary": pgp_credential("Bob <bob@example.org>"),
                "alice/subkey": pgp_subkey("alice/primary", "encryption"),
                "alice/age": {
                    "type": "age",
                    "purpose": "encryption",
                    "policy": {"maxExposure": "offline"},
                    "config": {"algorithm": "x25519"},
                },
                "alice/ssh": {
                    "type": "ssh",
                    "purpose": "authentication",
                    "policy": {"maxExposure": "offline"},
                    "config": {"algorithm": "ed25519"},
                },
            },
            "groups": {
                "pgp-ring": {
                    "materializedBy": "pgp",
                    "class": "public",
                    "output": "ring.pgp",
                    "members": [
                        {"name": "alice/primary.public", "type": "pgp"},
                        {"name": "bob/primary.public", "type": "pgp"},
                    ],
                },
                "age-recips": {
                    "materializedBy": "age",
                    "class": "public",
                    "output": "recipients.txt",
                    "members": [{"name": "alice/age.public", "type": "age"}],
                },
                "ssh-signers": {
                    "materializedBy": "ssh",
                    "class": "public",
                    "output": "allowed_signers",
                    "members": [
                        {
                            "name": "alice/ssh.public",
                            "type": "ssh",
                            "principals": ["alice@example.org"],
                        }
                    ],
                },
            },
            "outputs": {
                "revoked": {
                    "type": "pgp",
                    "mechanism": "pgp-revoke",
                    "class": "public",
                    "config": {"material": "alice/primary.private"},
                },
                "certified": {
                    "type": "pgp",
                    "mechanism": "pgp-certify",
                    "class": "public",
                    "config": {
                        "material": "bob/primary.public",
                        "certifier": "alice/primary.private",
                    },
                },
                "sealed": {
                    "type": "age",
                    "mechanism": "age-encrypt",
                    "class": "public",
                    "config": {
                        "material": "alice/primary.private",
                        "recipients": "age-recips",
                    },
                },
            },
        }
        produced: dict[Path, Path] = {}
        expected_files: dict[tuple[str, str], set[str]] = {
            ("private", "pgp/alice/primary"): {"key.pgp"},
            ("public", "pgp/alice/primary"): {"cert.pgp"},
            ("private", "pgp/bob/primary"): {"key.pgp"},
            ("public", "pgp/bob/primary"): {"cert.pgp"},
            ("private", "pgp/alice/subkey"): {"key.pgp"},
            ("public", "pgp/alice/subkey"): {"cert.pgp"},
            ("private", "age/alice/age"): {"identity.txt"},
            ("public", "age/alice/age"): {"recipient.txt"},
            ("private", "ssh/alice/ssh"): {"key"},
            ("public", "ssh/alice/ssh"): {"key.pub"},
            ("public", "pgp/pgp-ring"): {"ring.pgp"},
            ("public", "age/age-recips"): {"recipients.txt"},
            ("public", "ssh/ssh-signers"): {"allowed_signers"},
            ("public", "pgp/revoked"): {"revocation.pgp"},
            ("public", "pgp/certified"): {"certification.pgp"},
            ("public", "age/sealed"): {"sealed.age"},
        }

        for name, mod in (
            ("alice/primary", plugin_pgp),
            ("bob/primary", plugin_pgp),
            ("alice/subkey", plugin_pgp),
            ("alice/age", plugin_age),
            ("alice/ssh", plugin_ssh),
            ("pgp-ring", plugin_pgp),
            ("age-recips", plugin_age),
            ("ssh-signers", plugin_ssh),
            ("revoked", plugin_pgp),
            ("certified", plugin_pgp),
            ("sealed", plugin_age),
        ):
            produced.update(self._replace_and_run_recipe(schema, name, mod, produced))

        for (tree, rel), expected in expected_files.items():
            box = self.home.root / tree / rel
            self.assertIn(box, produced, f"missing generation for {tree}/{rel}")
            actual = {entry.name for entry in produced[box].iterdir()}
            self.assertEqual(
                actual,
                expected,
                f"stray or missing files in {tree}/{rel}: got {actual}, expected {expected}",
            )

    def test_hardware_and_null_serial_recipes_avoid_known_bugs(self):
        # SSH PIV recipe must not emit nonexistent `ykman piv keys sign` or empty secret gen.
        ssh_piv_schema = {
            "schemaVersion": 1,
            "vault": {"provider": "age-tarball"},
            "devices": {"token": {"serial": 12345678, "meta": {"description": ""}}},
            "credentials": {
                "alice/piv": {
                    "type": "ssh",
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "ecdsa-p256"},
                }
            },
            "landings": {
                "alice/piv/token": {
                    "type": "ssh",
                    "credential": "alice/piv",
                    "device": "token",
                    "recipe": "copy-to-piv",
                    "serial": 12345678,
                    "config": {
                        "slot": "9a",
                        "pinPolicy": "once",
                        "touchPolicy": "cached",
                    },
                }
            },
        }
        model = manifest.Manifest(ssh_piv_schema)
        piv_recipe = plugin_ssh.verbs.VERBS["recipe"](
            json.loads(
                plugins.request(
                    "recipe",
                    model.resolve("alice/piv/token"),
                    model,
                    self.home,
                    {},
                )
            )
        )
        piv_text = json.dumps(piv_recipe)
        self.assertNotIn("piv keys sign", piv_text)
        self.assertNotIn("private/ssh/alice/piv/token", piv_text)

        # YubiKey recipe with serial = null must never emit `--device None`.
        yk_schema = {
            "schemaVersion": 1,
            "vault": {"provider": "age-tarball"},
            "devices": {"token": {"serial": None, "meta": {"description": ""}}},
            "deviceSecrets": {
                "token.piv": {
                    "type": "yubikey",
                    "device": "token",
                    "applet": "piv",
                    "serial": None,
                    "pins": {"pin": {"producer": "diceware"}},
                }
            },
        }
        yk_model = manifest.Manifest(yk_schema)
        yk_recipe = plugin_yubikey.verbs.VERBS["recipe"](
            json.loads(
                plugins.request(
                    "recipe",
                    yk_model.resolve("token.piv"),
                    yk_model,
                    self.home,
                    {},
                )
            )
        )
        self.assertIn('"SERIAL"', json.dumps(yk_recipe))
        self.assertNotIn("None", json.dumps(yk_recipe))

        # Age PIV recipe must clean up `public.pem` and not leave it in secret generation.
        age_schema = age_landing_schema()
        age_model = manifest.Manifest(age_schema)
        age_name = next(iter(age_schema["landings"]))
        age_recipe = plugin_age.verbs.VERBS["recipe"](
            json.loads(
                plugins.request(
                    "recipe", age_model.resolve(age_name), age_model, self.home, {}
                )
            )
        )
        age_commands = [
            cmd["argv"] for step in age_recipe["steps"] for cmd in step["commands"]
        ]
        self.assertTrue(
            any(
                argv[:2] == ["rm", "-f"] and argv[2].endswith("/public.pem")
                for argv in age_commands
            ),
            age_commands,
        )


class AdversarialHardwareDoubleAndPluginState(unittest.TestCase):
    """Blind spot 5: malformed CBOR/TLV in hardware-double and corrupt state/FDs in plugins."""

    def test_ctap_responder_handles_malformed_cbor_cleanly(self):
        applet = CTAPApplet()
        # Send list instead of dict, truncated CBOR, and non-integer map keys to CTAP2 commands.
        payloads = [
            bytes([0x01]) + cbor2.dumps([1, 2, 3]),  # MakeCredential with list
            bytes([0x02]) + cbor2.dumps({"bad": "key"}),  # GetAssertion with string key
            bytes([0x06]) + b"\xa2\x01",  # ClientPIN with truncated CBOR
            bytes([0x0A]) + cbor2.dumps([1, 2]),  # CredentialManagement with list
        ]
        for payload in payloads:
            with self.subTest(cmd=payload[0]):
                response = applet.handle(CommandAPDU(0x80, 0x10, 0x00, 0x00, payload))
                self.assertEqual(response[-2:], b"\x90\x00")
                self.assertNotEqual(response[0], 0x00)

    def test_piv_responder_handles_truncated_tlv_cleanly(self):
        applet = PIVApplet()
        # Authenticate management key so PUT DATA (0xDB) actually reaches decode_tlv.
        applet.management_key_authenticated = True
        for data in (
            b"\x5c\x03\x5f",  # truncated length/value
            b"\x5c\x82\x01",  # truncated multi-byte length
        ):
            with self.subTest(ins="0xdb", data=data.hex()):
                reply = applet.handle(CommandAPDU(0x00, 0xDB, 0x3F, 0xFF, data))
                self.assertEqual(reply[-2:], b"\x6a\x80")

        # Generate a P-256 key in slot 9A and verify PIN so GENERAL AUTHENTICATE (0x87)
        # reaches _parse_general_authenticate_ecc.
        gen = applet.handle(
            CommandAPDU(0x00, 0x47, 0x00, 0x9A, b"\xac\x03\x80\x01\x11")
        )
        self.assertEqual(gen[-2:], b"\x90\x00")
        applet.pin_verified = True
        reply_ecc = applet.handle(
            CommandAPDU(0x00, 0x87, 0x11, 0x9A, b"\x7c\x10\x82\x00\x81\x05")
        )
        self.assertEqual(reply_ecc[-2:], b"\x6a\x80")

        # Also exercise truncated dynamic auth template on management-key auth (0x03/0x9B).
        applet._pending_witness = b"\x00" * 8
        reply_mgmt = applet.handle(
            CommandAPDU(0x00, 0x87, 0x03, 0x9B, b"\x7c\x10\x80\x08")
        )
        self.assertEqual(reply_mgmt[-2:], b"\x6a\x80")

    def test_plugins_refuse_corrupt_json_records_symlinks_and_bad_secret_fds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            corrupt = root / "corrupt.json"
            corrupt.write_text("{not valid json")
            array_json = root / "array.json"
            array_json.write_text("[1, 2, 3]\n")
            target = root / "real.json"
            target.write_text("{}\n")
            link = root / "link.json"
            link.symlink_to(target)

            for refused_cls in (
                plugin_pgp.errors.Refused,
                plugin_age.errors.Refused,
                plugin_ssh.errors.Refused,
                plugin_yubikey.errors.Refused,
            ):
                with self.subTest(plugin=refused_cls.__module__):
                    for bad_path in (corrupt, array_json, link):
                        with self.assertRaises(refused_cls):
                            _plugin_io.read_json_record(bad_path, refused_cls)

                    # Non-UTF-8 secret FD -> Refused (never raw UnicodeDecodeError).
                    r_fd, w_fd = os.pipe()
                    os.write(w_fd, b"\xff\xfe\xfd")
                    os.close(w_fd)
                    with self.assertRaises(refused_cls):
                        _plugin_io.read_secret_fd(r_fd, refused_cls)

                    # Newline in secret FD -> Refused.
                    r_fd, w_fd = os.pipe()
                    os.write(w_fd, b"123456\n7890")
                    os.close(w_fd)
                    with self.assertRaises(refused_cls):
                        _plugin_io.read_secret_fd(r_fd, refused_cls)

                    # Newline in run_stdin lines -> Refused before invoking runner.
                    with self.assertRaises(refused_cls):
                        _plugin_io.run_stdin(
                            lambda _argv, _payload: (_ for _ in ()).throw(
                                AssertionError("runner must not be called")
                            ),
                            ["tool"],
                            ["ok", "bad\nline"],
                            refused_cls,
                        )

        # Also verify landing_probe / pending state translate corrupt records into plugin Refused.
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(mode=0o700)

            pgp_schema = pgp_landing_schema()
            pgp_model = manifest.Manifest(pgp_schema)
            with generations.stage(
                home.artifact("public", "pgp", "alice/primary/yubikey-primary"),
                written="20260101T000000",
            ) as staged:
                (staged.path / "landing.json").write_text("{broken")
                staged.commit()
            with self.assertRaises(plugin_pgp.errors.Refused):
                plugin_pgp.verbs.probe(
                    json.loads(
                        plugins.request(
                            "probe",
                            pgp_model.resolve("alice/primary/yubikey-primary"),
                            pgp_model,
                            home,
                            {},
                        )
                    )
                )

            ssh_schema = ssh_landing_schema()
            ssh_model = manifest.Manifest(ssh_schema)
            ssh_name = next(iter(ssh_schema["landings"]))
            with generations.stage(
                home.artifact("public", "ssh", ssh_name),
                written="20260101T000000",
            ) as staged:
                (staged.path / "key.pub").write_text(
                    "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholder\n"
                )
                (staged.path / "landing.json").write_text("{broken")
                staged.commit()
            with self.assertRaises(plugin_ssh.errors.Refused):
                plugin_ssh.verbs.probe(
                    json.loads(
                        plugins.request(
                            "probe",
                            ssh_model.resolve(ssh_name),
                            ssh_model,
                            home,
                            {},
                        )
                    )
                )


if __name__ == "__main__":
    unittest.main()
