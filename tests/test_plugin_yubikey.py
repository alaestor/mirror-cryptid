"""Tests for the YubiKey device plugin (`deviceSecrets`, `materializations`, presence)."""

import copy
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from cryptid import generations, roles
from cryptid.home import Home, Refused as LayoutRefused
from cryptid.plugin_yubikey import cli, pending, provision, scope, tool, verbs
from cryptid.plugin_yubikey.errors import AmbiguousCard, CardNotFound, Refused


class LiteralRoles(unittest.TestCase):
    def test_control_characters_cannot_create_additional_roles(self):
        for separator in ("\r", "\x00", "\x85", "\u2028", "\u2029"):
            value = f"actual-pin{separator}admin=injected"
            with self.subTest(separator=repr(separator)):
                with self.assertRaises(LayoutRefused):
                    roles.render({"user": value})
                with self.assertRaises(LayoutRefused):
                    roles.parse(f"user={value}\n")

    def test_read_does_not_normalize_carriage_returns_into_record_separators(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory) / "secrets.env"
            payload.write_bytes(b"user=actual-pin\radmin=injected\n")
            with self.assertRaises(LayoutRefused):
                roles.read(payload)

    def test_data_and_native_read_preserve_shell_metacharacters_and_spaces(self):
        values = {
            "management-key": "  words ' \" $HOME $(printf injected) `echo bad`  "
        }
        rendered = roles.render(values)
        self.assertEqual(roles.parse(rendered), values)
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory) / "secrets.env"
            payload.write_text(rendered)
            command = verbs.read_role_command(payload, "management-key")
            read = subprocess.run(
                command.argv, check=True, capture_output=True, text=True
            )
            self.assertEqual(read.stdout, values["management-key"] + "\n")


def oct_card_answers(
    ident: str = "card-1", serial_digits: str = "00000001"
) -> list[str]:
    """The two `tool.oct` answers `resolve_identifier`'s OpenPGP path reads in order:
    `list --idents-only` (idents only, no serial anywhere in it), then `info --card`
    (the application ID a serial is parsed out of, second-to-last space-separated group,
    as decimal digits) -- the shape confirmed against a live card, see `provision.py`'s own
    docstring."""
    return [
        json.dumps({"idents": [ident]}),
        json.dumps({"application_id": f"D276000124 01 0304 0006 {serial_digits} 0000"}),
    ]


class Tool(unittest.TestCase):
    def test_ykman_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value="ok") as run:
            self.assertEqual(tool.ykman("config", "usb", "--list"), "ok")

        run.assert_called_once_with(["ykman", "config", "usb", "--list"])

    def test_oct_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value="ok") as run:
            self.assertEqual(tool.oct("pin"), "ok")

        run.assert_called_once_with(["oct", "pin"])

    def test_a_missing_binary_is_refused_rather_than_raised_raw(self):
        with patch("subprocess.run", side_effect=OSError("not found")):
            with self.assertRaises(Refused):
                tool.run(["ykman", "--version"])

    def test_a_nonzero_exit_is_refused_with_stderr(self):
        class Completed:
            returncode = 1
            stdout = b""
            stderr = b"no device found\n"

        with patch("subprocess.run", return_value=Completed()):
            with self.assertRaises(Refused) as refusal:
                tool.run(["ykman", "list"])

        self.assertIn("no device found", str(refusal.exception))


class Scope(unittest.TestCase):
    def test_an_unknown_applet_is_refused(self):
        with self.assertRaises(Refused):
            scope.check_applet("fido2")

    def test_a_known_applet_publishes_its_pin_names(self):
        constraints = scope.check_applet("openpgp")

        self.assertIn("user", constraints)
        self.assertIn("admin", constraints)

    def test_an_unknown_pin_name_is_refused(self):
        with self.assertRaises(Refused):
            scope.check_pin_name("openpgp", "puk")

    def test_a_pin_constraint_is_a_pattern_and_a_description(self):
        constraint = scope.check_pin_name("piv", "puk")

        self.assertTrue(constraint.matches("12345678"))
        self.assertFalse(constraint.matches("1234567"))
        self.assertEqual(constraint.max_bytes, 8)
        self.assertIn("8", constraint.description)


class Verbs(unittest.TestCase):
    def test_describe_names_every_known_applet_and_its_pins(self):
        answer = verbs.describe({})

        self.assertIn("openpgp", answer["applets"])
        self.assertIn("piv", answer["applets"])
        self.assertEqual(answer["artifacts"], {"secret": [roles.FILE]})
        self.assertEqual(set(answer["pins"]["piv"]), {"pin", "puk", "management-key"})

    def test_proof_is_not_applicable_for_the_derived_materialization(self):
        answer = verbs.proof(
            {"target": {"kind": "materializations", "name": "yubikey-primary"}}
        )

        self.assertEqual(answer["result"], "not-applicable")

    def test_proof_for_a_device_secret_answers_that_there_is_no_proof_to_run(self):
        # `not-applicable`, as the neighbouring materialization branch already answers for
        # a target it equally owns: the tri-state's middle value is "nothing here can be
        # proved", not "not my target". `failed` would mean a check ran and the token
        # disagreed, and would make a clean `cryptid proof` unreachable on any provisioned
        # schema -- the one output the ceremony is supposed to be gated on.
        answer = verbs.proof(
            {"target": {"kind": "deviceSecrets", "name": "yubikey-primary.openpgp"}}
        )

        self.assertEqual(answer["result"], "not-applicable")
        self.assertIn("no non-destructive PIN check exists", answer["reason"])


class CardPresent(unittest.TestCase):
    def request(self, serial="123456", schema=None):
        return {"target": {"attributes": {"serial": serial}}, "schema": schema or {}}

    def test_no_serial_is_refused(self):
        with self.assertRaises(Refused):
            verbs.card_present({"target": {"attributes": {}}, "schema": {}})

    def test_present_when_the_openpgp_path_finds_the_serial(self):
        schema = {"devices": {"d": {"serial": "1", "provision": {"openpgp": {}}}}}

        with patch.object(provision, "resolve_identifier", return_value="ident"):
            answer = verbs.card_present(self.request(serial="1", schema=schema))

        self.assertEqual(answer["state"], "present")

    def test_absent_when_the_openpgp_path_finds_nothing_with_that_serial(self):
        schema = {"devices": {"d": {"serial": "1", "provision": {"openpgp": {}}}}}

        with patch.object(
            provision,
            "resolve_identifier",
            side_effect=CardNotFound("no oct card found with serial '1'"),
        ):
            answer = verbs.card_present(self.request(serial="1", schema=schema))

        self.assertEqual(answer["state"], "absent")

    def test_unable_to_look_when_oct_itself_fails(self):
        schema = {"devices": {"d": {"serial": "1", "provision": {"openpgp": {}}}}}

        with patch.object(
            provision, "resolve_identifier", side_effect=Refused("oct: not found")
        ):
            answer = verbs.card_present(self.request(serial="1", schema=schema))

        self.assertEqual(answer["state"], "unable-to-look")

    def test_present_when_ykman_serials_names_it(self):
        schema = {"devices": {"d": {"serial": "001", "provision": {"piv": {}}}}}

        with (
            patch.object(tool, "ykman", return_value="1\n"),
            patch.object(provision, "resolve_identifier") as lookup_oct,
        ):
            answer = verbs.card_present(self.request(serial=1, schema=schema))

        self.assertEqual(answer["state"], "present")
        lookup_oct.assert_not_called()

    def test_absent_when_ykman_serials_names_something_else(self):
        schema = {"devices": {"d": {"serial": "1", "provision": {"piv": {}}}}}

        with patch.object(tool, "ykman", return_value="9\n"):
            answer = verbs.card_present(self.request(serial="1", schema=schema))

        self.assertEqual(answer["state"], "absent")

    def test_unable_to_look_when_ykman_itself_fails(self):
        schema = {"devices": {"d": {"serial": "1", "provision": {"piv": {}}}}}

        with patch.object(tool, "ykman", side_effect=Refused("ykman: not found")):
            answer = verbs.card_present(self.request(serial="1", schema=schema))

        self.assertEqual(answer["state"], "unable-to-look")

    def test_an_undeclared_serial_checks_every_known_applet(self):
        with (
            patch.object(provision, "resolve_identifier", return_value="ident"),
            patch.object(tool, "ykman", return_value="9\n"),
        ):
            answer = verbs.card_present(self.request(serial="1"))

        # OpenPGP says present, so the tri-state is present regardless of PIV's answer.
        self.assertEqual(answer["state"], "present")


class Cli(unittest.TestCase):
    def test_an_unimplemented_verb_is_refused_rather_than_pretended(self):
        stdin = io.StringIO(json.dumps({}))
        with patch("sys.stdin", stdin):
            code = cli.main(["not-a-verb"])

        self.assertEqual(code, 2)

    def test_describe_round_trips_through_stdio(self):
        stdin = io.StringIO(json.dumps({}))
        out = io.StringIO()

        with patch("sys.stdin", stdin), redirect_stdout(out):
            code = cli.main(["describe"])

        self.assertEqual(code, 0)
        self.assertIn("applets", json.loads(out.getvalue()))

    def test_unreadable_stdin_is_refused_legibly(self):
        stdin = io.StringIO("not json")

        with patch("sys.stdin", stdin):
            code = cli.main(["describe"])

        self.assertEqual(code, 2)

    def test_non_object_request_is_refused_before_dispatch(self):
        with (
            patch("sys.stdin", io.StringIO("null")),
            patch("sys.stderr", io.StringIO()) as err,
        ):
            code = cli.main(["describe"])

        self.assertEqual(code, 2)
        self.assertIn("expected a JSON object", err.getvalue())


class Provision(unittest.TestCase):
    def test_printable_sequence_starts_with_a_reset_and_names_every_role(self):
        sequence = provision.printable_sequence(
            "openpgp", ["admin", "user"], "D2760001240103040006000000010000"
        )

        self.assertIn("factory-reset", sequence[0]["argv"])
        self.assertEqual(len(sequence), 3)

    def test_management_secrets_name_the_cost_of_losing_them(self):
        openpgp = provision.printable_rotation_sequence("openpgp", ["admin"], "card")
        piv = provision.printable_rotation_sequence("piv", ["management-key"], "42")

        self.assertIn("destructive openpgp applet reset", openpgp[0]["summary"])
        self.assertIn("destructive piv applet reset", piv[0]["summary"])

    def test_resolve_identifier_is_the_serial_itself_for_piv(self):
        with patch.object(tool, "ykman", return_value="123456\n"):
            self.assertEqual(provision.resolve_identifier("piv", "00123456"), "123456")

    def test_resolve_identifier_matches_an_oct_card_by_serial(self):
        # `list --idents-only` names idents only, never a serial (`oct`'s own JSON
        # carries none there); `info --card` is what reports the application ID a serial
        # is parsed out of, second-to-last space-separated group, as decimal digits.
        ident = "D2760001240103040006deadbeef0000"
        listing = json.dumps({"idents": [ident]})
        info = json.dumps({"application_id": "D276000124 01 0304 0006 33205814 0000"})

        with patch.object(tool, "oct", side_effect=[listing, info]):
            self.assertEqual(
                provision.resolve_identifier("openpgp", "0033205814"), ident
            )

    def test_resolve_identifier_refuses_an_ambiguous_openpgp_serial(self):
        listing = json.dumps({"idents": ["reader-a", "reader-b"]})
        first = json.dumps({"application_id": "D276000124 01 0304 0006 1234 0000"})
        second = json.dumps({"application_id": "D276000124 01 0304 0006 001234 0000"})

        with (
            patch.object(tool, "oct", side_effect=[listing, first, second]),
            self.assertRaisesRegex(Refused, "multiple oct cards"),
        ):
            provision.resolve_identifier("openpgp", "1234")

    def test_resolve_identifier_refuses_an_unmatched_serial(self):
        listing = json.dumps({"idents": []})

        with patch.object(tool, "oct", return_value=listing):
            with self.assertRaises(Refused):
                provision.resolve_identifier("openpgp", "1")

    def test_commands_carries_each_value_by_stdin_never_by_argv(self):
        with (
            patch.object(tool, "run", return_value="") as run,
            patch.object(tool, "run_stdin", return_value="") as run_stdin,
        ):
            for step in provision.commands("piv", "device-42", {"pin": "654321"}):
                step()

        run.assert_called_once_with(
            ["ykman", "--device", "device-42", "piv", "reset", "-f"]
        )
        run_stdin.assert_called_once_with(
            ["ykman", "--device", "device-42", "piv", "access", "change-pin"],
            ["123456", "654321"],
        )

    def test_commands_carries_each_openpgp_value_by_descriptor_never_by_argv(self):
        with (
            patch.object(tool, "run", return_value=""),
            patch.object(tool, "run_fd_paths", return_value="") as run_fd_paths,
        ):
            for step in provision.commands(
                "openpgp", "D2760001240103040006000000010000", {"user": "654321"}
            ):
                step()

        argv, secrets = run_fd_paths.call_args.args
        self.assertNotIn("654321", argv)
        self.assertEqual(secrets, {"{old}": "123456", "{new}": "654321"})

    def test_an_unknown_role_is_refused(self):
        with self.assertRaises(Refused):
            provision.set_command("openpgp", "puk", "D2760001240103040006000000010000")


def deliver(text: str) -> int:
    """A read-end descriptor holding `text`, the shape `request["secrets"]` carries."""
    read, write = os.pipe()
    os.write(write, text.encode())
    os.close(write)
    return read


def approved(request):
    """Supply the expected state for direct verb tests without probing a reader."""
    attrs = request["target"]["attributes"]
    home = Home(Path(request["home"]["root"]))
    box = scope.device_secret_artifact(home, attrs["device"], attrs["applet"])
    if not (box / pending.DIRECTORY).exists():
        request["precondition"] = verbs._intent(
            box, attrs["device"], attrs["serial"], attrs["applet"]
        )
    return request


class PlanAndApply(unittest.TestCase):
    def test_each_uncertain_step_preserves_candidates_and_blocks_the_next_authentication(
        self,
    ):
        for applet, rotation in (
            (applet, rotation)
            for applet in ("openpgp", "piv")
            for rotation in (False, True)
        ):
            old = (
                {"admin": "12345678", "user": "123456"}
                if applet == "openpgp"
                else {"pin": "123456", "puk": "12345678", "management-key": "01" * 24}
            )
            new = (
                {"admin": "87654321", "user": "654321"}
                if applet == "openpgp"
                else {"pin": "654321", "puk": "87654321", "management-key": "02" * 24}
            )
            for fail_at in range(len(new) + (not rotation)):
                for changed_before_failure in (False, True):
                    with (
                        self.subTest(
                            rotation=rotation,
                            fail_at=fail_at,
                            changed=changed_before_failure,
                        ),
                        tempfile.TemporaryDirectory() as directory,
                    ):
                        home = Home(Path(directory))
                        home.create()
                        home.private.mkdir()
                        artifact = scope.device_secret_artifact(
                            home, "yubikey-primary", applet
                        )
                        if rotation:
                            with generations.stage(artifact) as staged:
                                (staged.path / roles.BINDING).write_text(
                                    roles.binding("1", applet)
                                )
                                (staged.path / roles.FILE).write_text(roles.render(old))
                        previous = generations.current(artifact)
                        hardware = dict(old)
                        labels = sorted(new) if rotation else ["reset", *sorted(new)]

                        def make_step(index, label):
                            def step():
                                if index == fail_at and not changed_before_failure:
                                    raise Refused("injected before mutation")
                                if label == "reset":
                                    hardware.clear()
                                else:
                                    hardware[label] = new[label]
                                if index == fail_at:
                                    raise Refused("injected after mutation")

                            return step

                        steps = [make_step(i, label) for i, label in enumerate(labels)]
                        request = self.request(
                            **{
                                f"new-pin:yubikey-primary.{applet}.{role}": deliver(
                                    value
                                )
                                for role, value in new.items()
                            },
                            **(
                                {
                                    f"pin:yubikey-primary.{applet}.{role}": deliver(
                                        value
                                    )
                                    for role, value in old.items()
                                }
                                if rotation
                                else {}
                            ),
                        )
                        request["target"] = copy.deepcopy(self.target)
                        request["target"]["attributes"]["applet"] = applet
                        request["target"]["attributes"]["pins"] = {
                            role: {"prompt": True} for role in new
                        }
                        request["home"]["root"] = str(home.root)
                        with (
                            patch.object(
                                provision, "resolve_identifier", return_value="1"
                            ),
                            patch.object(
                                provision,
                                "rotation_commands" if rotation else "commands",
                                return_value=steps,
                            ) as commands,
                        ):
                            with self.assertRaisesRegex(Refused, "uncertain"):
                                verbs.apply(approved(request))
                            after = dict(hardware)
                            self.assertEqual(generations.current(artifact), previous)
                            self.assertEqual(
                                roles.parse(
                                    (artifact / ".pending/candidate.env").read_text()
                                ),
                                new,
                            )
                            record = json.loads(
                                (artifact / ".pending/operation.json").read_text()
                            )
                            self.assertEqual(
                                record["steps"][labels[fail_at]], "attempted"
                            )
                            for action in (verbs.plan, verbs.apply):
                                with self.assertRaisesRegex(
                                    Refused, "stop before authenticating"
                                ):
                                    action(request)
                            self.assertEqual(hardware, after)
                            commands.assert_called_once()
                            self.assertEqual(
                                verbs.probe(request)["facts"]["exists"], rotation
                            )
                            with self.assertRaises(LayoutRefused):
                                roles.current(artifact, serial="1", applet=applet)

    def test_confirmed_pending_values_resume_publication_without_repeating_hardware(
        self,
    ):
        self.home.private.mkdir()
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        values = {"admin": "12345678", "user": "123456"}
        request = self.request(
            **{
                f"new-pin:yubikey-primary.openpgp.{role}": deliver(value)
                for role, value in values.items()
            }
        )
        steps = [lambda: None] * 3
        with (
            patch.object(provision, "resolve_identifier", return_value="1"),
            patch.object(provision, "commands", return_value=steps) as commands,
        ):
            with patch.object(pending, "finish", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    verbs.apply(approved(request))
            changed = copy.deepcopy(self.request())
            changed["target"]["attributes"]["pins"].pop("user")
            for action in (verbs.plan, verbs.apply):
                with self.assertRaisesRegex(
                    Refused, "PIN roles changed during pending"
                ):
                    action(changed)
            plan = verbs.plan(self.request())
            self.assertEqual(plan["requires"], ["vault-unlocked"])
            self.assertEqual(plan["actions"][0]["kind"], "derived")
            resumed = verbs.apply(self.request())
            self.assertFalse(
                any(action.get("destructive", False) for action in resumed["actions"])
            )
            commands.assert_called_once()
        self.assertEqual(roles.current(artifact, serial="1", applet="openpgp"), values)
        self.assertFalse((artifact / ".pending").exists())

    def test_publication_retry_compares_device_binding_before_reuse(self):
        self.home.private.mkdir()
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        values = {"admin": "12345678", "user": "123456"}
        directory, record = pending.start(
            artifact, "001", "openpgp", list(values), {}, values
        )
        record["steps"] = dict.fromkeys(values, "confirmed")
        pending.write(directory, record)
        with patch.object(pending.shutil, "rmtree", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                pending.finish(artifact)
        first = generations.current(artifact)
        self.assertEqual((first.path / roles.BINDING).read_text(), "1:openpgp\n")
        (first.path / roles.BINDING).write_text("2:openpgp\n")
        published = pending.finish(artifact)
        self.assertNotEqual(first, published)
        self.assertEqual(roles.current(artifact, serial="1", applet="openpgp"), values)

    def test_incomplete_journal_setup_never_blocks_a_retry_or_reaches_hardware(self):
        self.home.private.mkdir()
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        values = {"admin": "12345678", "user": "123456"}

        def request():
            return self.request(
                **{
                    f"new-pin:yubikey-primary.openpgp.{role}": deliver(value)
                    for role, value in values.items()
                }
            )

        def check_journal():
            journal = artifact / pending.DIRECTORY
            for name in ("current.env", "candidate.env", pending.RECORD):
                self.assertEqual(stat.S_IMODE((journal / name).stat().st_mode), 0o600)

        reset = Mock(side_effect=check_journal)
        with (
            patch.object(provision, "resolve_identifier", return_value="1"),
            patch.object(
                provision, "commands", return_value=[reset, lambda: None, lambda: None]
            ),
        ):
            with patch.object(pending, "write", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    verbs.apply(approved(request()))
            reset.assert_not_called()
            self.assertEqual(list(artifact.iterdir()), [])
            umask = os.umask(0)
            try:
                verbs.apply(approved(request()))
            finally:
                os.umask(umask)
        reset.assert_called_once()
        self.assertEqual(roles.current(artifact, serial="1", applet="openpgp"), values)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()
        self.target = {
            "kind": "deviceSecrets",
            "name": "yubikey-primary.openpgp",
            "attributes": {
                "device": "yubikey-primary",
                "applet": "openpgp",
                "serial": "1",
                "pins": {
                    "admin": {"prompt": False, "command": ["echo", "12345678"]},
                    "user": {"prompt": True, "command": None},
                },
            },
        }

    def request(self, **secrets):
        request = {
            "target": self.target,
            "home": {"root": str(self.home.root), "private": None},
            "secrets": secrets,
        }

        return approved(request) if secrets and self.home.vault_is_open else request

    def test_rotation_approval_cannot_authorize_a_reset_or_different_generation(self):
        self.home.private.mkdir()
        box = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        values = {"admin": "12345678", "user": "123456"}

        def publish():
            with generations.stage(box) as staged:
                (staged.path / roles.BINDING).write_text("1:openpgp\n")
                (staged.path / roles.FILE).write_text(roles.render(values))
            return staged.generation

        first = publish()
        request = self.request()
        with patch.object(provision, "resolve_identifier", return_value="1"):
            request["precondition"] = verbs.plan(request)["precondition"]
        request["secrets"] = {
            f"{kind}:yubikey-primary.openpgp.{role}": value
            for kind in ("pin", "new-pin")
            for role, value in values.items()
        }
        with (
            patch.object(verbs, "read_secret", side_effect=lambda fd, **kw: fd),
            patch.object(provision, "resolve_identifier") as lookup,
        ):
            second = publish()
            with self.assertRaisesRegex(Refused, "stale"):
                verbs.apply(request)
            second.path.rename(self.home.root / "second")
            first.path.rename(self.home.root / "first")
            with self.assertRaisesRegex(Refused, "stale"):
                verbs.apply(request)
            lookup.assert_not_called()
            self.assertFalse((box / pending.DIRECTORY).exists())

    def test_plan_requires_the_vault_and_a_new_pin_per_role(self):
        self.home.private.mkdir(exist_ok=True)
        with patch.object(
            tool,
            "oct",
            side_effect=oct_card_answers(),
        ):
            answer = verbs.plan(self.request())

        self.assertIn("vault-unlocked", answer["requires"])
        self.assertIn({"card-present": "yubikey-primary"}, answer["requires"])
        self.assertIn({"new-pin": "yubikey-primary.openpgp.admin"}, answer["requires"])
        self.assertIn({"new-pin": "yubikey-primary.openpgp.user"}, answer["requires"])
        self.assertTrue(answer["actions"][0]["commands"])
        # From stock: nothing is on file, so this is a reset and says so structurally.
        self.assertTrue(answer["actions"][0]["destructive"])

    def test_plan_refuses_a_shut_vault_rather_than_calling_it_a_reset(self):
        # The pessimistic guess would be a wipe the operator is then asked to agree to,
        # which is the one direction `plan` may not overstate.
        with self.assertRaises(Refused):
            verbs.plan(self.request())

    def test_role_set_drift_cannot_reset_an_existing_applet(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(roles.render({"admin": "12345678"}))
            staged.commit()

        with patch.object(provision, "resolve_identifier") as lookup:
            for declared in (self.target["attributes"]["pins"], {}):
                request = copy.deepcopy(self.request())
                request["target"]["attributes"]["pins"] = declared
                for action in (verbs.plan, verbs.apply):
                    with self.assertRaisesRegex(Refused, "PIN roles changed"):
                        action(request)
                self.assertTrue(
                    any(
                        finding["level"] == "problem"
                        and "PIN roles changed" in finding["message"]
                        for finding in verbs.probe(request)["findings"]
                    )
                )
            lookup.assert_not_called()
        self.assertEqual(generations.current(artifact), staged.generation)
        self.assertFalse((artifact / pending.DIRECTORY).exists())

    def test_plan_rotates_when_the_declared_role_set_matches_what_is_on_file(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()

        with patch.object(
            tool,
            "oct",
            side_effect=oct_card_answers(),
        ):
            answer = verbs.plan(self.request())

        self.assertIn({"pin": "yubikey-primary.openpgp.admin"}, answer["requires"])
        self.assertIn({"new-pin": "yubikey-primary.openpgp.admin"}, answer["requires"])
        self.assertIn("rotate", answer["actions"][0]["summary"])
        self.assertIn(
            "destructive openpgp applet reset", answer["actions"][0]["summary"]
        )
        self.assertNotIn("factory-reset", str(answer["actions"][0]["commands"]))
        # A rotation leaves the applet's contents alone, so nothing is
        # endangered and core has nothing to enumerate.
        self.assertNotIn("destructive", answer["actions"][0])

    def test_apply_refuses_when_the_vault_is_closed(self):
        with self.assertRaises(Refused):
            verbs.apply(self.request())

    def test_apply_persists_before_touching_the_token(self):
        self.home.private.mkdir(exist_ok=True)
        order: list[str] = []

        def record(*_args, **_kwargs):
            order.append("token")
            return ""

        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")

        with (
            patch.object(
                tool,
                "oct",
                side_effect=oct_card_answers(),
            ),
            patch.object(tool, "run", side_effect=record),
            patch.object(tool, "run_fd_paths", side_effect=record),
        ):
            answer = verbs.apply(
                self.request(
                    **{
                        "new-pin:yubikey-primary.openpgp.admin": deliver("12345678"),
                        "new-pin:yubikey-primary.openpgp.user": deliver("123456"),
                    }
                )
            )

        self.assertEqual(order, ["token", "token", "token"])
        self.assertIn("provisioned", answer["actions"][0]["summary"])
        self.assertTrue(answer["actions"][0]["destructive"])
        self.assertEqual(
            roles.current(artifact, serial="1", applet="openpgp"),
            {"admin": "12345678", "user": "123456"},
        )

    def test_apply_rotates_in_place_when_the_role_set_matches(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()

        with (
            patch.object(
                tool,
                "oct",
                side_effect=oct_card_answers(),
            ),
            patch.object(tool, "run") as run,
            patch.object(tool, "run_fd_paths", return_value="") as run_fd_paths,
        ):
            answer = verbs.apply(
                self.request(
                    **{
                        "pin:yubikey-primary.openpgp.admin": deliver("12345678"),
                        "pin:yubikey-primary.openpgp.user": deliver("123456"),
                        "new-pin:yubikey-primary.openpgp.admin": deliver("87654321"),
                        "new-pin:yubikey-primary.openpgp.user": deliver("654321"),
                    }
                )
            )

        run.assert_not_called()  # no reset step in a rotation
        self.assertEqual(run_fd_paths.call_count, 2)
        self.assertIn("rotated", answer["actions"][0]["summary"])
        self.assertFalse(answer["actions"][0]["destructive"])
        self.assertEqual(
            roles.current(artifact, serial="1", applet="openpgp"),
            {"admin": "87654321", "user": "654321"},
        )

    def test_apply_rotation_refuses_when_the_value_in_force_was_not_delivered(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()

        with patch.object(
            tool,
            "oct",
            side_effect=oct_card_answers(),
        ):
            with self.assertRaises(Refused) as refusal:
                verbs.apply(
                    self.request(
                        **{
                            "new-pin:yubikey-primary.openpgp.admin": deliver(
                                "87654321"
                            ),
                            "new-pin:yubikey-primary.openpgp.user": deliver("654321"),
                        }
                    )
                )

        self.assertIn("was not delivered", str(refusal.exception))

    def test_apply_refuses_a_producer_output_that_fails_the_published_constraint(self):
        # The deferred 4th schema refusal (plan/08's task list, item 3): a producer's
        # output is unknowable until it runs, so this is checked at the top of `apply`,
        # never at `plan` time.
        self.home.private.mkdir(exist_ok=True)

        for invalid in (
            "short",
            "12345678\radmin=bad",
            "12345678\u2028bad",
            "12345678\x00",
        ):
            with (
                self.subTest(invalid=repr(invalid)),
                patch.object(provision, "resolve_identifier") as identify,
                self.assertRaisesRegex(Refused, "the 'admin' value"),
            ):
                verbs.apply(
                    self.request(
                        **{
                            "new-pin:yubikey-primary.openpgp.admin": deliver(invalid),
                        }
                    )
                )

            identify.assert_not_called()

    def test_apply_refuses_when_a_producer_never_delivered(self):
        self.home.private.mkdir(exist_ok=True)

        with patch.object(
            tool,
            "oct",
            side_effect=oct_card_answers(),
        ):
            with self.assertRaises(Refused) as refusal:
                verbs.apply(self.request())

        self.assertIn("was not delivered", str(refusal.exception))


class RetryLimits(unittest.TestCase):
    setUp = PlanAndApply.setUp
    request = PlanAndApply.request

    def configure(self, applet):
        attrs = self.target["attributes"]
        attrs["applet"] = applet
        self.target["name"] = f"yubikey-primary.{applet}"
        values = (
            {"admin": "87654321", "user": "654321"}
            if applet == "openpgp"
            else {"pin": "654321", "puk": "87654321", "management-key": "02" * 24}
        )
        attrs["pins"] = {role: {"prompt": True} for role in values}
        attrs["retries"] = (
            {"user": 10, "reset": 9, "admin": 8}
            if applet == "openpgp"
            else {"pin": 10, "puk": 9}
        )
        self.home.private.mkdir(exist_ok=True)
        return values

    def delivered(self, applet, values, prefix="new-pin"):
        return {
            f"{prefix}:yubikey-primary.{applet}.{role}": deliver(value)
            for role, value in values.items()
        }

    def test_initial_plan_and_apply_set_limits_between_reset_and_replacement_secrets(
        self,
    ):
        for applet in ("openpgp", "piv"):
            with self.subTest(applet=applet):
                values = self.configure(applet)
                events = []
                with (
                    patch.object(
                        provision, "resolve_identifier", return_value="card-ident"
                    ),
                    patch.object(provision, "require_ykman_present", return_value="1"),
                    patch.object(
                        tool,
                        "run",
                        side_effect=lambda argv: events.append((argv, None)),
                    ),
                    patch.object(
                        tool,
                        "run_stdin",
                        side_effect=lambda argv, data: events.append((argv, data)),
                    ),
                    patch.object(
                        tool,
                        "run_fd_paths",
                        side_effect=lambda argv, data: events.append((argv, data)),
                    ),
                ):
                    plan = verbs.plan(self.request())
                    commands = plan["actions"][0]["commands"]
                    self.assertIn("set-retries", commands[1]["argv"])
                    self.assertEqual(commands[1]["argv"][1:3], ["--device", "1"])
                    verbs.apply(self.request(**self.delivered(applet, values)))
                self.assertIn("set-retries", events[1][0])
                self.assertEqual(len(events), 2 + len(values))
                self.assertNotIn("--admin-pin", events[1][0])
                self.assertNotIn("--management-key", events[1][0])
                if applet == "piv":
                    self.assertNotIn("--force", events[1][0])
                    self.assertEqual(
                        events[1][1],
                        [provision.DEFAULTS[applet]["management-key"], "123456", "y"],
                    )
                else:
                    self.assertEqual(events[1][1], ["12345678"])
                artifact = scope.device_secret_artifact(
                    self.home, "yubikey-primary", applet
                )
                current = generations.current(artifact)
                self.assertEqual(
                    json.loads((current.path / provision.RETRY_POLICY).read_text()),
                    self.target["attributes"]["retries"],
                )
                self.assertEqual(
                    roles.current(artifact, serial="1", applet=applet), values
                )
                # Same declared limits never rerun the retry command during rotation.
                with (
                    patch.object(
                        provision, "resolve_identifier", return_value="card-ident"
                    ),
                    patch.object(tool, "run_stdin", return_value="") as stdin,
                    patch.object(tool, "run_fd_paths", return_value=""),
                ):
                    plan = verbs.plan(self.request())
                    self.assertNotIn("set-retries", str(plan))
                    verbs.apply(
                        self.request(
                            **self.delivered(applet, values),
                            **self.delivered(applet, values, "pin"),
                        )
                    )
                self.assertFalse(
                    any("set-retries" in call.args[0] for call in stdin.call_args_list)
                )

    def test_failed_retry_step_preserves_journal_and_blocks_reauthentication(self):
        values = self.configure("openpgp")
        with (
            patch.object(provision, "resolve_identifier", return_value="ident"),
            patch.object(provision, "require_ykman_present", return_value="1"),
            patch.object(tool, "run", return_value=""),
            patch.object(
                tool, "run_stdin", side_effect=Refused("uncertain retry change")
            ),
            patch.object(tool, "run_fd_paths") as rotate,
        ):
            with self.assertRaisesRegex(
                Refused, "step retries has an uncertain outcome"
            ):
                verbs.apply(self.request(**self.delivered("openpgp", values)))
            rotate.assert_not_called()
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        record = json.loads((artifact / ".pending/operation.json").read_text())
        self.assertEqual(record["steps"]["reset"], "confirmed")
        self.assertEqual(record["steps"]["retries"], "attempted")
        self.assertIsNone(generations.current(artifact))
        with patch.object(provision, "resolve_identifier") as resolve:
            for verb in (verbs.plan, verbs.apply):
                with self.assertRaisesRegex(Refused, "unconfirmed"):
                    verb(self.request())
            resolve.assert_not_called()

    def test_changed_or_unrecorded_limits_refuse_before_hardware_or_secret_reads(self):
        values = self.configure("openpgp")
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(roles.render(values))
        with (
            patch.object(provision, "resolve_identifier") as resolve,
            patch.object(verbs, "read_secret") as read,
        ):
            for verb in (verbs.plan, verbs.apply):
                with self.assertRaisesRegex(
                    Refused, "retry policy changed or is unrecorded"
                ):
                    verb(self.request())
            resolve.assert_not_called()
            read.assert_not_called()

    def test_confirmed_retry_step_resumes_publication_without_repeating_hardware(self):
        values = self.configure("openpgp")
        with (
            patch.object(provision, "resolve_identifier", return_value="ident"),
            patch.object(provision, "require_ykman_present", return_value="1"),
            patch.object(tool, "run", return_value=""),
            patch.object(tool, "run_stdin", return_value=""),
            patch.object(tool, "run_fd_paths", return_value=""),
            patch.object(pending, "finish", side_effect=OSError("disk full")),
        ):
            with self.assertRaises(OSError):
                verbs.apply(self.request(**self.delivered("openpgp", values)))
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        record = json.loads((artifact / ".pending/operation.json").read_text())
        self.assertEqual(record["steps"]["retries"], "confirmed")
        self.target["attributes"]["retries"]["admin"] = 9
        with patch.object(provision, "resolve_identifier") as resolve:
            for verb in (verbs.plan, verbs.apply):
                with self.assertRaisesRegex(Refused, "changed during pending"):
                    verb(self.request())
            self.target["attributes"]["retries"]["admin"] = 8
            self.assertEqual(
                verbs.plan(self.request())["actions"][0]["kind"], "derived"
            )
            verbs.apply(self.request())
            resolve.assert_not_called()
        self.assertEqual(roles.current(artifact, serial="1", applet="openpgp"), values)
        policy = generations.current(artifact).path / provision.RETRY_POLICY
        self.assertEqual(
            json.loads(policy.read_text()), self.target["attributes"]["retries"]
        )

    def test_probe_reports_policy_drift_without_claiming_hardware_readback(self):
        values = self.configure("openpgp")
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(roles.render(values))
        answer = verbs.probe(self.request())
        self.assertTrue(
            any(
                f["level"] == "problem" and "retry policy" in f["message"]
                for f in answer["findings"]
            )
        )

    def test_invalid_limits_refuse_at_mutation_boundary(self):
        self.configure("openpgp")
        for invalid in (
            {"user": 10},
            {"user": 0, "admin": 10, "reset": 10},
            {"user": 100, "admin": 10, "reset": 10},
            {"user": True, "admin": 10, "reset": 10},
        ):
            self.target["attributes"]["retries"] = invalid
            with patch.object(provision, "resolve_identifier") as resolve:
                for verb in (verbs.plan, verbs.apply):
                    with self.assertRaisesRegex(Refused, "invalid openpgp retries"):
                        verb(self.request())
                resolve.assert_not_called()


class DeviceSecretVerbs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()
        self.target = {
            "kind": "deviceSecrets",
            "name": "yubikey-primary.openpgp",
            "attributes": {
                "device": "yubikey-primary",
                "applet": "openpgp",
                "serial": "1",
                "pins": {
                    "admin": {"prompt": False, "command": ["echo", "12345678"]},
                    "user": {"prompt": True, "command": None},
                },
            },
        }

    def request(self):
        return {"target": self.target, "home": {"root": str(self.home.root)}}

    def provision(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()

    def test_probe_reports_nothing_knowable_with_the_vault_closed(self):
        answer = verbs.probe(self.request())

        self.assertIsNone(answer["observed"]["generation"])
        self.assertIsNone(answer["facts"]["exists"])
        self.assertEqual(answer["findings"][0]["level"], "warning")

    def test_probe_finds_every_declared_role_present(self):
        self.provision()

        answer = verbs.probe(self.request())

        self.assertTrue(answer["facts"]["exists"])
        self.assertEqual(answer["observed"]["roles"], ["admin", "user"])
        self.assertEqual(answer["findings"][0]["level"], "ok")

    def test_probe_flags_a_role_mismatch(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", "openpgp"))
            (staged.path / roles.FILE).write_text(roles.render({"admin": "12345678"}))
            staged.commit()

        answer = verbs.probe(self.request())

        self.assertEqual(answer["findings"][0]["level"], "problem")

    def test_recover_says_nothing_provisioned_yet(self):
        self.home.private.mkdir(exist_ok=True)
        answer = verbs.recover(self.request())

        self.assertIn("nothing", answer["steps"][0]["title"])

    def test_recover_notes_closed_vault_with_prospective_path(self):
        answer = verbs.recover(self.request())

        self.assertIn("unlock the vault", answer["steps"][0]["title"])
        self.assertIn("yubikey-primary/openpgp", answer["steps"][0]["body"])

    def test_recover_names_the_secret_payload_once_provisioned(self):
        self.provision()

        answer = verbs.recover(self.request())

        self.assertEqual(len(answer["steps"]), 2)
        self.assertIn(roles.FILE, str(answer["steps"][1]["commands"]))


class MaterializationVerbs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()
        self.target = {
            "kind": "materializations",
            "name": "yubikey-primary",
            "attributes": {
                "materializedBy": "yubikey",
                "class": "secret",
                "members": ["openpgp", "piv"],
                "serial": "1",
                "output": "yubikey-primary.env",
                "path": "private/yubikey/yubikey-primary.env",
            },
        }

    def request(self, promised=()):
        return {
            "target": self.target,
            "home": {"root": str(self.home.root)},
            "promised": list(promised),
        }

    def provision_applet(self, applet, **values):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", applet)
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("1", applet))
            (staged.path / roles.FILE).write_text(roles.render(values))
            staged.commit()

    def test_plan_refuses_when_a_member_is_not_provisioned(self):
        self.provision_applet("openpgp", admin="12345678")

        with self.assertRaises(Refused):
            verbs.materialization_plan(self.request())

    def test_plan_accepts_a_member_this_batch_promises_to_provision(self):
        self.provision_applet("openpgp", admin="12345678")

        answer = verbs.materialization_plan(
            self.request(promised=["yubikey-primary.piv"])
        )

        self.assertEqual(answer["actions"][0]["kind"], "derived")

    def test_plan_still_refuses_a_member_nothing_promises(self):
        self.provision_applet("openpgp", admin="12345678")

        with self.assertRaises(Refused):
            verbs.materialization_plan(self.request(promised=["something-else"]))

    def test_plan_requires_the_vault(self):
        self.provision_applet("openpgp", admin="12345678")
        self.provision_applet("piv", pin="123456")

        answer = verbs.materialization_plan(self.request())

        self.assertIn("vault-unlocked", answer["requires"])

    def test_apply_refuses_when_the_vault_is_closed(self):
        with self.assertRaises(Refused):
            verbs.materialization_apply(self.request())

    def test_apply_merges_every_member_namespaced_by_applet(self):
        self.provision_applet("openpgp", admin="12345678", user="123456")
        self.provision_applet("piv", pin="123456", puk="87654321")

        answer = verbs.materialization_apply(self.request())

        self.assertIn("materialized", answer["actions"][0]["summary"])

        current = generations.current(
            scope.materialization_artifact(self.home, "yubikey-primary")
        )
        payload = roles.parse((current.path / "yubikey-primary.env").read_text())
        self.assertEqual(
            payload,
            {
                "OPENPGP_ADMIN": "12345678",
                "OPENPGP_USER": "123456",
                "PIV_PIN": "123456",
                "PIV_PUK": "87654321",
            },
        )

    def test_probe_reports_nothing_knowable_with_the_vault_closed(self):
        answer = verbs.probe(self.request())

        self.assertIsNone(answer["observed"]["generation"])
        self.assertIsNone(answer["facts"]["exists"])
        self.assertEqual(answer["findings"][0]["level"], "warning")

    def test_probe_matches_after_apply(self):
        self.provision_applet("openpgp", admin="12345678", user="123456")
        self.provision_applet("piv", pin="123456", puk="87654321")
        verbs.materialization_apply(self.request())

        answer = verbs.probe(self.request())

        self.assertTrue(answer["facts"]["exists"])
        self.assertTrue(any(f["level"] == "ok" for f in answer["findings"]))

    def test_probe_flags_drift_after_a_member_rotates(self):
        self.provision_applet("openpgp", admin="12345678", user="123456")
        self.provision_applet("piv", pin="123456", puk="87654321")
        verbs.materialization_apply(self.request())
        self.provision_applet("piv", pin="654321", puk="87654321")

        answer = verbs.probe(self.request())

        self.assertTrue(any(f["level"] == "problem" for f in answer["findings"]))

    def test_materialization_converges_and_is_rebuilt_after_a_rotation(self):
        self.provision_applet("openpgp", admin="12345678")
        self.provision_applet("piv", pin="123456")
        box = scope.materialization_artifact(self.home, "yubikey-primary")
        verbs.materialization_apply(self.request())
        before = generations.current(box)

        self.assertEqual(verbs.materialization_plan(self.request())["actions"], [])
        self.assertEqual(verbs.materialization_apply(self.request())["actions"], [])
        self.assertEqual(generations.current(box), before)
        planned = verbs.materialization_plan(
            self.request(promised=["yubikey-primary.piv"])
        )
        self.assertEqual(planned["actions"][0]["kind"], "derived")

        self.provision_applet("piv", pin="654321")
        verbs.materialization_apply(self.request())
        self.assertGreater(generations.current(box).number, before.number)

    def test_probe_reports_a_renamed_output_as_missing(self):
        self.provision_applet("openpgp", admin="12345678")
        self.provision_applet("piv", pin="123456")
        verbs.materialization_apply(self.request())
        self.target["attributes"]["output"] = "renamed.env"

        answer = verbs.probe(self.request())

        self.assertFalse(answer["facts"]["exists"])
        self.assertIsNotNone(answer["observed"]["generation"])
        self.assertEqual(
            answer["findings"][0]["name"], "yubikey-materialization-missing"
        )

    def test_recover_says_nothing_materialized_yet(self):
        self.home.private.mkdir(exist_ok=True)
        answer = verbs.recover(self.request())

        self.assertIn("nothing", answer["steps"][0]["title"])

    def test_recover_notes_closed_vault_with_prospective_path(self):
        answer = verbs.recover(self.request())

        self.assertIn("unlock the vault", answer["steps"][0]["title"])
        self.assertIn("yubikey-primary.env", answer["steps"][0]["body"])

    def test_recover_names_the_merged_file_once_materialized(self):
        self.provision_applet("openpgp", admin="12345678", user="123456")
        self.provision_applet("piv", pin="123456", puk="87654321")
        verbs.materialization_apply(self.request())

        answer = verbs.recover(self.request())

        self.assertEqual(len(answer["steps"]), 2)
        self.assertIn("yubikey-primary.env", str(answer["steps"][1]["commands"]))


class DescribeAndProof(unittest.TestCase):
    def test_describe_names_probe_and_recover_in_the_dispatch_table(self):
        self.assertEqual(
            set(verbs.VERBS),
            {
                "describe",
                "plan",
                "apply",
                "probe",
                "recover",
                "proof",
                "proof-plan",
                "card-present",
                "recipe",
            },
        )
        # `card-present` is this plugin's own dispatch table -- not `plugins.VERBS`,
        # which the conformance harness walks per-target and which `card-present`
        # deliberately sits outside of (see `plugins.py`'s own docstring for `CARD_PRESENT`).


class Audit3Regressions(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.home = Home(Path(self.temporary.name))
        self.home.private.mkdir()

    def _device_target(
        self, applet="openpgp", serial="12345678", retries=None, pins=None
    ):
        if pins is None:
            pins = (
                {"admin": "p", "user": "p"}
                if applet == "openpgp"
                else {"pin": "p", "puk": "p", "management-key": "p"}
            )
        return {
            "kind": "deviceSecrets",
            "name": f"yubikey-primary.{applet}",
            "attributes": {
                "device": "yubikey-primary",
                "applet": applet,
                "serial": serial,
                "pins": pins,
                **({"retries": retries} if retries is not None else {}),
            },
        }

    def _mat_target(self, members=("openpgp", "piv"), output="yubikey-primary.env"):
        return {
            "kind": "materializations",
            "name": "yubikey-primary",
            "attributes": {
                "serial": "12345678",
                "members": list(members),
                "output": output,
            },
        }

    def _req(self, target, **extra):
        return {
            "target": target,
            "home": {"root": str(self.home.root), "private": None},
            "schema": {},
            "secrets": {},
            **extra,
        }

    def test_cascaded_materialization_plan_skips_promised_pending_member(self):
        # Given: openpgp has confirmed .pending and piv is provisioned cleanly.
        openpgp = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        piv = scope.device_secret_artifact(self.home, "yubikey-primary", "piv")
        with generations.stage(piv) as staged:
            (staged.path / roles.BINDING).write_text(roles.binding("12345678", "piv"))
            (staged.path / roles.FILE).write_text(
                roles.render(
                    {"pin": "123456", "puk": "12345678", "management-key": "00" * 24}
                )
            )
            staged.commit()
        directory, record = pending.start(
            openpgp,
            "12345678",
            "openpgp",
            ["reset", "admin", "user"],
            {},
            {"admin": "12345678", "user": "123456"},
        )
        record["steps"] = dict.fromkeys(record["steps"], "confirmed")
        pending.write(directory, record)

        # When: materialization_plan runs with openpgp promised by the earlier plan.
        answer = verbs.materialization_plan(
            self._req(self._mat_target(), promised=["yubikey-primary.openpgp"])
        )

        # Then: it succeeds instead of crashing on openpgp's .pending.
        self.assertEqual(answer["actions"][0]["kind"], "derived")

    def test_materialization_probe_and_recover_do_not_crash_on_pending_state(self):
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(
                roles.binding("12345678", "openpgp")
            )
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()
        pending.start(
            artifact,
            "12345678",
            "openpgp",
            ["admin", "user"],
            {"admin": "12345678", "user": "123456"},
            {"admin": "87654321", "user": "654321"},
        )

        mat_probe = verbs.materialization_probe(
            self._req(self._mat_target(members=("openpgp",)))
        )
        self.assertTrue(
            any(
                f["level"] == "problem" and "pending" in f["message"]
                for f in mat_probe["findings"]
            )
        )

        rec = verbs.recover(self._req(self._device_target()))
        self.assertTrue(
            any("pending" in step["title"].lower() for step in rec["steps"])
        )
        self.assertGreaterEqual(len(rec["steps"]), 3)

    def test_confirmed_pending_rejects_incomplete_steps_and_bad_candidates(self):
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        directory, record = pending.start(
            artifact,
            "12345678",
            "openpgp",
            ["reset"],
            {},
            {"admin": "12345678", "user": "123456"},
        )
        record["steps"] = {"reset": "confirmed"}
        pending.write(directory, record)
        with self.assertRaisesRegex(Refused, "do not cover"):
            verbs.apply(self._req(self._device_target()))

        # Valid steps, but candidate fails PIN constraints (too short).
        record["steps"] = {
            "reset": "confirmed",
            "admin": "confirmed",
            "user": "confirmed",
        }
        pending.write(directory, record)
        (directory / "candidate.env").write_text(
            roles.render({"admin": "short", "user": "123456"})
        )
        with self.assertRaisesRegex(Refused, "does not conform"):
            verbs.apply(self._req(self._device_target()))

    def test_rotation_rejects_mismatched_current_value_before_hardware(self):
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(
                roles.binding("12345678", "openpgp")
            )
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            staged.commit()

        req = self._req(
            self._device_target(),
            secrets={
                "pin:yubikey-primary.openpgp.admin": deliver("WRONGPIN"),
                "pin:yubikey-primary.openpgp.user": deliver("123456"),
                "new-pin:yubikey-primary.openpgp.admin": deliver("87654321"),
                "new-pin:yubikey-primary.openpgp.user": deliver("654321"),
            },
        )
        with patch.object(provision, "resolve_identifier") as lookup:
            with self.assertRaisesRegex(Refused, "does not match"):
                verbs.apply(approved(req))
            lookup.assert_not_called()

    def test_openpgp_plan_works_offline_with_placeholder_ident(self):
        with patch.object(
            provision, "resolve_identifier", side_effect=CardNotFound("no card")
        ):
            answer = verbs.plan(self._req(self._device_target()))
        self.assertIn(
            "<card-for-serial-12345678>", str(answer["actions"][0]["commands"])
        )

    def test_card_present_flags_duplicate_serials_as_unable_to_look(self):
        schema = {
            "devices": {
                "d": {"serial": "123456", "provision": {"openpgp": {}, "piv": {}}}
            }
        }
        req = {"target": {"attributes": {"serial": "123456"}}, "schema": schema}
        with (
            patch.object(
                provision, "resolve_identifier", side_effect=AmbiguousCard("dup")
            ),
            patch.object(tool, "ykman", return_value="123456\n"),
        ):
            self.assertEqual(verbs.card_present(req)["state"], "unable-to-look")

        with (
            patch.object(provision, "resolve_identifier", return_value="0006:0001"),
            patch.object(tool, "ykman", return_value="123456\n123456\n"),
        ):
            self.assertEqual(verbs.card_present(req)["state"], "unable-to-look")

    def test_probe_suppresses_ok_when_retry_policy_drifts_and_rejects_bool_retries(
        self,
    ):
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.BINDING).write_text(
                roles.binding("12345678", "openpgp")
            )
            (staged.path / roles.FILE).write_text(
                roles.render({"admin": "12345678", "user": "123456"})
            )
            (staged.path / provision.RETRY_POLICY).write_text(
                json.dumps({"admin": True, "reset": 3, "user": 3})
            )
            staged.commit()

        answer = verbs.probe(
            self._req(self._device_target(retries={"admin": 1, "reset": 3, "user": 3}))
        )
        levels = [f["level"] for f in answer["findings"]]
        self.assertIn("problem", levels)
        self.assertNotIn("ok", levels)

    def test_recipe_handles_null_serial_without_none_device_flag(self):
        target = self._device_target(applet="piv", serial=None)
        answer = verbs.recipe(self._req(target))
        rendered = json.dumps(answer)
        self.assertNotIn('--device", "None"', rendered)
        self.assertIn("SERIAL", rendered)

    def test_piv_apply_checks_card_presence_before_creating_pending_journal(self):
        target = self._device_target(
            applet="piv",
            serial="33205814",
            pins={"pin": {"prompt": True}},
        )
        req = self._req(target)
        req["secrets"] = {"new-pin:yubikey-primary.piv.pin": deliver("654321")}
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "piv")
        with patch.object(tool, "ykman", return_value="27413718\n"):
            with self.assertRaisesRegex(Refused, "no ykman device found"):
                verbs.apply(approved(req))
        self.assertFalse((artifact / ".pending").exists())

    def test_openpgp_apply_with_retries_verifies_ykman_before_oct_reset(self):
        target = self._device_target(
            applet="openpgp",
            serial="33205814",
            pins={"admin": {"prompt": True}, "user": {"prompt": True}},
            retries={"admin": 3, "reset": 3, "user": 3},
        )
        req = self._req(target)
        req["secrets"] = {
            "new-pin:yubikey-primary.openpgp.admin": deliver("87654321"),
            "new-pin:yubikey-primary.openpgp.user": deliver("654321"),
        }
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with (
            patch.object(provision, "resolve_identifier", return_value="0006:33205814"),
            patch.object(tool, "ykman", return_value="27413718\n"),
            patch.object(tool, "run") as run_mock,
        ):
            with self.assertRaisesRegex(Refused, "no ykman device found"):
                verbs.apply(approved(req))
        run_mock.assert_not_called()
        self.assertFalse((artifact / ".pending").exists())

    def test_step_failure_preserves_redacted_diagnostics_without_leaking_secrets(self):
        target = self._device_target(
            applet="piv",
            serial="33205814",
            pins={"pin": {"prompt": True}},
        )
        req = self._req(target)
        req["secrets"] = {"new-pin:yubikey-primary.piv.pin": deliver("654321")}
        with (
            patch.object(provision, "resolve_identifier", return_value="33205814"),
            patch.object(tool, "run", return_value=""),
            patch.object(
                tool,
                "run_stdin",
                side_effect=Refused("PC/SC error: card busy; echoed 654321 and 123456"),
            ),
        ):
            with self.assertRaises(Refused) as raised:
                verbs.apply(approved(req))
        message = str(raised.exception)
        self.assertIn("PC/SC error: card busy", message)
        self.assertNotIn("654321", message)
        self.assertNotIn("123456", message)
        self.assertIn("[redacted]", message)

    def test_piv_management_key_command_explicitly_sets_aes192_and_rotation_passes_old_new(
        self,
    ):
        argv = provision.set_command("piv", "management-key", "33205814")
        self.assertIn("--algorithm", argv)
        self.assertIn("AES192", argv)
        calls: list[tuple[list[str], list[str]]] = []
        with patch.object(
            tool,
            "run_stdin",
            side_effect=lambda cmd, lines: (calls.append((cmd, lines)), "")[1],
        ):
            steps = provision.rotation_commands(
                "piv",
                "33205814",
                {"pin": "111111", "management-key": "00" * 24},
                {"pin": "222222", "management-key": "11" * 24},
            )
            for step in steps:
                step()
        self.assertEqual(
            [lines for _, lines in calls],
            [["00" * 24, "11" * 24], ["111111", "222222"]],
        )

    def test_empty_pins_on_initial_provisioning_are_refused(self):
        target = self._device_target(applet="piv", serial="33205814", pins={})
        for verb in (verbs.plan, verbs.apply):
            with self.assertRaisesRegex(Refused, "at least one PIN role"):
                verb(self._req(target))

    def test_two_tokens_attached_isolates_openpgp_and_piv_to_target_serial(self):
        def fake_oct(*args):
            if "list" in args:
                return json.dumps({"idents": ["0006:27413718", "0006:33205814"]})
            card = args[args.index("--card") + 1]
            serial = card.split(":")[1]
            return json.dumps(
                {"application_id": f"D276 000124 01 0304 0006 {serial} 0000"}
            )

        with (
            patch.object(tool, "oct", side_effect=fake_oct),
            patch.object(tool, "ykman", return_value="27413718\n33205814\n"),
        ):
            self.assertEqual(
                provision.resolve_identifier("openpgp", "33205814"), "0006:33205814"
            )
            self.assertEqual(
                provision.resolve_identifier("piv", "33205814"), "33205814"
            )


if __name__ == "__main__":
    unittest.main()
