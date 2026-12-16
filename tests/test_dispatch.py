"""The interaction budget, and the command surface that spends it.

What is worth pinning: the union is totals across the whole target list, the refusal lands
before any mutation, one prompt covers the invocation, and `apply` never runs without the
`plan` that computed the budget.
"""

import copy
import io
import json
import os
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptid import cli, generations, plugins, recovery, roles, selftest, session, vault
from cryptid.home import Home
from cryptid.manifest import Manifest, Target
from cryptid.manual import Command, Step
from cryptid.vault import Recovery, Status, Vault, VaultError
from fakes import Plugged

MANIFEST = {
    "schemaVersion": 1,
    "vault": {"provider": "fake"},
    "identities": {"alice": {"meta": {"description": ""}}},
    "credentials": {
        # `rotationCadence` is mandatory with no default, so a fixture that
        # omits it is not a schema any evaluator would emit -- and `verify` reads it.
        "alice/primary": {
            "type": "fake",
            "class": "secret",
            "identity": "alice",
            "policy": {"rotationCadence": "never"},
        },
        "alice/laptop": {
            "type": "fake",
            "class": "secret",
            "identity": "alice",
            "policy": {"rotationCadence": "never"},
        },
    },
}

MANIFEST_WITH_GROUP = {
    "schemaVersion": 1,
    "vault": {"provider": "fake"},
    "identities": {},
    "credentials": {
        "alice/one": {"type": "fake", "class": "secret"},
        "alice/two": {"type": "fake", "class": "secret"},
    },
    "groups": {
        "alice/pair": {
            "materializedBy": "fake",
            # `{"name": ...}` entries, not bare strings: `modules/lib/_schema/schema.nix`
            # evaluates every group member into an ingredient dict, and
            # `member_names`-style helpers across the real plugins unwrap it the same
            # way -- a bare-string fixture here would never catch a caller that forgot
            # to.
            "members": [{"name": "alice/one"}, {"name": "alice/two"}],
        }
    },
    "outputs": {},
}

MANIFEST_WITH_DEVICE = {
    "schemaVersion": 1,
    "vault": {"provider": "fake"},
    "identities": {},
    "credentials": {
        "alice/token": {
            "type": "fake",
            "class": "secret",
        }
    },
    "landings": {
        "alice/token/yubikey-primary": {
            "type": "fake",
            "credential": "alice/token",
            "device": "yubikey-primary",
            "recipe": "generate-on-card",
            "config": {},
        }
    },
    "deviceSecrets": {
        "yubikey-primary.openpgp": {
            "type": "fake",
            "class": "secret",
            "device": "yubikey-primary",
            "applet": "openpgp",
        }
    },
    "outputs": {},
}

DERIVED = [{"kind": "derived", "summary": "regenerate recipients.txt"}]
GENERATIVE = [{"kind": "generative", "summary": "mint a new key"}]
DESTRUCTIVE = [
    {
        "kind": "generative",
        "destructive": True,
        "summary": "reset the openpgp applet on yubikey-primary",
    }
]


class Container(Vault):
    """A vault that is exactly as open as the test says it is."""

    provider = "fake"
    filename = "vault.fake"

    def __init__(self, home, is_open=False):
        super().__init__(home)
        self.is_open = is_open
        self.passphrases: list[str] = []
        # Set to reject every `open` that is not handed this exact passphrase.
        self.refuse_unless: str | None = None

    @property
    def container(self):
        return self.home.root / "vault.fake"

    def init(self, passphrase):
        self.is_open = False

    def open(self, passphrase):
        if self.refuse_unless is not None and passphrase != self.refuse_unless:
            raise VaultError("wrong passphrase")

        self.passphrases.append(passphrase)
        self.is_open = True

    def close(self):
        self.is_open = False

    def status(self):
        return Status("fake", self.is_open, self.container)

    def rekey(self, passphrase, replacement):
        self.passphrases.append(replacement)

    def recovery(self):
        return Recovery(
            opening=[
                Step(
                    title="Open the fake container",
                    body="It is not a real container.",
                    commands=(Command(("pretend", "open", str(self.container))),),
                )
            ],
            closing=[
                Step(
                    title="Put the fake container away",
                    body="It is not a real container.",
                    commands=(Command(("pretend", "close", str(self.container))),),
                )
            ],
        )


class PublishingContainer(Container):
    generation = "old"

    @property
    def container(self):
        return self.home.vault_directory / self.generation / self.filename

    def close(self):
        self.home.private.rmdir()
        self.generation = "new"
        super().close()

    def rekey(self, passphrase, replacement):
        self.generation = "new"
        super().rekey(passphrase, replacement)


def answer(name, requires=(), actions=()):
    return plugins.Answer(
        target=Target(name, "credentials", "fake", {}),
        requires=tuple(plugins.Requirement.parse(entry) for entry in requires),
        actions=tuple(plugins.Action.parse(entry) for entry in actions),
    )


class Budget(unittest.TestCase):
    def test_touches_are_a_total_across_every_target(self):
        budget = session.Budget.of(
            [
                answer("a", requires=[{"touch": 2}]),
                answer("b", requires=[{"touch": 5}]),
            ]
        )

        self.assertEqual(budget.touches, 7)

    def test_waits_preserve_owners_and_multiplicity_alongside_numeric_plugins(self):
        wait = {
            "touch": {
                "device": "token",
                "phase": "SIG",
                "policy": "Cached",
                "source": "observed",
            }
        }
        budget = session.Budget.of(
            [
                answer("a", requires=[wait, wait]),
                answer("b", requires=[wait, {"touch": 2}]),
            ]
        )
        self.assertEqual(budget.touches, 5)
        self.assertEqual([owner for owner, _ in budget.waits], ["a", "a", "b"])
        self.assertIn("b — token: SIG [observed: Cached]", budget.describe())

    def test_operation_identity_is_independent_of_display_phase(self):
        waits = [
            {
                "touch": {
                    "device": "token",
                    "phase": phase,
                    "policy": "On",
                    "source": "observed",
                    "operation": "custom.sign",
                }
            }
            for phase in ("SIG", "Signing proof")
        ]
        budget = session.Budget.of([answer("a", requires=waits)])
        self.assertEqual([w.operation for _, w in budget.waits], ["custom.sign"] * 2)
        self.assertIn("Signing proof", budget.describe())

    def test_malformed_waits_do_not_become_budget_entries(self):
        wait = {"device": "token", "phase": "SIG", "policy": "On", "source": "observed"}
        for bad in (
            {},
            {"phase": "line\nbreak"},
            {"policy": "Off"},
            {"member": 1},
            {"operation": None},
            {"operation": "Signing proof"},
            {"count": 2},
        ):
            with self.subTest(bad=bad), self.assertRaises(plugins.PluginError):
                plugins.Requirement.parse({"touch": wait | bad if bad else {}})

    def test_the_same_need_twice_is_still_one_need(self):
        budget = session.Budget.of(
            [
                answer("a", requires=["vault-unlocked", {"card-present": "yubikey"}]),
                answer("b", requires=["vault-unlocked", {"card-present": "yubikey"}]),
            ]
        )

        self.assertEqual(len(budget.requirements), 2)
        self.assertTrue(budget.needs_vault)

    def test_an_invocation_needing_nothing_says_so(self):
        self.assertEqual(session.Budget.of([answer("a")]).describe(), "nothing")


class Prechecks(unittest.TestCase):
    def setUp(self):
        self.home = Home(Path("/nonexistent"))
        self.vault = Container(self.home)
        self.prompts: list[str] = []

    def open(self, is_open=False):
        self.vault.is_open = is_open
        return session.Session(
            self.home,
            self.vault,
            Manifest(MANIFEST),
            prompt=lambda text: (self.prompts.append(text), "hunter2")[1],
        )

    def test_one_prompt_opens_the_vault_for_the_whole_invocation(self):
        with self.open() as interaction:
            interaction.prepare(session.Budget.of([answer("a", ["vault-unlocked"])]))

        self.assertEqual(self.vault.passphrases, ["hunter2"])
        self.assertEqual(len(self.prompts), 1)

    def test_an_already_open_vault_is_not_asked_about_again(self):
        with self.open(is_open=True) as interaction:
            interaction.prepare(session.Budget.of([answer("a", ["vault-unlocked"])]))

        self.assertEqual(self.prompts, [])

    def test_a_requirement_core_cannot_check_refuses_the_invocation(self):
        with self.open() as interaction:
            with self.assertRaises(session.Refused) as refusal:
                interaction.prepare(
                    session.Budget.of(
                        [answer("a", [{"a-kind-core-never-learned": True}])]
                    )
                )

        self.assertIn("a-kind-core-never-learned", str(refusal.exception))
        self.assertEqual(self.prompts, [])

    def test_a_card_present_requirement_naming_an_undeclared_device_is_refused(self):
        with self.open() as interaction:
            with self.assertRaises(session.Refused) as refusal:
                interaction.prepare(
                    session.Budget.of([answer("a", [{"card-present": "yubikey"}])])
                )

        self.assertIn("card-present", str(refusal.exception))
        self.assertEqual(self.prompts, [])

    def test_a_card_present_requirement_is_confirmed_before_the_vault_is_opened(self):
        manifest = Manifest({**MANIFEST, "devices": {"yubikey": {"serial": "1"}}})
        interaction = session.Session(
            self.home,
            self.vault,
            manifest,
            prompt=lambda text: (self.prompts.append(text), "hunter2")[1],
        )

        with (
            patch.object(plugins, "present", return_value=plugins.PRESENT) as present,
            interaction,
        ):
            interaction.prepare(
                session.Budget.of(
                    [answer("a", ["vault-unlocked", {"card-present": "yubikey"}])]
                )
            )

        present.assert_called_once_with(session.DEVICE_PLUGIN_TYPE, "1", self.home)
        self.assertEqual(self.vault.passphrases, ["hunter2"])

    def test_a_card_present_requirement_answering_absent_refuses_before_the_vault_opens(
        self,
    ):
        manifest = Manifest({**MANIFEST, "devices": {"yubikey": {"serial": "1"}}})
        interaction = session.Session(
            self.home,
            self.vault,
            manifest,
            prompt=lambda text: (self.prompts.append(text), "hunter2")[1],
        )

        with (
            patch.object(plugins, "present", return_value=plugins.ABSENT),
            interaction,
        ):
            with self.assertRaises(session.Refused) as refusal:
                interaction.prepare(
                    session.Budget.of(
                        [answer("a", ["vault-unlocked", {"card-present": "yubikey"}])]
                    )
                )

        self.assertIn("yubikey", str(refusal.exception))
        self.assertEqual(self.prompts, [])
        self.assertEqual(self.vault.passphrases, [])

    def test_a_pin_naming_no_device_secret_is_refused_rather_than_prompted(self):
        with self.open(is_open=True) as interaction:
            with self.assertRaises(session.Refused) as refusal:
                interaction.prepare(
                    session.Budget.of([answer("a", [{"pin": "admin"}])])
                )

        self.assertIn("device secret", str(refusal.exception))
        self.assertEqual(self.prompts, [])

    def test_an_exported_passphrase_unlocks_without_a_prompt(self):
        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: "hunter2"}):
            with self.open() as interaction:
                interaction.prepare(
                    session.Budget.of([answer("a", ["vault-unlocked"])])
                )

        self.assertEqual(self.vault.passphrases, ["hunter2"])
        self.assertEqual(self.prompts, [])

    def test_an_exported_empty_passphrase_is_refused_by_name(self):
        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: ""}):
            with self.open() as interaction:
                with self.assertRaises(session.Refused) as refusal:
                    interaction.prepare(
                        session.Budget.of([answer("a", ["vault-unlocked"])])
                    )

        self.assertIn(vault.PASSPHRASE_ENV, str(refusal.exception))
        self.assertEqual(self.prompts, [])

    def test_an_exported_wrong_passphrase_is_refused_by_name(self):
        self.vault.refuse_unless = "hunter2"

        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: "wrong"}):
            with self.open() as interaction:
                with self.assertRaises(session.Refused) as refusal:
                    interaction.prepare(
                        session.Budget.of([answer("a", ["vault-unlocked"])])
                    )

        self.assertIn(vault.PASSPHRASE_ENV, str(refusal.exception))
        self.assertEqual(self.prompts, [])


class Pins(unittest.TestCase):
    """Resolve current values from the vault or operator, replacements from producers.

    The two are not interchangeable and cannot be told apart by looking at the tree, which
    is why `pin` and `new-pin` are separate kinds rather than one kind and a heuristic.
    """

    def setUp(self):
        described = patch.object(plugins, "described", return_value={})
        self.description = described.start()
        self.addCleanup(described.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()
        # The vault is open for every test here: core resolves a PIN out of a vault-
        # resident artifact, so a shut vault is a different test.
        self.home.private.mkdir(exist_ok=True)
        self.vault = Container(self.home, is_open=True)
        self.prompts: list[str] = []
        self.manifest = Manifest(
            {
                **MANIFEST,
                "deviceSecrets": {
                    "yubikey-primary.openpgp": {
                        "type": "yubikey",
                        "class": "secret",
                        "device": "yubikey-primary",
                        "applet": "openpgp",
                        "serial": "1",
                        "path": "private/yubikey/yubikey-primary/openpgp",
                        "pins": {
                            "admin": {"prompt": False, "command": ["echo", "87654321"]},
                            "user": {"prompt": True, "command": None},
                        },
                    }
                },
            }
        )

    def session(self):
        return session.Session(
            self.home,
            self.vault,
            self.manifest,
            prompt=lambda text: (self.prompts.append(text), "typed")[1],
        )

    def provision(self, values):
        """A committed generation of the device secret, as provisioning would leave it."""
        artifact = self.home.artifact("secret", "yubikey", "yubikey-primary/openpgp")
        with generations.stage(artifact) as staging:
            (staging.path / roles.BINDING).write_text("1:openpgp\n")
            (staging.path / roles.FILE).write_text(roles.render(values))

    def prepare(self, *requires):
        interaction = self.session()
        interaction.prepare(session.Budget.of([answer("a", list(requires))]))
        return interaction

    def test_stored_pin_requires_the_original_device_binding(self):
        self.provision({"user": "123456"})
        secret = self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]
        interaction = self.session()
        self.assertEqual(
            interaction.stored(dict(secret, serial="001"), "user"), "123456"
        )
        with self.assertRaisesRegex(session.Refused, "device binding"):
            interaction.stored(dict(secret, serial="2"), "user")
        box = self.home.artifact("secret", "yubikey", "yubikey-primary/openpgp")
        (generations.current(box).path / roles.BINDING).unlink()
        with self.assertRaisesRegex(session.Refused, "device binding"):
            interaction.stored(secret, "user")

    def test_a_provisioned_pin_comes_out_of_the_vault_without_asking(self):
        self.provision({"admin": "12345678", "user": "123456"})

        interaction = self.prepare({"pin": "yubikey-primary.openpgp.admin"})

        self.assertEqual(
            interaction.secrets["pin:yubikey-primary.openpgp.admin"], b"12345678"
        )
        self.assertEqual(self.prompts, [])

    def test_a_new_pin_runs_the_producer_even_where_one_is_already_stored(self):
        self.provision({"admin": "12345678"})

        interaction = self.prepare({"new-pin": "yubikey-primary.openpgp.admin"})

        self.assertEqual(
            interaction.secrets["new-pin:yubikey-primary.openpgp.admin"], b"87654321"
        )

    def test_a_rotation_holds_the_old_and_the_new_value_at_once(self):
        self.provision({"admin": "12345678"})

        interaction = self.prepare(
            {"pin": "yubikey-primary.openpgp.admin"},
            {"new-pin": "yubikey-primary.openpgp.admin"},
        )

        self.assertEqual(
            interaction.secrets,
            {
                "pin:yubikey-primary.openpgp.admin": b"12345678",
                "new-pin:yubikey-primary.openpgp.admin": b"87654321",
            },
        )

    def apply_rotation_batch(self, *, uncertain=False):
        from cryptid.plugin_yubikey import provision, verbs

        self.provision({"admin": "12345678"})
        schema = copy.deepcopy(self.manifest.data)
        name = "yubikey-primary.openpgp"
        secret = schema["deviceSecrets"][name]
        secret["serial"] = "1"
        secret["pins"].pop("user")
        schema["devices"] = {"yubikey-primary": {"serial": "1"}}
        schema["landings"] = {
            "alice/token": {
                "type": "fake",
                "credential": "alice/primary",
                "device": "yubikey-primary",
                "recipe": "copy-to-card",
                "config": {},
            }
        }
        model = Manifest(schema)
        current = plugins.Requirement("pin", name + ".admin")
        received = []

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
                self.assertEqual(target.attributes["serial"], "1")
                return {"state": "present"}
            if target.kind != "deviceSecrets":
                if verb == "apply":
                    received.append(secrets[current.name])
                return {"requires": [{"pin": current.value}], "actions": []}
            named, descriptors = plugins.deliver(secrets or {})
            # The plugin owns its descriptors, as it would in a child process.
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
                return verbs.VERBS[verb](request)
            finally:
                for descriptor in descriptors:
                    os.close(descriptor)

        def rotate(applet, identifier, old, new):
            self.assertEqual(old, {"admin": "12345678"})
            self.assertEqual(new, {"admin": "87654321"})

            def step():
                if uncertain:
                    raise RuntimeError("lost response after write")

            return [step]

        self.vault.container.write_text("synthetic vault")
        with generations.stage(self.home.vault_directory) as staged:
            (staged.path / self.vault.filename).write_text("synthetic vault")
        vault.record_lineage(self.home, self.vault)
        with (
            patch.object(cli.Manifest, "read", return_value=model),
            patch.object(cli, "open_vault", return_value=self.vault),
            patch.object(cli, "refresh"),
            patch.object(selftest, "exercise", return_value=[]),
            patch.object(plugins, "call", side_effect=dispatch),
            patch.object(
                plugins,
                "described",
                side_effect=lambda kind, _: {
                    **verbs.describe({}),
                    **({"applet": "openpgp"} if kind == "fake" else {}),
                },
            ),
            patch.object(verbs, "_identifier", return_value="1"),
            patch.object(
                provision, "rotation_commands", side_effect=rotate
            ) as hardware,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            if uncertain:
                with self.assertRaisesRegex(verbs.Refused, "uncertain"):
                    cli.run_apply(self.home, ["alice/token", name], assume_yes=True)
            else:
                self.assertEqual(
                    cli.run_apply(self.home, ["alice/token", name], assume_yes=True), 0
                )
            hardware.assert_called_once()
        return received

    def test_batch_authenticates_rotation_with_old_pin_then_delivers_confirmed_pin(
        self,
    ):
        self.assertEqual(self.apply_rotation_batch(), [b"87654321"])

    def test_uncertain_rotation_never_attempts_downstream_authentication(self):
        self.assertEqual(self.apply_rotation_batch(uncertain=True), [])

    def test_confirmation_reads_published_values_rather_than_promoting_candidates(self):
        self.provision({"admin": "12345678"})
        requirement = plugins.Requirement("pin", "yubikey-primary.openpgp.admin")
        interaction = self.prepare(
            {"pin": requirement.value}, {"new-pin": requirement.value}
        )
        self.provision({"admin": "76543210"})
        interaction.confirmed(self.manifest.resolve("yubikey-primary.openpgp"))
        self.assertEqual(
            interaction.for_target([requirement]), {requirement.name: b"76543210"}
        )

    def test_an_unminted_pin_never_runs_its_replacement_producer(self):
        with patch.object(session.Session, "run") as run:
            interaction = self.prepare({"pin": "yubikey-primary.openpgp.admin"})

        run.assert_not_called()
        self.assertEqual(
            interaction.secrets["pin:yubikey-primary.openpgp.admin"], b"typed"
        )

    def test_candidate_cannot_authenticate_until_provisioning_is_confirmed(self):
        runs: list[list[str]] = []
        interaction = self.session()
        with patch.object(
            session.Session,
            "run",
            lambda _self, _requirement, command: (runs.append(command), "87654321")[1],
        ):
            interaction.prepare(
                session.Budget.of(
                    [
                        answer(
                            "a",
                            [
                                {"pin": "yubikey-primary.openpgp.admin"},
                                {"new-pin": "yubikey-primary.openpgp.admin"},
                            ],
                        )
                    ]
                )
            )

        self.assertEqual(len(runs), 1)
        requirement = plugins.Requirement("pin", "yubikey-primary.openpgp.admin")
        with self.assertRaisesRegex(session.Refused, "replacement is not confirmed"):
            interaction.for_target([requirement])
        self.provision({"admin": "87654321"})
        interaction.confirmed(self.manifest.resolve("yubikey-primary.openpgp"))
        self.assertEqual(
            interaction.for_target([requirement]), {requirement.name: b"87654321"}
        )

    def test_a_prompt_producer_is_an_interaction_like_any_other(self):
        interaction = self.prepare({"pin": "yubikey-primary.openpgp.user"})

        self.assertEqual(
            self.prompts, ["current user for yubikey-primary.openpgp.user: "]
        )
        self.assertEqual(
            interaction.secrets["pin:yubikey-primary.openpgp.user"], b"typed"
        )

    def test_a_non_interactive_run_refuses_the_prompt_it_would_hang_on(self):
        interaction = self.session()
        interaction.interactive = False

        with self.assertRaises(session.Refused) as refusal:
            interaction.prepare(
                session.Budget.of(
                    [answer("a", [{"pin": "yubikey-primary.openpgp.user"}])]
                )
            )

        message = str(refusal.exception)
        self.assertIn("pin: yubikey-primary.openpgp.user", message)
        self.assertIn("stdin is not a terminal", message)
        self.assertIn("provision the applet first", message)
        self.assertEqual(self.prompts, [])

    def test_a_non_interactive_run_still_resolves_every_producer_it_can(self):
        """The refusal is about the prompt, not about the run being unattended."""
        interaction = self.session()
        interaction.interactive = False

        interaction.prepare(
            session.Budget.of(
                [answer("a", [{"new-pin": "yubikey-primary.openpgp.admin"}])]
            )
        )

        self.assertEqual(
            interaction.secrets["new-pin:yubikey-primary.openpgp.admin"], b"87654321"
        )

    def test_an_applet_cryptid_does_not_provision_is_asked_for(self):
        interaction = self.prepare({"pin": "yubikey-spare.piv.pin"})

        self.assertEqual(self.prompts, ["current pin for yubikey-spare.piv.pin: "])
        self.assertEqual(interaction.secrets["pin:yubikey-spare.piv.pin"], b"typed")

    def test_a_broken_producer_refuses_before_anyone_is_asked_to_type(self):
        self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]["pins"][
            "admin"
        ] = {"prompt": False, "command": ["cryptid-no-such-producer"]}

        with self.assertRaises(session.Refused) as refusal:
            self.prepare(
                {"pin": "yubikey-primary.openpgp.user"},
                {"new-pin": "yubikey-primary.openpgp.admin"},
            )

        self.assertIn("cryptid-no-such-producer", str(refusal.exception))
        # The `user` prompt is declared first and still never happened: nothing is typed
        # until everything that can refuse without asking has had its turn.
        self.assertEqual(self.prompts, [])

    def test_a_producer_that_fails_refuses_with_what_it_said(self):
        self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]["pins"][
            "admin"
        ] = {"prompt": False, "command": ["sh", "-c", "echo no dice >&2; exit 3"]}

        with self.assertRaises(session.Refused) as refusal:
            self.prepare({"new-pin": "yubikey-primary.openpgp.admin"})

        self.assertIn("no dice", str(refusal.exception))

    def test_preflight_checks_a_restricted_path_before_opening_the_vault(self):
        interaction = self.session()
        self.vault.is_open = False
        budget = session.Budget.of(
            [answer("a", [{"new-pin": "yubikey-primary.openpgp.admin"}])]
        )
        with (
            patch.dict(os.environ, {"PATH": ""}),
            patch.object(session.Session, "unlock") as unlock,
        ):
            with self.assertRaisesRegex(
                session.Refused, "producer executables unavailable: echo"
            ):
                interaction.prepare(budget)
        unlock.assert_not_called()
        self.assertEqual(self.prompts, [])

    def test_a_producer_that_says_nothing_resolved_nothing(self):
        self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]["pins"][
            "admin"
        ] = {"prompt": False, "command": ["true"]}

        with self.assertRaises(session.Refused) as refusal:
            self.prepare({"new-pin": "yubikey-primary.openpgp.admin"})

        self.assertIn("resolved to nothing", str(refusal.exception))

    def test_the_line_terminator_is_the_transports_and_the_rest_is_the_value(self):
        self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]["pins"][
            "admin"
        ] = {"prompt": False, "command": ["printf", "correct horse\n"]}

        interaction = self.prepare({"new-pin": "yubikey-primary.openpgp.admin"})

        self.assertEqual(
            interaction.secrets["new-pin:yubikey-primary.openpgp.admin"],
            b"correct horse",
        )

    def test_a_role_the_applet_never_declared_is_refused(self):
        with self.assertRaises(session.Refused) as refusal:
            self.prepare({"pin": "yubikey-primary.openpgp.puk"})

        self.assertIn("puk", str(refusal.exception))

    def test_a_pin_implies_the_vault_without_a_plugin_declaring_it(self):
        self.assertTrue(
            session.Budget.of(
                [answer("a", [{"pin": "yubikey-primary.openpgp.admin"}])]
            ).needs_vault
        )

    def test_a_target_is_handed_only_what_its_own_plan_asked_for(self):
        self.provision({"admin": "12345678"})

        interaction = self.prepare(
            {"pin": "yubikey-primary.openpgp.admin"},
            {"pin": "yubikey-primary.openpgp.user"},
        )
        mine = plugins.Requirement("pin", "yubikey-primary.openpgp.user")

        self.assertEqual(
            interaction.for_target([mine]),
            {"pin:yubikey-primary.openpgp.user": b"typed"},
        )

    def test_new_typed_values_are_confirmed_immediately(self):
        self.prepare({"new-pin": "yubikey-primary.openpgp.user"})
        self.assertEqual(
            self.prompts,
            [
                "replacement user for yubikey-primary.openpgp.user: ",
                "confirm replacement user for yubikey-primary.openpgp.user: ",
            ],
        )

    def test_typed_candidate_does_not_prompt_for_an_additional_current_pin(self):
        interaction = self.prepare(
            {"new-pin": "yubikey-primary.openpgp.user"},
            {"pin": "yubikey-primary.openpgp.user"},
        )
        self.assertEqual(len(self.prompts), 2)
        self.assertEqual(
            interaction.secrets, {"new-pin:yubikey-primary.openpgp.user": b"typed"}
        )

    def test_a_mismatched_confirmation_refuses_without_holding_the_value(self):
        interaction = self.session()
        interaction.prompt = unittest.mock.Mock(side_effect=["123456", "654321"])
        with self.assertRaisesRegex(session.Refused, "confirmation did not match"):
            interaction.prepare(
                session.Budget.of(
                    [answer("a", [{"new-pin": "yubikey-primary.openpgp.user"}])]
                )
            )
        self.assertEqual(interaction.secrets, {})

    def test_plugin_constraints_reject_invalid_producers_before_prompting(self):
        from cryptid.plugin_yubikey.verbs import describe

        self.description.return_value = describe({})
        requirement = plugins.Requirement("new-pin", "yubikey-primary.openpgp.admin")
        for invalid in ("1234567", "x" * 128, "é" * 64, "12345678\n"):
            with (
                self.subTest(value=invalid),
                patch.object(session.Session, "run", return_value=invalid),
            ):
                with self.assertRaisesRegex(session.Refused, "expected"):
                    self.prepare(
                        {"new-pin": str(requirement.value)},
                        {"new-pin": "yubikey-primary.openpgp.user"},
                    )
                self.assertEqual(self.prompts, [])

    def test_piv_constraints_reject_non_ascii_digits(self):
        from cryptid.plugin_yubikey.verbs import describe

        self.description.return_value = describe({})
        secret = self.manifest.data["deviceSecrets"]["yubikey-primary.openpgp"]
        secret["applet"] = "piv"
        requirement = plugins.Requirement("new-pin", "yubikey-primary.openpgp.pin")
        with self.assertRaisesRegex(session.Refused, "ASCII digits"):
            self.session().hold(requirement, "١٢٣٤٥٦")


class Sessions(unittest.TestCase):
    def setUp(self):
        self.home = Home(Path("/nonexistent"))
        self.vault = Container(self.home)

    def open(self):
        return session.Session(self.home, self.vault, Manifest(MANIFEST))

    def test_what_a_session_held_does_not_outlive_it(self):
        interaction = self.open()
        with interaction:
            interaction.secrets["pin"] = b"471134"

        self.assertEqual(interaction.secrets, {})


class Surface(Plugged):
    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST)),
            ("open_vault", lambda _home, _manifest=None: self.vault),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *argv, answer="y"):
        output = io.StringIO()
        errors = io.StringIO()
        with patch("builtins.input", lambda _: answer):
            with redirect_stdout(output), redirect_stderr(errors):
                code = cli.main(["--home", str(self.home.root), *argv])

        self.errors = errors.getvalue()
        return code, output.getvalue()

    def test_plan_calls_no_verb_that_could_mutate(self):
        self.answers(actions=GENERATIVE)

        code, printed = self.invoke("plan", "alice/primary")

        self.assertEqual(code, 0)
        self.assertEqual([call["verb"] for call in self.calls()], ["describe", "plan"])
        self.assertIn("mint a new key", printed)

    def test_plan_marks_consequential_work_differently_from_routine_work(self):
        self.answers(actions=DERIVED)
        _, routine = self.invoke("plan", "alice/primary")

        self.assertTrue(routine.startswith("DERIVE "))

        self.answers(actions=GENERATIVE)
        _, consequential = self.invoke("plan", "alice/primary")

        self.assertTrue(consequential.startswith("CREATE "))

    def test_verify_with_no_target_checks_the_whole_schema(self):
        """Touchless verbs read a bare invocation as the schema itself."""
        self.answers(actions=DERIVED)

        self.invoke("verify")

        probed = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "probe"
        ]

        self.assertEqual(
            probed, [target.name for target in Manifest(MANIFEST).declared()]
        )

    def test_the_mutating_verbs_still_demand_their_targets(self):
        # The bare form is a convenience for reading, never for doing: `apply` without a
        # target would be the whole schema, which is the one thing it must never guess.
        for verb in ("plan", "apply"):
            with self.subTest(verb=verb), self.assertRaises(SystemExit):
                self.invoke(verb)

    def test_apply_refuses_an_unknown_plugin_contract_before_mutation(self):
        self.answers(contract=999, actions=DERIVED)
        code, _ = self.invoke("apply", "alice/primary")
        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_apply_refuses_a_plan_beyond_its_declared_ceiling(self):
        self.answers(requires=["vault-unlocked"], actions=DERIVED)
        with patch.object(plugins, "ceiling", return_value={"plan": ()}):
            code, _ = self.invoke("apply", "alice/primary")
        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_apply_refuses_to_prepare_a_requirement_outside_its_apply_ceiling(self):
        self.answers(requires=["vault-unlocked"], actions=DERIVED)
        with (
            patch.object(
                plugins,
                "ceiling",
                return_value={"plan": (plugins.Requirement("vault-unlocked"),)},
            ),
            patch.object(session.Session, "prepare") as prepare,
        ):
            code, _ = self.invoke("apply", "--yes", "alice/primary")
        self.assertEqual(code, 1)
        self.assertIn("apply for 'alice/primary' answered requires beyond", self.errors)
        prepare.assert_not_called()
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_apply_does_not_unlock_vault_even_with_passphrase_and_yes(self):
        self.vault.is_open = False
        self.addCleanup(plugins.described.cache_clear)
        for requirement in ("vault-unlocked", {"pin": "yubikey-primary.openpgp.user"}):
            with (
                self.subTest(requirement=requirement),
                patch.dict(os.environ, {vault.PASSPHRASE_ENV: "available"}),
                patch.object(session.Session, "prepare") as prepare,
            ):
                plugins.described.cache_clear()
                self.answers(requires=[requirement], actions=GENERATIVE)
                code, _ = self.invoke("apply", "--yes", "alice/primary")
                self.assertEqual(code, 1)
                self.assertIn("vault open first", self.errors)
                prepare.assert_not_called()
                self.assertFalse(self.vault.is_open)
                self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_public_apply_succeeds_without_opening_the_vault(self):
        self.vault.is_open = False
        self.answers(actions=DERIVED)
        recovery.write(
            Manifest(MANIFEST_WITH_GROUP),
            self.home,
            self.vault,
            [Step("Recorded secret path", commands=(Command(("pretend", "sign")),))],
        )
        with patch.object(
            cli.Manifest, "read", return_value=Manifest(MANIFEST_WITH_GROUP)
        ):
            code, _ = self.invoke("apply", "alice/pair")
        self.assertEqual(code, 0)
        self.assertFalse(self.vault.is_open)
        self.assertIn("apply", [call["verb"] for call in self.calls()])
        written = self.home.recovery.read_text()
        self.assertIn("Recorded secret path", written)
        self.assertIn("pretend sign", written)
        self.assertEqual(self.home.recovery.stat().st_mode & 0o777, 0o644)

    def test_apply_plans_every_target_before_it_applies_any(self):
        self.answers(actions=DERIVED)

        code, _ = self.invoke("apply", "alice/primary", "alice/laptop")

        self.assertEqual(code, 0)
        # `recover` follows, for the runbook; what this pins is that no target is
        # applied until every target has been planned.
        called = [call["verb"] for call in self.calls() if call["verb"] != "describe"]

        self.assertEqual(called[:4], ["plan", "plan", "apply", "apply"])
        self.tool_checks.assert_not_called()

    def test_generative_batch_runs_selftest_once_even_with_yes(self):
        self.answers(actions=GENERATIVE)
        self.tool_checks.return_value = [
            selftest.Result("oct.card-list", selftest.Status.UNREACHABLE, "no token")
        ]

        code, _ = self.invoke("apply", "--yes", "alice/primary", "alice/laptop")

        self.assertEqual(code, 0)
        self.tool_checks.assert_called_once_with()
        self.assertEqual([call["verb"] for call in self.calls()].count("apply"), 2)

    def test_broken_toolchain_refuses_before_preparation_or_mutation(self):
        self.answers(actions=GENERATIVE)
        self.tool_checks.return_value = [
            selftest.Result("sq.inspect", selftest.Status.FAIL, "missing fingerprint")
        ]

        with patch.object(session.Session, "prepare") as prepare:
            code, _ = self.invoke("apply", "--yes", "alice/primary")

        self.assertEqual(code, 1)
        self.assertIn("sq.inspect: missing fingerprint", self.errors)
        prepare.assert_not_called()
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_eof_at_confirmation_leaves_all_targets_untouched(self):
        self.answers(actions=GENERATIVE)
        errors = io.StringIO()
        with (
            patch("builtins.input", side_effect=EOFError),
            patch.object(session.Session, "prepare") as prepare,
            redirect_stdout(io.StringIO()),
            redirect_stderr(errors),
        ):
            result = cli.main(["--home", str(self.home.root), "apply", "alice/primary"])

        self.assertEqual(result, 1)
        self.assertIn("nothing was applied", errors.getvalue())
        prepare.assert_not_called()
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_missing_home_has_a_diagnostic_before_dispatch(self):
        missing = self.home.root / "absent"
        errors = io.StringIO()
        with redirect_stderr(errors):
            result = cli.main(["--home", str(missing), "apply", "alice/primary"])
        self.assertEqual(result, 1)
        self.assertIn(f"cryptid home does not exist: {missing}", errors.getvalue())
        self.assertEqual(self.calls(), [])

    def test_partial_apply_refreshes_the_runbook_before_propagating_failure(self):
        self.answers(actions=DERIVED)
        with patch.dict(os.environ, {"FAKE_FAIL_TARGET": "apply:alice/laptop"}):
            code, _ = self.invoke("apply", "alice/primary", "alice/laptop")
        self.assertEqual(code, 1)
        self.assertEqual([call["verb"] for call in self.calls()].count("recover"), 2)
        self.assertIn("completed: alice/primary", self.errors)
        self.assertIn("uncertain: alice/laptop", self.errors)
        self.assertIn("not attempted: (none)", self.errors)
        self.assertIn("do not restart the whole schema", self.errors)

    def test_first_target_failure_is_uncertain_even_if_recovery_refresh_fails(self):
        self.answers(actions=DERIVED)
        with (
            patch.dict(os.environ, {"FAKE_FAIL_TARGET": "apply:alice/primary"}),
            patch.object(
                cli, "refresh", side_effect=RuntimeError("secondary refresh failure")
            ),
        ):
            code, _ = self.invoke("apply", "alice/primary", "alice/laptop")
        self.assertEqual(code, 1)
        self.assertIn("completed: (none)", self.errors)
        self.assertIn("uncertain: alice/primary", self.errors)
        self.assertIn("not attempted: alice/laptop", self.errors)
        self.assertIn("secondary refresh failure", self.errors)
        self.assertIn("cryptid-plugin-fake apply alice/primary", self.errors)

    def test_fido_context_identifies_the_pin_domain_before_interaction(self):
        from cryptid.plugin_ssh.verbs import describe

        target = Target(
            "alice/login/token",
            "landings",
            "ssh",
            {"device": "token", "serial": "12345678", "recipe": "generate-on-card"},
        )
        output = io.StringIO()
        with (
            patch.object(plugins, "described", return_value=describe({})),
            redirect_stderr(output),
        ):
            cli.announce("apply", target, self.home)
        for expected in (
            target.name,
            "12345678",
            "FIDO PIN, not the PIV PIN",
            "wrong PIN spends retries",
            "separate signing proof",
        ):
            self.assertIn(expected, output.getvalue())

    def test_generative_work_is_not_applied_without_an_answer(self):
        self.answers(actions=GENERATIVE)

        code, _ = self.invoke("apply", "alice/primary", answer="n")

        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_apply_prints_an_identitys_scope_before_planning_it(self):
        self.answers(actions=DERIVED)

        code, printed = self.invoke("apply", "alice")
        lines = printed.splitlines()

        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "alice -> alice/primary, alice/laptop")
        # Printed before `plan`'s own report, which is what "up front" means here.
        self.assertTrue(any("regenerate recipients.txt" in line for line in lines[1:]))

    def test_an_unsatisfiable_requirement_fails_before_anything_is_applied(self):
        # A kind core has no way to check at all. `pin` used to stand here and no longer
        # can: core satisfies it now, so it would test the opposite of what it says.
        # `card-present` no longer can either — it is satisfiable in general, but MANIFEST
        # declares no `devices` block, so this device name resolves to nothing and still
        # refuses, on that ground rather than an unknown-kind ground.
        self.answers(requires=[{"card-present": "yubikey"}], actions=DERIVED)

        code, _ = self.invoke("apply", "alice/primary")

        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_a_name_the_schema_does_not_declare_never_reaches_a_plugin(self):
        self.answers()

        code, _ = self.invoke("plan", "alice/primry")

        self.assertEqual(code, 1)
        self.assertEqual(self.calls(), [])

    def test_the_vault_verbs_are_the_backend_the_schema_names(self):
        # Only the backend knows whether private/ is actually mounted.
        self.vault.is_open = False
        self.home.private.mkdir()
        code, printed = self.invoke("vault", "status")

        self.assertEqual(code, 0)
        self.assertIn("fake: closed", printed)

    def test_plan_prints_the_commands_only_when_asked(self):
        self.answers(
            actions=[
                {
                    "kind": "generative",
                    "summary": "mint a new key",
                    "commands": [{"argv": ["true", "--mint"], "summary": "mint it"}],
                }
            ]
        )

        _, quiet = self.invoke("plan", "alice/primary")
        _, loud = self.invoke("plan", "--print-commands", "alice/primary")

        self.assertNotIn("true --mint", quiet)
        self.assertIn("true --mint", loud)

    def test_explain_prints_the_rule_and_the_commands_it_would_run(self):
        self.answers(
            operations=["apply"],
            steps=[
                {
                    "title": "Mint key",
                    "body": "mint a new key",
                    "commands": [{"argv": ["true", "--mint"]}],
                }
            ],
        )

        code, printed = self.invoke("explain", "alice/primary", "apply")

        self.assertEqual(code, 0)
        self.assertIn("mint a new key", printed)
        self.assertIn("true --mint", printed)

    def test_explain_calls_no_verb_that_could_mutate(self):
        self.answers(
            operations=["apply"],
            steps=[{"title": "Mint key", "body": "mint a new key", "commands": []}],
        )

        self.invoke("explain", "alice/primary", "apply")

        self.assertEqual(
            sorted({call["verb"] for call in self.calls()}), ["describe", "recipe"]
        )

    def test_an_operation_the_plugin_does_not_have_is_refused_rather_than_guessed(self):
        self.answers(operations=["apply"])

        code, printed = self.invoke("explain", "alice/primary", "rotate")

        self.assertEqual(code, 1)
        self.assertNotIn("rotate", printed)

    def test_applying_rewrites_the_runbook(self):
        self.answers(
            actions=DERIVED,
            steps=[
                {
                    "title": "alice/primary: use it",
                    "body": "with an ordinary tool",
                    "commands": [{"argv": ["pretend", "sign"]}],
                }
            ],
        )

        code, _ = self.invoke("apply", "alice/primary")
        written = self.home.recovery.read_text()

        self.assertEqual(code, 0)
        self.assertIn("pretend open", written)
        self.assertIn("alice/primary: use it", written)
        self.assertIn("pretend sign", written)

    def test_the_runbook_covers_every_declared_name_not_only_the_named_ones(self):
        self.answers(actions=DERIVED, steps=[{"title": "a step"}])

        self.invoke("apply", "alice/primary")

        recovered = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "recover"
        ]

        self.assertEqual(sorted(recovered), ["alice/laptop", "alice/primary"])

    def test_a_runbook_that_cannot_be_written_does_not_fail_the_apply(self):
        self.answers(actions=DERIVED, fail="recover")

        code, _ = self.invoke("apply", "alice/primary")

        self.assertEqual(code, 0)
        self.assertFalse(self.home.recovery.exists())

    def test_close_uses_new_vault_generation_and_open_vault_recovery_steps(self):
        self.vault = PublishingContainer(self.home, is_open=True)
        self.home.private.mkdir()
        observed = []

        def recover(target, manifest, home):
            observed.append(home.vault_is_open)
            return [Step(title=f"{target.name}: private artifact is available")]

        with (
            patch.object(vault, "validate_lineage"),
            patch.object(plugins, "steps", side_effect=recover),
        ):
            code, _ = self.invoke("vault", "close")

        written = self.home.recovery.read_text()
        self.assertEqual(code, 0)
        self.assertEqual(observed, [True, True])
        self.assertIn("/vault/new/vault.fake", written)
        self.assertNotIn("/vault/old/vault.fake", written)
        self.assertIn("alice/primary: private artifact is available", written)
        self.assertFalse(self.home.vault_is_open)

    def test_close_updates_container_path_when_artifact_recovery_fails(self):
        self.vault = PublishingContainer(self.home, is_open=True)
        self.home.private.mkdir()
        recovery.write(Manifest(MANIFEST), self.home, self.vault, [Step("Known key")])

        with (
            patch.object(vault, "validate_lineage"),
            patch.object(
                plugins, "steps", side_effect=plugins.PluginError("unavailable")
            ),
        ):
            code, _ = self.invoke("vault", "close")

        self.assertEqual(code, 0)
        self.assertIn("could not be refreshed", self.errors)
        written = self.home.recovery.read_text()
        self.assertIn("/vault/new/vault.fake", written)
        self.assertNotIn("/vault/old/vault.fake", written)
        self.assertIn("Known key", written)

    def test_rekey_updates_the_container_path_without_losing_secret_instructions(self):
        self.vault = PublishingContainer(self.home)
        recovery.write(Manifest(MANIFEST), self.home, self.vault, [Step("Known key")])

        with (
            patch.dict(os.environ, {vault.PASSPHRASE_ENV: "old"}),
            patch.object(cli.getpass, "getpass", side_effect=["new", "new"]),
        ):
            code, _ = self.invoke("vault", "rekey")

        self.assertEqual(code, 0)
        written = self.home.recovery.read_text()
        self.assertIn("/vault/new/vault.fake", written)
        self.assertNotIn("/vault/old/vault.fake", written)
        self.assertIn("Known key", written)

    def test_failed_close_keeps_the_existing_runbook(self):
        class FailedContainer(Container):
            def close(self):
                raise VaultError("seal failed")

        self.vault = FailedContainer(self.home, is_open=True)
        self.home.private.mkdir()
        self.home.recovery.write_text("previous recovery instructions\n")

        with patch.object(vault, "validate_lineage"):
            code, _ = self.invoke("vault", "close")

        self.assertEqual(code, 1)
        self.assertEqual(
            self.home.recovery.read_text(), "previous recovery instructions\n"
        )


class Prove(Plugged):
    def test_proof_refuses_a_competing_mutation_before_calling_plugins(self):
        self.answers(proof="proved", reason="ok")
        with self.home.mutate():
            code, _ = self.invoke("proof", "alice/one")
        self.assertEqual(code, 1)
        self.assertEqual(self.calls(), [])

    def test_completed_result_survives_a_later_proof_failure(self):
        self.answers(proof="proved", reason="ok")
        first = Manifest(MANIFEST_WITH_GROUP).resolve("alice/one")
        output = io.StringIO()
        with (
            patch.object(
                plugins,
                "prove",
                side_effect=[
                    plugins.Proof(first, "proved", "completed"),
                    plugins.PluginError("later failure"),
                ],
            ),
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            code = cli.main(["--home", str(self.home.root), "proof", "alice/pair"])
        self.assertEqual(code, 1)
        self.assertIn("completed", output.getvalue())
        self.assertIn("functional proof interrupted: 1 proved", output.getvalue())
        self.assertIn("uncertain:", output.getvalue())

    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST_WITH_GROUP)),
            ("open_vault", lambda _home, _manifest=None: self.vault),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *argv):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            code = cli.main(["--home", str(self.home.root), *argv])

        return code, output.getvalue()

    def test_a_member_is_proved_before_the_group_that_names_it(self):
        self.answers(proof="proved", reason="ok")

        self.invoke("proof", "alice/pair")

        proved = [call["verb"] for call in self.calls() if call["verb"] == "proof"]
        targets = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "proof"
        ]

        self.assertEqual(proved, ["proof", "proof", "proof"])
        self.assertEqual(targets, ["alice/one", "alice/two", "alice/pair"])

    def test_no_target_proves_the_whole_schema(self):
        """`proof` touches nothing, so 'everything declared' has no destructive reading."""
        self.answers(proof="proved", reason="ok")

        code, _ = self.invoke("proof")

        targets = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "proof"
        ]

        self.assertEqual(code, 0)
        self.assertEqual(targets, ["alice/one", "alice/two", "alice/pair"])

    def test_plans_every_walked_target_before_proving_any(self):
        self.answers(proof="proved", reason="ok")

        self.invoke("proof", "alice/pair")

        called = [call["verb"] for call in self.calls()]

        self.assertEqual(called[0], "describe")
        self.assertEqual(called[1:4], ["proof-plan", "proof-plan", "proof-plan"])
        self.assertEqual(called[4:], ["proof", "proof", "proof"])

    def test_proof_does_not_use_apply_requirements(self):
        self.answers(
            proof="not-applicable",
            reason="no non-destructive PIN check",
            requires=[{"new-pin": "yubikey-primary.openpgp.admin"}],
        )

        code, _ = self.invoke("proof", "alice/one")

        self.assertEqual(code, 0)
        self.assertEqual(
            [call["verb"] for call in self.calls()], ["describe", "proof-plan", "proof"]
        )

    def test_missing_current_pin_refuses_without_running_its_producer(self):
        self.answers(proof="proved", reason="ok", requires=[{"pin": "token.piv.pin"}])
        with (
            patch.object(
                session.Session,
                "producer",
                return_value=(
                    {
                        "type": "fake",
                        "applet": "piv",
                        "device": "token",
                        "pins": {"pin": {"command": ["false"]}},
                    },
                    "pin",
                ),
            ),
            patch.object(session.Session, "stored", return_value=None),
            patch.object(
                session.Session, "run", side_effect=AssertionError("producer ran")
            ),
        ):
            code, _ = self.invoke("proof", "alice/one")

        self.assertEqual(code, 1)
        self.assertEqual(
            [call["verb"] for call in self.calls()], ["describe", "proof-plan"]
        )

    def test_stored_current_pin_is_delivered_to_proof(self):
        self.answers(proof="proved", reason="ok", requires=[{"pin": "token.piv.pin"}])
        with (
            patch.object(
                session.Session,
                "producer",
                return_value=(
                    {
                        "type": "fake",
                        "applet": "piv",
                        "device": "token",
                        "pins": {"pin": {"command": ["false"]}},
                    },
                    "pin",
                ),
            ),
            patch.object(session.Session, "stored", return_value="123456"),
            patch.object(
                session.Session, "run", side_effect=AssertionError("producer ran")
            ),
        ):
            code, _ = self.invoke("proof", "alice/one")

        self.assertEqual(code, 0)
        self.assertEqual(self.calls()[-1]["secrets"], {"pin:token.piv.pin": "123456"})

    def test_not_applicable_does_not_fail_the_invocation(self):
        self.answers(proof="not-applicable", reason="nothing to prove")

        code, printed = self.invoke("proof", "alice/one")

        self.assertEqual(code, 0)
        self.assertIn("not-applicable", printed)

    def test_a_failed_proof_is_a_nonzero_exit(self):
        self.answers(proof="failed", reason="the round trip did not come back")

        code, printed = self.invoke("proof", "alice/one")

        self.assertEqual(code, 1)
        self.assertIn("failed", printed)

    def test_no_yes_flag_exists_because_nothing_here_mutates(self):
        with self.assertRaises(SystemExit):
            self.invoke("proof", "--yes", "alice/one")

    def test_a_vault_that_cannot_be_opened_refuses_the_proof(self):
        # `getpass.getpass` is `Session.prompt`'s bound default, so it cannot be patched
        # after the fact; standing in for the whole session, prompt included, is what a
        # test that never touches a real tty is left with.
        self.vault.is_open = False

        def refuse(passphrase):
            raise VaultError("wrong passphrase")

        self.vault.open = refuse
        self.answers(proof="proved", reason="ok", requires=["vault-unlocked"])

        real_session = session.Session

        def prompted(home, vault, manifest, **rest):
            return real_session(home, vault, manifest, prompt=lambda _: "hunter2")

        with patch("cryptid.session.Session", prompted):
            code, printed = self.invoke("proof", "alice/one")

        self.assertEqual(code, 1)
        self.assertNotIn("proof", [call["verb"] for call in self.calls()])


class Cascade(Plugged):
    """`plan`/`apply` widen to the downstream closure a bare member feeds."""

    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST_WITH_GROUP)),
            ("open_vault", lambda _home, _manifest=None: self.vault),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *argv, answer="y"):
        output = io.StringIO()
        with patch("builtins.input", lambda _: answer):
            with redirect_stdout(output), redirect_stderr(io.StringIO()):
                code = cli.main(["--home", str(self.home.root), *argv])

        return code, output.getvalue()

    def test_naming_a_bare_member_cascades_the_group_into_plan(self):
        self.answers(actions=DERIVED)

        code, printed = self.invoke("plan", "alice/one")

        self.assertEqual(code, 0)
        targets = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "plan"
        ]
        self.assertEqual(targets, ["alice/one", "alice/pair"])
        self.assertIn("cascade -> alice/pair", printed)

    def test_side_qualified_member_is_promised_to_the_cascaded_group(self):
        self.answers(actions=DERIVED)
        schema = copy.deepcopy(MANIFEST_WITH_GROUP)
        schema["groups"]["alice/pair"]["members"] = [
            {"name": "alice/one.public"},
            {"name": "alice/two.public"},
        ]

        with patch("cryptid.cli.Manifest.read", lambda _: Manifest(schema)):
            code, _ = self.invoke("plan", "alice/one")

        self.assertEqual(code, 0)
        plans = [call for call in self.calls() if call["verb"] == "plan"]
        self.assertEqual(
            [call["request"]["target"]["name"] for call in plans],
            ["alice/one", "alice/pair"],
        )
        self.assertIn("alice/one.public", plans[-1]["request"]["promised"])

    def test_naming_a_bare_member_cascades_the_group_into_apply(self):
        self.answers(actions=DERIVED)

        code, _ = self.invoke("apply", "alice/one")

        self.assertEqual(code, 0)
        # `recover` follows `apply`, for the runbook (`refresh`), which is not this test's
        # concern — it only pins that both apply-adjacent verbs see the cascaded group.
        called = [
            (call["verb"], call["request"]["target"]["name"])
            for call in self.calls()
            if call["verb"] in ("plan", "apply")
        ]
        self.assertEqual(
            called,
            [
                ("plan", "alice/one"),
                ("plan", "alice/pair"),
                ("apply", "alice/one"),
                ("apply", "alice/pair"),
            ],
        )

    def test_naming_the_group_directly_does_not_double_add_it(self):
        self.answers(actions=DERIVED)

        code, printed = self.invoke("plan", "alice/pair")

        self.assertEqual(code, 0)
        targets = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "plan"
        ]
        self.assertEqual(targets, ["alice/pair"])
        self.assertNotIn("cascade ->", printed)

    def test_the_cascade_line_prints_before_the_plan_report(self):
        self.answers(actions=DERIVED)

        _, printed = self.invoke("plan", "alice/one")

        self.assertEqual(printed.splitlines()[0], "cascade -> alice/pair")

    def test_no_cascade_suppresses_downstream_targets_in_both_plan_and_apply(self):
        self.answers(actions=DERIVED)

        plan_code, plan_out = self.invoke("plan", "--no-cascade", "alice/one")
        plan_targets = [
            call["request"]["target"]["name"]
            for call in self.calls()
            if call["verb"] == "plan"
        ]
        self.assertEqual(plan_code, 0)
        self.assertEqual(plan_targets, ["alice/one"])
        self.assertNotIn("cascade ->", plan_out)

        self.answers(actions=DERIVED)
        before_apply = len(self.calls())
        apply_code, apply_out = self.invoke("apply", "--no-cascade", "alice/one")
        apply_calls = [
            (call["verb"], call["request"]["target"]["name"])
            for call in self.calls()[before_apply:]
            if call["verb"] in ("plan", "apply")
        ]
        self.assertEqual(apply_code, 0)
        self.assertEqual(apply_calls, [("plan", "alice/one"), ("apply", "alice/one")])
        self.assertNotIn("cascade ->", apply_out)

    def test_cascade_includes_derived_outputs_but_never_generative_or_unrelated_ones(
        self,
    ):
        schema = copy.deepcopy(MANIFEST_WITH_GROUP)
        schema["credentials"]["bob/unrelated"] = {
            "identity": "bob",
            "type": "fake",
            "purpose": "encryption",
        }
        schema["outputs"] = {
            "alice/derived-out": {
                "plugin": "fake",
                "type": "fake",
                "class": "public",
                "derived": True,
                "inputs": ["alice/one"],
            },
            "alice/certify-out": {
                "plugin": "fake",
                "type": "fake",
                "class": "public",
                "derived": False,
                "inputs": ["alice/one"],
            },
            "bob/other-derived": {
                "plugin": "fake",
                "type": "fake",
                "class": "public",
                "derived": True,
                "inputs": ["bob/unrelated"],
            },
        }

        with patch("cryptid.cli.Manifest.read", lambda _: Manifest(schema)):
            self.answers(actions=DERIVED)
            plan_code, _ = self.invoke("plan", "--cascade", "alice/one")
            plan_targets = [
                call["request"]["target"]["name"]
                for call in self.calls()
                if call["verb"] == "plan"
            ]

            self.answers(actions=DERIVED)
            before_apply = len(self.calls())
            apply_code, _ = self.invoke("apply", "--cascade", "alice/one")
            apply_targets = [
                call["request"]["target"]["name"]
                for call in self.calls()[before_apply:]
                if call["verb"] == "apply"
            ]

        self.assertEqual(plan_code, 0)
        self.assertEqual(apply_code, 0)
        self.assertEqual(plan_targets, apply_targets)
        self.assertEqual(
            set(plan_targets), {"alice/one", "alice/pair", "alice/derived-out"}
        )
        self.assertNotIn("alice/certify-out", plan_targets)
        self.assertNotIn("bob/other-derived", plan_targets)
        self.assertNotIn("bob/unrelated", plan_targets)


class Destruction(Plugged):
    """A destructive step is marked, and named with what it endangers."""

    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST_WITH_DEVICE)),
            ("open_vault", lambda _home, _manifest=None: self.vault),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

        # `describe` is cached per plugin type for the life of the process, and each test
        # tells the fake a different applet to land on.
        plugins.described.cache_clear()
        self.addCleanup(plugins.described.cache_clear)

    def invoke(self, *argv, answer="y"):
        output = io.StringIO()
        self.prompts: list[str] = []

        def prompt(text):
            self.prompts.append(text)
            return answer

        with patch("builtins.input", prompt):
            with redirect_stdout(output), redirect_stderr(io.StringIO()):
                code = cli.main(["--home", str(self.home.root), *argv])

        return code, output.getvalue()

    def test_a_destructive_step_is_marked_apart_from_a_merely_generative_one(self):
        self.answers(actions=DESTRUCTIVE, applet="openpgp")

        code, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertEqual(code, 0)
        self.assertIn("MUTATE yubikey-primary.openpgp:", printed)

    def test_a_reset_names_the_credentials_it_endangers(self):
        self.answers(actions=DESTRUCTIVE, applet="openpgp")

        _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertIn("endangers alice/token", printed)

    def test_a_reset_names_the_slot_a_landing_declares(self):
        # `age`'s PIV landings declare `config.slot`; the fake here stands in for one --
        # the annotation carries it because a PIV reset endangering a named slot is a
        # more specific fact than the credential name alone (endangered.py's docstring).
        manifest = copy.deepcopy(MANIFEST_WITH_DEVICE)
        manifest["landings"]["alice/token/yubikey-primary"]["config"]["slot"] = "82"
        with patch("cryptid.cli.Manifest.read", lambda _: Manifest(manifest)):
            self.answers(actions=DESTRUCTIVE, applet="openpgp")

            _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertIn("endangers alice/token (slot 82)", printed)

    def test_a_credential_on_another_applet_is_not_endangered(self):
        # The reset is applet-scoped, so a credential landing on PIV survives an OpenPGP
        # wipe and saying otherwise is the false alarm applet-scoping exists to prevent.
        self.answers(actions=DESTRUCTIVE, applet="piv")

        _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertIn("MUTATE yubikey-primary.openpgp:", printed)
        self.assertNotIn("endangers", printed)

    def test_a_merely_generative_step_endangers_nothing_and_is_marked_once(self):
        self.answers(actions=GENERATIVE, applet="openpgp")

        _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertIn("CREATE yubikey-primary.openpgp:", printed)
        self.assertNotIn("MUTATE", printed)
        self.assertNotIn("endangers", printed)

    def test_the_confirmation_names_what_it_destroys(self):
        self.answers(actions=DESTRUCTIVE, applet="openpgp")

        self.invoke("apply", "yubikey-primary.openpgp")

        self.assertIn("this destroys alice/token", self.prompts[0])

    def test_missing_producers_refuse_before_destructive_consent(self):
        manifest = copy.deepcopy(MANIFEST_WITH_DEVICE)
        manifest["deviceSecrets"]["yubikey-primary.openpgp"]["pins"] = {
            "admin": {"command": ["cryptid-missing-producer"], "prompt": False}
        }
        self.answers(
            actions=DESTRUCTIVE,
            applet="openpgp",
            requires=[{"new-pin": "yubikey-primary.openpgp.admin"}],
        )
        self.home.private.mkdir()
        with (
            patch("cryptid.cli.Manifest.read", lambda _: Manifest(manifest)),
            patch.object(vault, "validate_lineage"),
        ):
            code, _ = self.invoke("apply", "yubikey-primary.openpgp")
        self.assertEqual(code, 1)
        self.assertEqual(self.prompts, [])
        self.assertEqual([call["verb"] for call in self.calls()], ["describe", "plan"])

    def test_the_confirmation_names_the_actual_generative_operation(self):
        self.answers(actions=GENERATIVE, applet="openpgp")

        self.invoke("apply", "yubikey-primary.openpgp")

        self.assertIn("mint a new key", self.prompts[0])
        self.assertNotIn("wipes an applet", self.prompts[0])
        self.assertNotIn("cannot be recovered", self.prompts[0])
        self.assertNotIn("destroys", self.prompts[0])

    def test_planning_with_the_vault_shut_says_so_once(self):
        self.answers(actions=GENERATIVE, applet="openpgp")

        _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertEqual(printed.count("planned with the vault closed"), 1)

    def test_an_open_vault_prints_no_such_note(self):
        self.home.private.mkdir(exist_ok=True)
        self.answers(actions=GENERATIVE, applet="openpgp")

        _, printed = self.invoke("plan", "yubikey-primary.openpgp")

        self.assertNotIn("planned with the vault closed", printed)

    def test_session_refuses_new_pin_when_producers_are_disabled(self):
        interaction = session.Session(
            self.home,
            self.vault,
            Manifest(
                {
                    "deviceSecrets": {
                        "yk.piv": {
                            "device": "yk",
                            "applet": "piv",
                            "pins": {"pin": {"command": ["echo", "123456"]}},
                        }
                    }
                }
            ),
            interactive=False,
            allow_producers=False,
        )
        with self.assertRaisesRegex(session.Refused, "disabled"):
            interaction.resolve(
                session.Budget.of(
                    [answer("yk.piv", [{"new-pin": "yk.piv.pin"}])]
                ).requirements
            )

    def test_vault_init_creates_missing_home_and_announces_it(self):
        missing = Home(self.root / "brand-new-home")
        self.assertFalse(missing.root.exists())
        stderr = io.StringIO()
        stdout = io.StringIO()
        with (
            patch.object(
                cli.Manifest,
                "read",
                return_value=Manifest({"vault": {"provider": "fake"}}),
            ),
            patch.object(cli, "open_vault", lambda _home, _manifest=None: self.vault),
            patch.dict(os.environ, {vault.PASSPHRASE_ENV: "hunter2"}),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = cli.main(["--home", str(missing.root), "vault", "init"])
        self.assertEqual(code, 0)
        self.assertTrue(missing.root.is_dir())
        self.assertEqual(missing.root.stat().st_mode & 0o777, 0o700)
        self.assertIn("created cryptid home", stderr.getvalue())


class TerminalOutput(Plugged):
    """Default concise output, `-v`/`--verbose`, TTY vs redirected formatting, and safety."""

    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)
        self.prompts: list[str] = []
        self.errors = ""

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST_WITH_DEVICE)),
            ("open_vault", lambda _home, _manifest=None: self.vault),
            ("selftest.require_pass", lambda: None),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *argv, answer="y", tty=False):
        self.prompts = []

        def fake_input(prompt):
            self.prompts.append(prompt)
            return answer

        output = io.StringIO()
        stderr = io.StringIO()
        output.isatty = lambda: tty  # type: ignore[method-assign]
        with (
            patch("builtins.input", fake_input),
            redirect_stdout(output),
            redirect_stderr(stderr),
        ):
            code = cli.main(["--home", str(self.home.root), *argv])
        self.errors = stderr.getvalue()
        return code, output.getvalue()

    def test_verify_omits_ok_lines_by_default_but_keeps_warnings_problems_and_info(
        self,
    ):
        from cryptid import verify as verify_mod

        findings = [
            verify_mod.Finding(
                verify_mod.Level.OK, "alice/a", "exists, as declared", "exists"
            ),
            verify_mod.Finding(
                verify_mod.Level.INFO,
                "alice/b",
                "vault closed",
                "vault-closed-secret-unread",
            ),
            verify_mod.Finding(
                verify_mod.Level.WARNING,
                "alice/c",
                "unable to look at token",
                "unable-to-look",
            ),
            verify_mod.Finding(
                verify_mod.Level.PROBLEM,
                "alice/d",
                "corrupt artifact",
                "corrupt",
            ),
        ]
        with patch.object(verify_mod, "run", return_value=findings):
            code, default_out = self.invoke("verify")
            v_code, verbose_out = self.invoke("verify", "-v")
            root_v_code, root_verbose_out = self.invoke("-v", "verify")

        self.assertEqual(code, 1)
        self.assertEqual(v_code, 1)
        self.assertEqual(root_v_code, 1)
        # Default hides routine `ok`, keeps info/warning/problem, and separates summary.
        self.assertNotIn("exists, as declared", default_out)
        self.assertIn("vault closed", default_out)
        self.assertIn("unable to look at token", default_out)
        self.assertIn("corrupt artifact", default_out)
        self.assertIn(
            "\n\nobservation: 1 problems, 1 warnings, 1 ok (use -v for ok lines)",
            default_out,
        )
        # Verbose restores `ok` lines regardless of flag position.
        self.assertIn("exists, as declared", verbose_out)
        self.assertEqual(verbose_out, root_verbose_out)

    def test_whole_schema_proof_omits_routine_lines_by_default_but_always_shows_failures(
        self,
    ):
        self.answers(proof="proved", reason="round trip ok")
        code, default_out = self.invoke("proof")
        self.assertEqual(code, 0)
        self.assertNotIn("proved        ", default_out)
        self.assertNotIn("starting (local files)", self.errors)
        self.assertIn("use -v for per-target details", default_out)

        v_code, verbose_out = self.invoke("proof", "--verbose")
        self.assertEqual(v_code, 0)
        self.assertIn("proved        ", verbose_out)
        self.assertIn("starting (local files)", self.errors)

        self.answers(proof="failed", reason="bad signature")
        f_code, failed_out = self.invoke("proof")
        self.assertEqual(f_code, 1)
        self.assertIn("failed", failed_out)
        self.assertIn("bad signature", failed_out)

    def test_interactive_apply_deduplicates_plan_and_separates_confirmation_by_tty(
        self,
    ):
        self.answers(actions=DESTRUCTIVE, applet="openpgp")
        code, default_out = self.invoke(
            "apply", "yubikey-primary.openpgp", answer="n", tty=False
        )
        self.assertEqual(code, 1)
        # Default omits repeating the MUTATE line before confirmation, while keeping
        # the full destructive mark, summary, and endangered credentials in the prompt.
        self.assertNotIn("MUTATE yubikey-primary.openpgp:", default_out)
        self.assertIn("requires ", default_out)
        self.assertEqual(len(self.prompts), 1)
        self.assertTrue(self.prompts[0].startswith("\nconfirm these operations:"))
        self.assertNotIn("--- confirm ---", self.prompts[0])
        self.assertIn("MUTATE yubikey-primary.openpgp:", self.prompts[0])
        self.assertIn("this destroys alice/token", self.prompts[0])

        # Interactive TTY adds the visual confirmation fence.
        self.invoke("apply", "yubikey-primary.openpgp", answer="n", tty=True)
        self.assertTrue(self.prompts[0].startswith("\n--- confirm ---\n"))

        # Verbose mode prints the full plan report before confirmation too.
        _, verbose_out = self.invoke(
            "apply", "-v", "yubikey-primary.openpgp", answer="n"
        )
        self.assertIn("MUTATE yubikey-primary.openpgp:", verbose_out)

    def test_apply_hides_routine_local_noise_by_default_but_never_hides_destructive_or_stop(
        self,
    ):
        self.answers(actions=DERIVED)
        code, default_out = self.invoke(
            "apply", "--yes", "alice/token", "yubikey-primary.openpgp"
        )
        self.assertEqual(code, 0)
        self.assertNotIn("starting (local files)", self.errors)
        self.assertIn("routine action(s) omitted; use -v for details", default_out)

        _, verbose_out = self.invoke(
            "apply", "--yes", "-v", "alice/token", "yubikey-primary.openpgp"
        )
        self.assertIn("starting (local files)", self.errors)
        self.assertNotIn("routine action(s) omitted", verbose_out)

        # Destructive completions and STOP summaries are never hidden in default mode.
        self.answers(actions=DESTRUCTIVE, applet="openpgp")
        _, destructive_out = self.invoke("apply", "--yes", "yubikey-primary.openpgp")
        self.assertIn("yubikey-primary.openpgp:", destructive_out)

        stop_err = io.StringIO()
        with redirect_stderr(stop_err):
            cli.stopped(["a"], "b", ["c"])
        self.assertTrue(stop_err.getvalue().startswith("\nSTOP: apply interrupted"))
        self.assertIn("uncertain: b", stop_err.getvalue())

    def test_session_separates_interactive_pin_prompts_with_blank_line(self):
        prompts: list[str] = []
        stderr = io.StringIO()
        interaction = session.Session(
            self.home,
            self.vault,
            Manifest(MANIFEST_WITH_DEVICE),
            prompt=lambda text: (prompts.append(text), "123456")[1],
            interactive=True,
        )
        with redirect_stderr(stderr):
            interaction.resolve([plugins.Requirement("pin", "yubikey-primary.piv.pin")])
        self.assertEqual(stderr.getvalue(), "\n")
        self.assertEqual(len(prompts), 1)
        self.assertIn("current pin for yubikey-primary.piv.pin", prompts[0])

    def test_announce_resolves_device_serial_from_manifest(self):
        target = Target(
            "yubikey-primary.openpgp",
            "deviceSecrets",
            "yubikey",
            {"device": "yubikey-primary", "applet": "openpgp"},
        )
        manifest = Manifest(
            {
                **MANIFEST_WITH_DEVICE,
                "devices": {"yubikey-primary": {"serial": "12345678"}},
            }
        )
        output = io.StringIO()
        with redirect_stderr(output):
            cli.announce("apply", target, self.home, manifest)
        self.assertIn("serial 12345678", output.getvalue())

    def test_empty_cryptid_home_and_keyboard_interrupt_are_handled_cleanly(self):
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {"CRYPTID_HOME": ""}),
            redirect_stderr(stderr),
        ):
            code = cli.main(["selftest"])
        self.assertEqual(code, 1)
        self.assertIn("$CRYPTID_HOME is set but empty", stderr.getvalue())

        stderr = io.StringIO()
        with (
            patch.object(cli.selftest, "main", side_effect=KeyboardInterrupt),
            redirect_stderr(stderr),
        ):
            code = cli.main(["--home", str(self.home.root), "selftest"])
        self.assertEqual(code, 130)
        self.assertIn("interrupted", stderr.getvalue())

    def test_connect_yubikey_rejects_invalid_serial_even_if_device_hides_serial(self):
        from cryptid import cards

        fake_info = types.SimpleNamespace(serial=None)
        with patch(
            "ykman.device.list_all_devices", return_value=[(object(), fake_info)]
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid YubiKey serial"):
                cards.connect_yubikey("", RuntimeError)

    def test_openpgp_ident_skips_unreadable_unrelated_card(self):
        from cryptid import cards

        def fake_oct(*args):
            if "list" in args:
                return json.dumps({"idents": ["BAD:1", "GOOD:2"]})
            if "BAD:1" in args:
                raise RuntimeError("busy")
            return json.dumps(
                {"application_id": "D276 000124 01 0304 0006 12345678 0000"}
            )

        self.assertEqual(cards.openpgp_ident(fake_oct, "12345678"), "GOOD:2")


if __name__ == "__main__":
    unittest.main()
