"""`ordering.by_applet`: a resolved target list, grouped by (device, applet) without
being reshuffled otherwise.
"""

from cryptid import endangered, manifest, ordering, plugins
from fakes import Plugged
from unittest.mock import patch


def target(name, kind="credentials", type="fake", **attributes):
    return manifest.Target(name=name, kind=kind, type=type, attributes=attributes)


class ByApplet(Plugged):
    def setUp(self):
        super().setUp()
        self.home = self.fake_home()
        self.manifest = manifest.Manifest({})
        plugins.described.cache_clear()
        self.addCleanup(plugins.described.cache_clear)

    def fake_home(self):
        from cryptid.home import Home

        home = Home(self.root / "home")
        home.create()
        return home

    def deviceSecret(self, name, device, applet):
        return target(name, kind="deviceSecrets", device=device, applet=applet)

    def landing(self, name, credential, device):
        return target(name, kind="landings", credential=credential, device=device)

    def test_targets_with_no_device_keep_their_original_order(self):
        one = target("alice/one")
        two = target("alice/two")

        self.assertEqual(
            ordering.by_applet((one, two), self.manifest, self.home), (one, two)
        )

    def test_a_deviceSecrets_target_is_keyed_by_its_own_attributes(self):
        secret = self.deviceSecret(
            "yubikey-primary.openpgp", "yubikey-primary", "openpgp"
        )

        self.assertEqual(
            ordering.key(secret, self.home), ("yubikey-primary", "openpgp")
        )

    def test_a_landing_resolves_its_applet_through_the_credentials_plugin(self):
        self.answers(applet="piv")
        landing = self.landing(
            "alice/card/yubikey-primary", "alice/card", "yubikey-primary"
        )

        self.assertEqual(ordering.key(landing, self.home), ("yubikey-primary", "piv"))

    def test_a_landing_whose_plugin_publishes_no_applet_has_no_key(self):
        self.answers()  # no FAKE_APPLET set
        landing = self.landing(
            "alice/card/yubikey-primary", "alice/card", "yubikey-primary"
        )

        self.assertIsNone(ordering.key(landing, self.home))

    def test_recipe_specific_applets_do_not_merge_ssh_piv_and_fido(self):
        from cryptid.plugin_ssh.verbs import describe

        piv = target(
            "alice/ca/token",
            kind="landings",
            type="ssh",
            device="token",
            recipe="copy-to-piv",
        )
        fido = target(
            "alice/login/token",
            kind="landings",
            type="ssh",
            device="token",
            recipe="generate-on-card",
        )
        provision = self.deviceSecret("token.piv", "token", "piv")
        with patch.object(plugins, "described", return_value=describe({})):
            self.assertEqual(ordering.key(piv, self.home), ("token", "piv"))
            self.assertEqual(ordering.key(fido, self.home), ("token", "fido2"))
            self.assertEqual(
                ordering.by_applet((piv, fido, provision), self.manifest, self.home),
                (piv, provision, fido),
            )
            declaration = manifest.Manifest(
                {
                    "landings": {
                        piv.name: {
                            **piv.attributes,
                            "type": "ssh",
                            "credential": "alice/ca",
                        },
                        fido.name: {
                            **fido.attributes,
                            "type": "ssh",
                            "credential": "alice/login",
                        },
                    }
                }
            )
            self.assertEqual(
                endangered.by(provision, declaration, self.home), ("alice/ca",)
            )

    def test_later_targets_on_the_same_applet_are_pulled_forward(self):
        self.answers(applet="piv")
        pgp_secret = self.deviceSecret(
            "yubikey-primary.openpgp", "yubikey-primary", "openpgp"
        )
        age_landing_one = self.landing(
            "alice/age-one/yubikey-primary", "alice/age-one", "yubikey-primary"
        )
        age_landing_two = self.landing(
            "alice/age-two/yubikey-primary", "alice/age-two", "yubikey-primary"
        )

        ordered = ordering.by_applet(
            (age_landing_one, pgp_secret, age_landing_two), self.manifest, self.home
        )

        self.assertEqual(ordered, (age_landing_one, age_landing_two, pgp_secret))

    def test_two_different_applets_on_the_same_device_are_not_merged(self):
        openpgp_secret = self.deviceSecret(
            "yubikey-primary.openpgp", "yubikey-primary", "openpgp"
        )
        piv_secret = self.deviceSecret("yubikey-primary.piv", "yubikey-primary", "piv")

        ordered = ordering.by_applet(
            (openpgp_secret, piv_secret), self.manifest, self.home
        )

        self.assertEqual(ordered, (openpgp_secret, piv_secret))

    def test_pulling_a_later_member_forward_never_reorders_distinct_keys(self):
        self.answers(applet="piv")
        landing_one = self.landing(
            "alice/age-one/yubikey-primary", "alice/age-one", "yubikey-primary"
        )
        landing_two = self.landing(
            "alice/age-two/yubikey-primary", "alice/age-two", "yubikey-primary"
        )
        unrelated = target("bob/laptop")

        ordered = ordering.by_applet(
            (landing_one, unrelated, landing_two), self.manifest, self.home
        )

        # `landing_two` is pulled forward beside `landing_one`, ahead of where it stood
        # -- `unrelated` is not itself a member of that group, so it is shifted later as
        # a consequence, but its position *relative to any other distinct key* (there is
        # only the one here) is never touched.
        self.assertEqual(ordered, (landing_one, landing_two, unrelated))

    def test_grouping_and_endangerment_include_aliases_of_the_same_token(self):
        self.answers(applet="piv")
        reset = self.deviceSecret("original.piv", "original", "piv")
        unrelated = self.deviceSecret("alias.openpgp", "alias", "openpgp")
        landing = self.landing("key/alias", "key", "alias")
        declaration = manifest.Manifest(
            {
                "devices": {
                    "original": {"serial": "00123"},
                    "alias": {"serial": "123"},
                },
                "landings": {
                    landing.name: {**landing.attributes, "type": landing.type}
                },
            }
        )

        self.assertEqual(
            ordering.by_applet((reset, unrelated, landing), declaration, self.home),
            (reset, landing, unrelated),
        )
        self.assertEqual(endangered.by(reset, declaration, self.home), ("key",))
        self.assertEqual(endangered.by(unrelated, declaration, self.home), ())

    def test_endangerment_includes_landings_with_unknown_applet_on_same_device(self):
        self.answers()
        reset = self.deviceSecret("token.piv", "token", "piv")
        landing = self.landing("key/token", "key", "token")
        declaration = manifest.Manifest(
            {
                "devices": {"token": {"serial": "12345678"}},
                "landings": {
                    landing.name: {**landing.attributes, "type": landing.type}
                },
            }
        )
        self.assertEqual(
            endangered.by(reset, declaration, self.home),
            ("key (applet unknown)",),
        )
