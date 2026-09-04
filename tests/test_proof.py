"""The composition graph, walked in prove order.

`walk` only reorders and dedupes what `Manifest.resolve` already knows how to resolve, so
this needs no plugin and no real evaluator — a hand-built manifest exercises the ordering
directly.
"""

import unittest

from cryptid import proof
from cryptid.manifest import Manifest, SchemaError

MANIFEST = Manifest(
    {
        "schemaVersion": 1,
        "vault": {"provider": "fake"},
        "identities": {},
        "credentials": {
            "alice/one": {"type": "fake", "class": "secret"},
            "alice/two": {"type": "fake", "class": "secret"},
            "alice/three": {"type": "fake", "class": "secret"},
        },
        "groups": {
            "alice/pair": {
                "materializedBy": "fake",
                # `{"name": ...}` entries, matching the real schema evaluator's own
                # ingredient shape (ADR-0048) -- see test_dispatch.py's MANIFEST_WITH_GROUP.
                "members": [{"name": "alice/one"}, {"name": "alice/two"}],
            }
        },
        "outputs": {},
    }
)


class Walk(unittest.TestCase):
    def test_a_lone_credential_walks_to_itself(self):
        walked = proof.walk(["alice/one"], MANIFEST)

        self.assertEqual([target.name for target in walked], ["alice/one"])

    def test_a_group_walks_after_every_member_it_names(self):
        walked = proof.walk(["alice/pair"], MANIFEST)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair"],
        )

    def test_a_member_named_directly_is_not_proved_twice(self):
        walked = proof.walk(["alice/one", "alice/pair"], MANIFEST)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair"],
        )

    def test_two_groups_sharing_a_member_still_prove_it_once(self):
        schema = dict(MANIFEST.data)
        schema["groups"] = {
            **schema["groups"],
            "alice/other-pair": {
                "materializedBy": "fake",
                "members": [{"name": "alice/two"}, {"name": "alice/three"}],
            },
        }
        manifest = Manifest(schema)

        walked = proof.walk(["alice/pair", "alice/other-pair"], manifest)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair", "alice/three", "alice/other-pair"],
        )

    def test_an_undeclared_name_is_refused_rather_than_walked(self):
        with self.assertRaises(SchemaError):
            proof.walk(["alice/nonexistent"], MANIFEST)


if __name__ == "__main__":
    unittest.main()
