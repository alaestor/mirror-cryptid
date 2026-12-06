"""A plugin that does nothing but say what it was handed.

Core's side of the plugin contract is worth testing for real — a subprocess, a pipe, a
descriptor the child actually reads — and none of that needs a credential to exist. The
fake is driven by its environment so one executable can stand in for every answer a real
plugin might give.
"""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = """#!/usr/bin/env python3
import json, os, sys

verb = sys.argv[1]
request = json.load(sys.stdin)

# Read every delivered secret off its descriptor, which is the only place it exists.
secrets = {
    name: os.read(descriptor, 4096).decode()
    for name, descriptor in request.get("secrets", {}).items()
}

with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"verb": verb, "request": request, "secrets": secrets}) + "\\n")

if os.environ.get("FAKE_FAIL") == verb or os.environ.get("FAKE_FAIL_TARGET") == f"{verb}:{request['target']['name']}":
    print("the plugin refused", file=sys.stderr)
    raise SystemExit(1)

if os.environ.get("FAKE_GIBBERISH") == verb:
    print("not json")
    raise SystemExit(0)

if os.environ.get("FAKE_PROGRESS") and request.get("progress") is not None:
    os.write(request["progress"], b"public phase notice\\n")

requires = json.loads(os.environ.get("FAKE_REQUIRES", "[]"))
proof_requires = json.loads(os.environ.get("FAKE_PROOF_REQUIRES", "null"))
if proof_requires is None:
    proof_requires = [item for item in requires if not (isinstance(item, dict) and "new-pin" in item)]

# `describe`'s `requires` is a per-verb ceiling, shaped as a dict rather than
# the flat list every other verb's answer carries. Whatever this run is told to require,
# the fake declares as the ceiling for every verb, so core's precheck against it never
# trips over a fixture that never claimed otherwise.
VERBS = ("describe", "plan", "apply", "probe", "export", "recover", "proof-plan", "proof")
operations = json.loads(os.environ.get("FAKE_OPERATIONS", "[]"))
advertised_verbs = list(VERBS) + (["recipe"] if operations else [])

print(json.dumps({
    "contract": json.loads(os.environ.get("FAKE_CONTRACT", "2")),
    "verbs": advertised_verbs,
    "requires": (
        {verb: requires if verb != "proof-plan" else proof_requires for verb in VERBS} if verb == "describe" else
        proof_requires if verb == "proof-plan" else
        requires
    ),
    "applet": os.environ.get("FAKE_APPLET"),
    "actions": [] if verb == "proof-plan" else json.loads(os.environ.get("FAKE_ACTIONS", "[]")),
    "steps": json.loads(os.environ.get("FAKE_STEPS", "[]")),
    "operations": operations,
    "result": os.environ.get("FAKE_PROOF_RESULT"),
    "reason": os.environ.get("FAKE_PROOF_REASON", ""),
    "observed": json.loads(os.environ.get("FAKE_OBSERVED", "{}")),
    "facts": {"exists": json.loads(os.environ.get("FAKE_EXISTS", "true"))},
}))
"""


class Plugged(unittest.TestCase):
    """A temporary directory holding one fake plugin, on `$PATH` under a real name."""

    plugin_type = "fake"

    def setUp(self):
        # A fake-plugin test must not enumerate host readers through apply's selftest.
        self.tool_checks = self.enterContext(
            patch("cryptid.selftest.exercise", return_value=[])
        )
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        binaries = self.root / "bin"
        binaries.mkdir()
        executable = binaries / f"cryptid-plugin-{self.plugin_type}"
        # The interpreter by path, not by `env`: a build sandbox has no /usr/bin/env, and
        # the fake has to be a real executable for any of this to be worth testing.
        executable.write_text(f"#!{sys.executable}\n{SOURCE}")
        executable.chmod(executable.stat().st_mode | stat.S_IEXEC)

        self.log = self.root / "plugin.log"

        patcher = patch.dict(
            os.environ,
            {"PATH": f"{binaries}:{os.environ['PATH']}", "FAKE_LOG": str(self.log)},
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def answers(
        self,
        *,
        requires=None,
        actions=None,
        steps=None,
        operations=None,
        proof=None,
        reason="",
        fail=None,
        gibberish=None,
        applet=None,
        contract=None,
        exists=True,
        observed=None,
    ):
        """Tell the fake what to say next."""
        settings = {
            "FAKE_REQUIRES": json.dumps(requires or []),
            "FAKE_ACTIONS": json.dumps(actions or []),
            "FAKE_STEPS": json.dumps(steps or []),
            "FAKE_OPERATIONS": json.dumps(operations or []),
            "FAKE_EXISTS": json.dumps(exists),
            "FAKE_OBSERVED": json.dumps(observed or {}),
        }

        if contract is not None:
            settings["FAKE_CONTRACT"] = json.dumps(contract)

        if applet is not None:
            # `describe`'s landing applet: the half of the endangered-credentials join
            # that belongs to the credential plugin.
            settings["FAKE_APPLET"] = applet

        if proof is not None:
            settings["FAKE_PROOF_RESULT"] = proof
            settings["FAKE_PROOF_REASON"] = reason

        if fail:
            settings["FAKE_FAIL"] = fail
        if gibberish:
            settings["FAKE_GIBBERISH"] = gibberish

        patcher = patch.dict(os.environ, settings)
        patcher.start()
        self.addCleanup(patcher.stop)

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]
