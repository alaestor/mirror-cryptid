"""Tier one of ADR-0052: recording stand-ins for the pinned hardware tools -- `ykman`,
`oct`, and `age-plugin-yubikey` -- on `$PATH` under their own names, in the same spirit as
`tests/fakes.py`'s plugin double but pointed at a different boundary. They prove claims
about *cryptid*: that invocations are well-formed for the pinned CLI shape, that
provisioning is idempotent and correctly ordered, that a plugin refuses sensibly when a
token is absent or is the wrong serial, and that secret material never lands anywhere but
the descriptor or stdin it was handed on.

Each fake is a real executable -- a subprocess boundary, not a Python mock -- so the
plumbing in `plugin_yubikey/tool.py` (pipes, `pass_fds`, stdin framing) is exercised for
real. Behaviour is driven by a shared JSON state file rather than environment variables per
call, because the claims that matter here are about *sequences*: reset-then-set, and a
rotation's old-value check, both need one invocation to see what a previous invocation did.

Per [[docs/adr/0053-a-double-is-substituted-outside-cryptids-code]], nothing under `src/`
learns any of this exists -- substitution is composing `$PATH`, which is entirely this
module's job and never cryptid's.
"""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Each fake is its own small script rather than one dispatched-by-argv[0] script, because
# the three tools' CLI shapes have nothing in common and pretending otherwise would just
# move the real complexity into a dispatcher. All three share one convention: read/write
# `FAKE_STATE` as JSON, and append one record per invocation to `FAKE_LOG`.

_COMMON = """
import json, os, sys

def load_state():
    path = os.environ["FAKE_STATE"]
    if not os.path.exists(path):
        return {}
    with open(path) as handle:
        return json.load(handle)

def save_state(state):
    with open(os.environ["FAKE_STATE"], "w") as handle:
        json.dump(state, handle)

def log(record):
    record["tool"] = TOOL
    record["argv"] = sys.argv[1:]
    record["env"] = dict(os.environ)
    with open(os.environ["FAKE_LOG"], "a") as handle:
        handle.write(json.dumps(record) + "\\n")

def refuse(message, code=1):
    log({"stdin": "", "descriptors": {}, "outcome": "refused", "message": message})
    print(message, file=sys.stderr)
    raise SystemExit(code)
"""

_YKMAN_SOURCE = (
    """#!/usr/bin/env python3
TOOL = "ykman"
"""
    + _COMMON
    + """
argv = sys.argv[1:]
state = load_state()
devices = state.setdefault("ykman_devices", {})

stdin_text = ""
descriptors = {}

def device_for(serial):
    if serial not in devices:
        refuse(f"Failed to connect to device with serial: {serial}", code=2)
    return devices[serial]

serial = None
if "--device" in argv:
    serial = argv[argv.index("--device") + 1]

if argv[:1] == ["list"]:
    stdin_text = ""
    print("\\n".join(sorted(devices)))
    log({"stdin": "", "descriptors": {}, "outcome": "ok"})
    raise SystemExit(0)

if "piv" in argv and "reset" in argv and "access" not in argv:
    dev = device_for(serial)
    dev["piv"] = {
        "pin": "123456",
        "puk": "12345678",
        "management-key": "010203040506070801020304050607080102030405060708",
    }
    save_state(state)
    log({"stdin": "", "descriptors": {}, "outcome": "reset"})
    raise SystemExit(0)

if "fido" in argv and "reset" in argv:
    device_for(serial)
    log({"stdin": "", "descriptors": {}, "outcome": "reset"})
    raise SystemExit(0)

if "piv" in argv and "access" in argv and any(
    verb in argv for verb in ("change-pin", "change-puk", "change-management-key")
):
    dev = device_for(serial)
    role = (
        "pin" if "change-pin" in argv
        else "puk" if "change-puk" in argv
        else "management-key"
    )
    stdin_text = sys.stdin.read()
    lines = stdin_text.splitlines()
    if len(lines) != 2:
        refuse(f"expected old and new '{role}' on stdin, got {len(lines)} lines")
    old, new = lines
    if dev["piv"].get(role) != old:
        refuse(f"wrong current value for '{role}'")
    dev["piv"][role] = new
    save_state(state)
    log({"stdin": stdin_text, "descriptors": {}, "outcome": "set", "role": role})
    print(f"New {role} set.")
    raise SystemExit(0)

if "piv" in argv and "access" in argv and "set-retries" in argv:
    device_for(serial)
    log({"stdin": "", "descriptors": {}, "outcome": "set-retries"})
    raise SystemExit(0)

if "config" in argv and ("usb" in argv or "nfc" in argv):
    log({"stdin": "", "descriptors": {}, "outcome": "config"})
    raise SystemExit(0)

if "piv" in argv and "attest" in argv:
    device_for(serial)
    log({"stdin": "", "descriptors": {}, "outcome": "attest"})
    print("-----BEGIN CERTIFICATE-----\\nfake\\n-----END CERTIFICATE-----")
    raise SystemExit(0)

refuse(f"the fake ykman has no answer for: {argv}", code=2)
"""
)

_OCT_SOURCE = (
    """#!/usr/bin/env python3
TOOL = "oct"
"""
    + _COMMON
    + """
argv = sys.argv[1:]
state = load_state()
cards = state.setdefault("oct_cards", {})

def card_for(ident):
    if ident not in cards:
        refuse(f"no card found matching ident '{ident}'")
    return cards[ident]

def read_fd_path(path):
    with open(path) as handle:
        return handle.read()

if "list" in argv:
    print(json.dumps({"idents": list(cards)}))
    log({"stdin": "", "descriptors": {}, "outcome": "ok"})
    raise SystemExit(0)

if "info" in argv:
    ident = argv[argv.index("--card") + 1]
    card = card_for(ident)
    # A real card's own application ID, space-separated (`RID AID version manufacturer
    # serial RFU`) -- `resolve_identifier` reads the serial out of the second-to-last
    # group, as hex, the same integer as the decimal serial this fake was seeded with
    # (a YubiKey's OpenPGP serial is its USB serial, encoded as four big-endian bytes).
    application_id = f"D276000124 01 0304 0006 {int(card['serial']):08x} 0000"
    print(json.dumps({"application_id": application_id}))
    log({"stdin": "", "descriptors": {}, "outcome": "ok"})
    raise SystemExit(0)

if argv[:2] == ["system", "factory-reset"]:
    ident = argv[argv.index("--card") + 1]
    card = card_for(ident)
    card["openpgp"] = {"user": "123456", "admin": "12345678"}
    save_state(state)
    log({"stdin": "", "descriptors": {}, "outcome": "reset"})
    raise SystemExit(0)

if argv[:1] == ["pin"] and ("set-user" in argv or "set-admin" in argv):
    ident = argv[argv.index("--card") + 1]
    card = card_for(ident)
    role = "user" if "set-user" in argv else "admin"
    old_flag = f"--{role}-pin-old"
    new_flag = f"--{role}-pin-new"
    old_path = argv[argv.index(old_flag) + 1]
    new_path = argv[argv.index(new_flag) + 1]
    old_value = read_fd_path(old_path)
    new_value = read_fd_path(new_path)
    descriptors = {old_flag: old_value, new_flag: new_value}
    if card["openpgp"].get(role) != old_value:
        refuse(f"wrong current value for '{role}'")
    card["openpgp"][role] = new_value
    save_state(state)
    log({"stdin": "", "descriptors": descriptors, "outcome": "set", "role": role})
    raise SystemExit(0)

refuse(f"the fake oct has no answer for: {argv}")
"""
)

_AGE_PLUGIN_YUBIKEY_SOURCE = (
    """#!/usr/bin/env python3
TOOL = "age-plugin-yubikey"
"""
    + _COMMON
    + """
argv = sys.argv[1:]
state = load_state()
identities = state.setdefault("age_identities", {})

def key_for(serial, slot):
    return f"{serial}/{slot}"

if "--generate" in argv:
    serial = argv[argv.index("--serial") + 1] if "--serial" in argv else None
    slot = argv[argv.index("--slot") + 1] if "--slot" in argv else None
    if serial is None or slot is None:
        refuse("--generate needs --serial and --slot")
    key = key_for(serial, slot)
    identity = f"AGE-PLUGIN-YUBIKEY-FAKE-{key.replace('/', '-').upper()}"
    identities[key] = identity
    save_state(state)
    log({"stdin": "", "descriptors": {}, "outcome": "generate"})
    print(f"#    Serial: {serial}, Slot: {slot}")
    print(identity)
    raise SystemExit(0)

if "--identity" in argv:
    serial = argv[argv.index("--serial") + 1] if "--serial" in argv else None
    slot = argv[argv.index("--slot") + 1] if "--slot" in argv else None
    key = key_for(serial, slot)
    if key not in identities:
        refuse(f"no identity at serial {serial} slot {slot}")
    log({"stdin": "", "descriptors": {}, "outcome": "identity"})
    print(identities[key])
    raise SystemExit(0)

if argv == ["--list"]:
    log({"stdin": "", "descriptors": {}, "outcome": "list"})
    for identity in identities.values():
        print(f"AGE-RECIPIENT-FOR-{identity}")
    raise SystemExit(0)

refuse(f"the fake age-plugin-yubikey has no answer for: {argv}")
"""
)

TOOLS = {
    "ykman": _YKMAN_SOURCE,
    "oct": _OCT_SOURCE,
    "age-plugin-yubikey": _AGE_PLUGIN_YUBIKEY_SOURCE,
}

# `ssh-keygen` is not a hardware-specific tool the way `ykman`/`oct` are -- it is the same
# binary `plugin_ssh`'s software path already runs for real (docs/adr/0052's caution box:
# FIDO2 has no CTAP2 double reachable here, unpackaged and beta). So this stand-in fakes
# only `-t ed25519-sk`/`-t ecdsa-sk`, the one invocation that needs a physical token, and
# re-dispatches everything else -- `-t ed25519`, `-y`, `-Y sign`, `-Y verify` -- to the real
# binary at `FAKE_REAL_SSH_KEYGEN`, so a landing's own software-key downstream (the `.pub`
# read, `sign.round_trip`'s proof) still runs for real. `Fido2StandIn`
# (`tests/test_plugin_ssh.py`) is `HardwareDoubles`' cousin rather than a `TOOLS` member: it
# shadows one already-real binary rather than substituting for an entirely absent one, so it
# does not belong in every test that pulls in `ykman`/`oct`.
_SSH_KEYGEN_SK_SOURCE = (
    """#!/usr/bin/env python3
import subprocess
TOOL = "ssh-keygen"
"""
    + _COMMON
    + """
argv = sys.argv[1:]
state = load_state()
tokens = state.setdefault("fido2_tokens", {})
real = os.environ["FAKE_REAL_SSH_KEYGEN"]
sk_types = {"ed25519-sk", "ecdsa-sk"}

def token_for(serial):
    if serial not in tokens:
        refuse(f"no FIDO2 device connected (serial '{serial}')", code=1)
    return tokens[serial]

if "-t" in argv and argv[argv.index("-t") + 1] in sk_types:
    serial = os.environ.get("FAKE_FIDO2_SERIAL", "default")
    token = token_for(serial)

    sk_type = argv[argv.index("-t") + 1]
    handle = argv[argv.index("-f") + 1]
    comment = argv[argv.index("-C") + 1]
    applications = [
        argv[i + 1].split("=", 1)[1]
        for i, flag in enumerate(argv)
        if flag == "-O" and argv[i + 1].startswith("application=")
    ]
    application = applications[0] if applications else None
    verify_required = any(
        flag == "-O" and argv[i + 1] == "verify-required"
        for i, flag in enumerate(argv)
    )

    if verify_required and not token.get("pin_set"):
        refuse("verify-required was asked for, but the token has no PIN set", code=1)

    algorithm, extra = (
        ("ed25519", []) if sk_type == "ed25519-sk" else ("ecdsa", ["-b", "256"])
    )
    completed = subprocess.run(
        [real, "-t", algorithm, *extra, "-N", "", "-C", comment, "-f", handle]
    )

    if completed.returncode != 0:
        refuse(
            "the real (software) keygen underneath the stand-in failed",
            code=completed.returncode,
        )

    token.setdefault("credentials", []).append(
        {"application": application, "handle": os.path.basename(handle)}
    )
    save_state(state)
    log(
        {
            "stdin": "",
            "descriptors": {},
            "outcome": "generate",
            "application": application,
            "sk_type": sk_type,
        }
    )
    raise SystemExit(0)

os.execv(real, [real] + argv)
"""
)


class HardwareDoubles(unittest.TestCase):
    """A temporary directory holding all three recording stand-ins, on `$PATH` under
    their real names, sharing one state file and one log."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        binaries = self.root / "bin"
        binaries.mkdir()
        for name, source in TOOLS.items():
            executable = binaries / name
            executable.write_text(f"#!{sys.executable}\n{source}")
            executable.chmod(executable.stat().st_mode | stat.S_IEXEC)

        self.log_path = self.root / "hardware.log"
        self.state_path = self.root / "hardware.state"

        patcher = patch.dict(
            os.environ,
            {
                "PATH": f"{binaries}:{os.environ['PATH']}",
                "FAKE_LOG": str(self.log_path),
                "FAKE_STATE": str(self.state_path),
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def seed(self, **state):
        """Set the fakes' shared state before any invocation -- known devices, cards,
        and identities."""
        self.state_path.write_text(json.dumps(state))

    def state(self) -> dict:
        if not self.state_path.exists():
            return {}
        return json.loads(self.state_path.read_text())

    def calls(self, tool: str | None = None) -> list[dict]:
        if not self.log_path.exists():
            return []
        records = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        if tool is not None:
            records = [record for record in records if record["tool"] == tool]
        return records

    def assert_no_leak(self, secrets: list[str]) -> None:
        """The general scan ADR-0052 asks for: none of `secrets` may appear in any
        logged invocation's argv or environment, or anywhere on disk under `self.root`
        other than the harness's own log and state files, for *any* call -- not just the
        ones a test happened to assert against directly."""
        exempt = {self.log_path, self.state_path}

        for record in self.calls():
            for secret in secrets:
                for word in record["argv"]:
                    self.assertNotIn(
                        secret, word, f"{secret!r} leaked into argv: {record['argv']}"
                    )
                for value in record["env"].values():
                    self.assertNotIn(
                        secret, value, f"{secret!r} leaked into the environment"
                    )

        for path in self.root.rglob("*"):
            if path in exempt or not path.is_file():
                continue
            content = path.read_bytes()
            for secret in secrets:
                self.assertNotIn(
                    secret.encode(),
                    content,
                    f"{secret!r} leaked onto disk at {path}",
                )
