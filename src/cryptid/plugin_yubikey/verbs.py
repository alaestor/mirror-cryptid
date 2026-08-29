"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`. Everything above this module is plumbing; this is the plugin's actual
contract surface.

`session.py` resolves a `pin`/`new-pin` producer to bytes and delivers it by descriptor,
keyed by the requirement's own spelling (ADR-0060, ADR-0061). `describe`, `plan`, `apply`,
`probe`, `export`, and `recover` are implemented for both target kinds this plugin owns --
a `deviceSecrets` target (one applet's PIN-like values) and a `materializations` target
(the derived, per-device merged file, ADR-0058). `proof` is implemented for the
materialization (`not-applicable`, ADR-0043 -- the merged file has nothing of its own to
authenticate) but still honestly unimplemented for a device secret: verified against the
pinned `oct 0.11.13`/`ykman 5.9.2` CLI trees, neither tool exposes a PIN-verify that does
not also change or spend something -- `oct` has no `pin verify` at all, and `ykman piv
access` offers `change-pin`/`change-puk`/`change-management-key`/`set-retries`/
`unblock-pin` and nothing that merely checks. The nearest non-destructive candidate --
`change-pin` with the same value as old and new -- still runs a real state-changing
command against the token, and inventing that as `proof`'s answer here would be deciding
new hardware behaviour under a task whose remit is implementing settled design, not
guessing at one a wrong guess could not safely recover from.

`plan`/`apply` for a `deviceSecrets` target answer both cases ADR-0056 names: a reset (from
stock -- the never-provisioned applet, or one whose declared role set has drifted from
what is on file) and a rotation (the declared role set matches what is on file exactly, so
only the PIN-like values themselves need refreshing). `_is_rotation` is where the two are
told apart, at the only signal cryptid ever learns the shape of -- and where a shut vault
is refused rather than guessed around, since the pessimistic guess is a wipe the operator
would be asked to agree to (`_refuse_a_shut_vault`). Only the reset step is reported
`destructive`; a rotation leaves the applet's contents alone (ADR-0056), and core's own
enumeration of what a reset endangers hangs off that flag.
"""

import os
from pathlib import Path
from typing import Any

from .. import generations, plugins, roles
from ..home import Home
from ..manual import Command, Step
from . import provision, scope, tool
from .constants import APPLETS, MATERIALIZATION_HEADER, OPENPGP, PIV, PIN_CONSTRAINTS
from .errors import Refused


def materialization_key(applet: str, role: str) -> str:
    """One role's key inside the per-device materialization: namespaced by applet so two
    applets never collide on a PIN name (docs/plugins.md#the-device-secrets-file)."""
    return f"{applet.upper()}_{role.upper().replace('-', '_')}"


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do -- the answer core can trust without running anything.

    `plan` and `apply` both need `vault-unlocked` (a device secret is vault-resident,
    ADR-0057) and a fresh value from every declared producer to provision with (`new-pin`);
    a rotation would additionally need the value in force (`pin`), so it is named here too
    even though it is not yet a case this plugin's `plan`/`apply` produce (ADR-0049's
    ceiling is the most a verb could ever need, not only what it needs today). `proof`
    needs nothing extra: it costs a retry decrement rather than a touch
    (docs/plugins.md#the-credential-verb-contract-applied-to-a-device), which is a fact
    about the target it is handed, not a ceiling `describe` can state in advance.
    """
    return {
        "contract": plugins.CONTRACT_VERSION,
        "applets": list(APPLETS),
        "pins": {
            applet: list(constraints) for applet, constraints in PIN_CONSTRAINTS.items()
        },
        "verbs": sorted(VERBS),
        "requires": {
            "plan": ["vault-unlocked", "new-pin", "pin"],
            "apply": ["vault-unlocked", "new-pin", "pin"],
        },
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """A device secret's `proof` costs a retry decrement, not a touch, and only applies to
    `deviceSecrets` targets -- the derived materialization has nothing of its own to
    authenticate against (docs/plugins.md#the-credential-verb-contract-applied-to-a-device).

    Not yet implemented for a device secret: proving a PIN against the token means running
    a non-mutating check against the pinned `ykman`/`oct` CLI, and that surface is not
    verified yet (see the module docstring). `not-applicable` would be a false answer for a
    `deviceSecrets` target this plugin is fully in scope for -- ADR-0043's tri-state exists
    so a plugin never has to lie about which is true.
    """
    target = request["target"]

    if target["kind"] != "deviceSecrets":
        return {
            "result": "not-applicable",
            "reason": (
                "the derived per-device file has no authenticator of its own to check; "
                "proof is a per-applet device secret's question"
            ),
        }

    return {
        "result": "failed",
        "reason": "not implemented: neither the pinned oct nor ykman exposes a PIN check "
        "that does not also change or spend something on the token (verified against "
        "both CLIs' full command trees, see this function's docstring)",
    }


def _applets_for_serial(schema: dict[str, Any], serial: str) -> tuple[str, ...]:
    """Which of this device's declared applets to check, from the schema this plugin was
    handed alongside the serial. Unknown serial (declared nowhere, or `devices` absent
    from the request's schema) falls back to every applet family this plugin knows,
    rather than refusing a check core's own precheck is entitled to make."""
    for device in schema.get("devices", {}).values():
        if str(device.get("serial")) == str(serial):
            provisioned = tuple(device.get("provision", {}))
            return provisioned or APPLETS

    return APPLETS


def _openpgp_state(serial: str) -> str:
    try:
        provision.resolve_identifier(OPENPGP, serial)
    except Refused as error:
        # `resolve_identifier` raises this exact message for "looked, nothing with that
        # serial" -- everything else here is `oct` itself failing to answer at all.
        if f"no oct card found with serial '{serial}'" in str(error):
            return "absent"

        return "unable-to-look"

    return "present"


def _piv_state(serial: str) -> str:
    try:
        listing = tool.ykman("list", "--serials")
    except Refused:
        return "unable-to-look"

    serials = {line.strip() for line in listing.splitlines() if line.strip()}
    return "present" if serial in serials else "absent"


def card_present(request: dict[str, Any]) -> dict[str, Any]:
    """The tri-state ADR-0069 settled: `present` / `absent` / `unable-to-look` for the
    serial core hands over, targetless and asked the way `describe` is. Checked per
    applet family through that family's own reader-scoped primitive (`oct info` for
    OpenPGP; `ykman list --serials` for PIV, the wrong primitive per ADR-0069's own
    Outcome but the only one available before
    [[plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr]] lands) -- `present`
    wins if any applet family says so, `absent` only if every one checked does, and
    anything else is `unable-to-look`.
    """
    serial = request["target"]["attributes"].get("serial")

    if not serial:
        raise Refused("card-present needs a serial to check")

    checks = {OPENPGP: _openpgp_state, PIV: _piv_state}
    states = [
        checks[applet](serial)
        for applet in _applets_for_serial(request.get("schema", {}), serial)
        if applet in checks
    ]

    if "present" in states:
        return {"state": "present"}

    if states and all(state == "absent" for state in states):
        return {"state": "absent"}

    return {"state": "unable-to-look"}


def _device_and_applet(target: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    if target["kind"] != "deviceSecrets":
        raise Refused(
            f"'{target['kind']}' is not a target this plugin's plan/apply handles yet; "
            "only a deviceSecrets target's initial provisioning is implemented"
        )

    attributes = target["attributes"]
    device, applet = attributes["device"], attributes["applet"]
    scope.check_applet(applet)

    return device, applet, attributes


def _identifier(applet: str, attributes: dict[str, Any]) -> str:
    """The device identifier `provision.py`'s commands are scoped by -- refused rather
    than proceeding unscoped, given that an already-provisioned real token can be on the
    same system as the one being provisioned, and neither `ykman` nor `oct` defaults to
    "the only token attached" in a way cryptid can rely on."""
    serial = attributes.get("serial")

    if not serial:
        raise Refused(
            f"'{applet}' has no serial to scope this operation to a single device"
        )

    return provision.resolve_identifier(applet, serial)


def read_secret(descriptor: int) -> str:
    """The bytes core delivered under one descriptor, decoded. Read once: the descriptor
    is a pipe, not a file, and there is nothing to seek back to."""
    with os.fdopen(descriptor, "rb") as stream:
        return stream.read().decode()


def _refuse_a_shut_vault(home: Home) -> None:
    """`plan` may overstate the work it would do and must never understate it, and it may
    never overstate *destruction* (docs/plugins.md#the-plugin-verb-contract). Those two
    halves point opposite ways here. With the vault shut, `_is_rotation` cannot read what
    is on file, and the pessimistic answer -- a reset -- is an overstatement of destruction:
    the operator would be told a wipe is coming, and agree to it, when a rotation is what
    was actually declared. A plugin that cannot tell refuses instead of guessing."""
    if not home.vault_is_open:
        raise Refused(
            "the vault is shut, so what is already provisioned cannot be read, and a "
            "rotation cannot be told from a reset without it; open the vault and plan again"
        )


def _is_rotation(home: Home, device: str, applet: str, names: list[str]) -> bool:
    """ADR-0056 draws the reset-versus-rotation line at the only signal cryptid ever
    learns the shape of: the declared role set. Cryptid never learns a policy field's
    shape (touch policy, retry counters -- ADR-0003 forbids the table that would let it),
    so it has nothing finer to diff. Same role set on file as declared: a rotation. A
    different one, or nothing on file yet: a reset (ADR-0056 -- provisioning mints over a
    secret that is sitting right there, it does not refuse it)."""
    _refuse_a_shut_vault(home)

    existing = roles.current(scope.device_secret_artifact(home, device, applet))
    return existing is not None and sorted(existing) == names


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do: a rotation if the applet is already provisioned with
    exactly the declared role set, a reset (from stock) otherwise -- ADR-0056's line, and
    `apply` draws it the same way so the two never disagree."""
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    home = Home(Path(request["home"]["root"]))
    identifier = _identifier(applet, attributes)

    if _is_rotation(home, device, applet, names):
        return {
            "requires": [
                "vault-unlocked",
                *({"pin": f"{device}.{applet}.{role}"} for role in names),
                *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
            ],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"rotate the {applet} applet on {device}: refresh "
                        f"{', '.join(names) if names else 'nothing'}"
                    ),
                    "commands": provision.printable_rotation_sequence(
                        applet, names, identifier
                    ),
                }
            ],
        }

    return {
        "requires": [
            "vault-unlocked",
            *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
        ],
        "actions": [
            {
                "kind": "generative",
                # Both axes, and they are independent: minting the values is generative,
                # wiping the applet they go onto is destructive (plugins.py's `Action`).
                "destructive": True,
                "summary": (
                    f"provision the {applet} applet on {device}: reset it, then set "
                    f"{', '.join(names) if names else 'nothing'}"
                ),
                "commands": provision.printable_sequence(applet, names, identifier),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Persist the minted device secret, then apply it to the token (ADR-0056's ordering,
    the task's own caution) -- a rotation or a reset, classified the same way `plan` does
    (`_is_rotation`)."""
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a device secret has nowhere to go")

    rotation = _is_rotation(home, device, applet, names)
    artifact = scope.device_secret_artifact(home, device, applet)
    identifier = _identifier(applet, attributes)
    delivered = request.get("secrets", {})
    new_values: dict[str, str] = {}

    for role in names:
        key = f"new-pin:{device}.{applet}.{role}"

        if key not in delivered:
            raise Refused(f"{key} was not delivered; apply cannot provision without it")

        value = read_secret(delivered[key])
        pattern, description = scope.check_pin_name(applet, role)

        if not pattern.match(value):
            raise Refused(
                f"the '{role}' value for {applet} does not conform: {description}"
            )

        new_values[role] = value

    current_values: dict[str, str] = {}

    if rotation:
        for role in names:
            key = f"pin:{device}.{applet}.{role}"

            if key not in delivered:
                raise Refused(
                    f"{key} was not delivered; a rotation cannot authenticate to the "
                    "token without the value in force"
                )

            current_values[role] = read_secret(delivered[key])

    with generations.stage(artifact) as staged:
        (staged.path / roles.FILE).write_text(roles.render(new_values))
        minted = staged.commit()

    # The generation above is committed -- the token has not been touched yet. Only now
    # does anything irreversible happen (ADR-0056's ordering).
    if rotation:
        for step in provision.rotation_commands(
            applet, identifier, current_values, new_values
        ):
            step()
        summary = f"rotated {device}.{applet} as {minted.name}"
    else:
        for step in provision.commands(applet, identifier, new_values):
            step()
        summary = f"provisioned {device}.{applet} as {minted.name}"

    return {
        "requires": [],
        "actions": [{"kind": "generative", "summary": summary}],
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality: which target kind decides whether that is one applet's device
    secret or the derived per-device materialization."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_probe(request)

    device, applet, attributes = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")

    observed: dict[str, Any] = {"generation": None, "roles": None}

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None
        secret = roles.current(box)
        observed["roles"] = sorted(secret) if secret is not None else None

    exists: bool | None = observed["generation"] is not None
    findings: list[dict[str, str]] = []

    if not home.vault_is_open:
        # A device secret has no public half -- unlike a credential's public/secret
        # split, there is nothing readable here with the vault shut, so this run truly
        # cannot say whether it exists rather than merely declining to look further.
        # `None`, not `False`: "unknown" and "missing" are different facts, and
        # verify.declared_exists tells them apart (a previously-provisioned applet must
        # not read as a PROBLEM just because the vault happens to be shut).
        exists = None
        findings.append(
            {
                "level": "warning",
                "message": (
                    "the vault is closed, and a device secret has no public half to "
                    "read; this run could not observe anything"
                ),
                "name": "yubikey-vault-closed-unreadable",
            }
        )
    elif exists:
        declared = sorted(attributes.get("pins", {}))

        if declared and observed["roles"] != declared:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"{device}.{applet} holds {observed['roles']} but declares "
                        f"{declared}; this needs a plan and an apply, and verify will "
                        "not heal it"
                    ),
                    "name": "yubikey-provision-matches",
                }
            )
        else:
            findings.append(
                {
                    "level": "ok",
                    "message": f"{device}.{applet} holds every declared PIN-like value",
                    "name": "yubikey-provision-matches",
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


def materialization_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a device's materialization: does the file on disk still name
    exactly its members' current device secrets (docs/plugins.md#the-device-secrets-file).
    """
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)

    observed: dict[str, Any] = {"generation": None, "roles": None}
    merged: dict[str, str] | None = None

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None

        if current is not None:
            merged = roles.parse((current.path / attributes["output"]).read_text())
            observed["roles"] = sorted(merged)

    exists: bool | None = observed["generation"] is not None
    findings: list[dict[str, str]] = []

    if not home.vault_is_open:
        # See the sibling `probe`'s comment: `None`, not `False` -- this file has no
        # public half either, so the vault being shut makes existence unknown, not
        # absent.
        exists = None
        findings.append(
            {
                "level": "warning",
                "message": (
                    "the vault is closed, and this file is entirely secret material; "
                    "this run could not observe anything"
                ),
                "name": "yubikey-vault-closed-unreadable",
            }
        )
    else:
        expected: dict[str, str] = {}
        unprovisioned = []

        for applet in members:
            secret = roles.current(scope.device_secret_artifact(home, device, applet))

            if secret is None:
                unprovisioned.append(applet)
                continue

            expected.update(
                {
                    materialization_key(applet, role): value
                    for role, value in secret.items()
                }
            )

        findings += [
            {
                "level": "problem",
                "message": (
                    f"{device}.{applet} has no device secret yet; "
                    f"{attributes['output']} cannot reflect it"
                ),
                "name": "yubikey-materialization-unprovisioned",
            }
            for applet in unprovisioned
        ]

        if exists and not unprovisioned:
            # Values are compared here, not only role names -- a rotated PIN with the
            # same role never changes the key set, only the value under it.
            if expected != merged:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its members' "
                            "current device secrets; this needs a plan and an apply, "
                            "and verify will not heal it"
                        ),
                        "name": "yubikey-materialization",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": (
                            f"{attributes['output']} matches its members' current "
                            "device secrets"
                        ),
                        "name": "yubikey-materialization",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


def materialization_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this device would do: merge every declared applet's current
    device secret into one operator-facing file."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    home = Home(Path(request["home"]["root"]))

    missing = []
    if home.vault_is_open:
        missing = [
            applet
            for applet in members
            if roles.current(scope.device_secret_artifact(home, device, applet)) is None
        ]

    if missing:
        raise Refused(
            f"{device} cannot be materialized yet: {', '.join(missing)} not provisioned"
        )

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} applet('s) device secret(s) into "
                    f"{attributes['output']}"
                ),
            }
        ],
    }


def materialization_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the device: merge every declared applet's current device secret into
    one `KEY=value` file, namespaced by applet (ADR-0058). Never generative -- nothing
    here is minted, only re-derived from what each applet's own device secret already
    holds."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a materialization has nowhere to go")

    values: dict[str, str] = {}

    for applet in members:
        secret = roles.current(scope.device_secret_artifact(home, device, applet))

        if secret is None:
            raise Refused(
                f"{device}.{applet} has no device secret to materialize yet; "
                "provision it first"
            )

        for role, value in secret.items():
            values[materialization_key(applet, role)] = value

    box = scope.materialization_artifact(home, device)

    with generations.stage(box) as staged:
        payload = MATERIALIZATION_HEADER + "\n" + roles.render(values)
        (staged.path / attributes["output"]).write_text(payload)
        minted = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"materialized {device} as {minted.name}/{attributes['output']}"
                ),
            }
        ],
    }


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Neither target kind has anything public to emit: a device secret is PIN-like
    material end to end, and its materialization is a merge of exactly that -- unlike
    `pgp`'s certificate or `age`'s recipient, there is no half of this that is safe to
    hand anyone (docs/plugins.md's verb table: `export` emits *public* material)."""
    kind = request["target"]["kind"]
    raise Refused(f"a {kind} target has no public material to export")


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this device's material with cryptid gone, rendered from the artifacts
    rather than pointing at the materialization (ADR-0058) -- nothing here names cryptid
    or any of its verbs."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_recover(request)

    device, applet, _ = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")
    current = generations.current(box) if home.vault_is_open else None

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{device}.{applet}: nothing has been provisioned yet",
                    body=(
                        "This applet is declared but has no device secret on file, so "
                        "there is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{device}.{applet}: where the material is",
        body=(
            f"Every version of this applet's PIN-like values is a directory named "
            f"`<when>@<n>`, newest last, under {box}. It holds `{roles.FILE}`, plain "
            "`role=value` text -- no cryptid tooling needed to read it."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this file"),),
    )

    read = Step(
        title=f"{device}.{applet}: read what it is",
        body=(
            f"`{roles.FILE}` names every PIN-like value this applet needs, by role -- "
            "`user`/`admin` for OpenPGP, `pin`/`puk`/`management-key` for PIV. `cat` it "
            "directly, or `source` it to load the values into your shell."
        ),
        commands=(Command(("cat", str(current.path / roles.FILE))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}


def materialization_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use a device's merged file with cryptid gone."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)
    current = generations.current(box) if home.vault_is_open else None

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{device}: nothing has been materialized yet",
                    body=(
                        "This device's merged file has never been built, so there is "
                        "nothing here to recover. Each applet's own device secret, if "
                        "any, is recovered from its own deviceSecrets target."
                    ),
                ).emit()
            ]
        }

    output = current.path / attributes["output"]

    where = Step(
        title=f"{device}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, newest "
            f"last, under {box}. It holds `{attributes['output']}`, one `KEY=value` "
            "line per PIN-like value across every provisioned applet, namespaced by "
            "applet so two applets never collide on a role name."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this file"),),
    )

    read = Step(
        title=f"{device}: read what it is",
        body=(
            "The file is plain text, legible by eye. `cat` it directly, or `source` it "
            "to load every value into your shell -- the file's own header states what "
            "that costs."
        ),
        commands=(Command(("cat", str(output))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}


def _dispatch_plan(request: dict[str, Any]) -> dict[str, Any]:
    if request["target"]["kind"] == "materializations":
        return materialization_plan(request)

    return plan(request)


def _dispatch_apply(request: dict[str, Any]) -> dict[str, Any]:
    if request["target"]["kind"] == "materializations":
        return materialization_apply(request)

    return apply(request)


VERBS = {
    "describe": describe,
    "plan": _dispatch_plan,
    "apply": _dispatch_apply,
    "probe": probe,
    "export": export,
    "recover": recover,
    "proof": proof,
    "card-present": card_present,
}
