"""The frozen manifest: the schema as core reads it, evaluated where it lies.

The schema is a Nix expression in the app home and it is cryptid's sole operating source
of truth (ADR-0013), so the manifest is produced at runtime rather than carried in the
build. What a build settles is the *composed plugin set* — the enums, the option layering,
the refusals — and that is exactly what the generated evaluator in the store holds.
Adding or removing a plugin is a rebuild; editing a schema is not, and an operator who
changes a declaration sees the change on the next command rather than after a rebuild
nobody told them to run.

Nix's value here is refusal, so a schema that fails to evaluate fails here, in Nix's own
words, before anything touches hardware. Core does not second-guess those messages.

The manifest is public by design — fingerprints, public keys, and structure — so nothing
in this module treats it as sensitive.
"""

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import vault
from .home import Home

# The environment variable the package's wrapper sets. Not a default path: an unwrapped
# cryptid should say so rather than guess at a store path that may not exist.
EVALUATOR = "CRYPTID_SCHEMA_EVALUATOR"

SCHEMA = "default.nix"

# Where a name can be declared. Order is resolution order. `credentials`, `groups`, and
# `outputs` are disjoint by construction, since the schema refuses a name declared twice
# among them; `materializations` and `deviceSecrets` are evaluator-derived from `devices`
# rather than declared in that same namespace (docs/plugins.md#device-secrets), so a
# device name colliding with a credential or group name is not yet a refusal. `landings`
# is likewise evaluator-flattened, from `landings.<credential>.<device>` to one target
# named `<credential>/<device>` per pair (ADR-0064) -- a slash-joined name, so it resolves
# through the same path derivation a credential's own name already does, and collides with
# nothing else in this namespace by construction (no other kind's name embeds a device).
KINDS = (
    "credentials",
    "landings",
    "groups",
    "materializations",
    "deviceSecrets",
    "outputs",
)

# The attribute that names the plugin a kind dispatches to. A credential declares `type`;
# a group never does (ADR-0042) — the evaluator derives `materializedBy` from the one type
# its members share, so core reads that instead. A device secret and its per-device
# materialization both dispatch to `type`/`materializedBy` = "yubikey" literally: there is
# exactly one device plugin, so nothing is derived from an enum the way a group's is. A
# landing dispatches through its credential's `type`, carried onto it by the evaluator for
# exactly this reason -- a landing has no `type` field of its own to write (ADR-0064). An
# output is the one kind where `type` and dispatch diverge on purpose: the evaluator writes
# `type` as the *transformed* artifact's plugin, for path derivation only (ADR-0023, "an
# output's directory follows from the artifact it transforms"), while the plugin actually
# doing the work is named by `mechanism`. `Target.plugin` is what reads that; `TYPE_FIELD`
# stays about path derivation, uniformly, for every kind including this one.
TYPE_FIELD = {
    "credentials": "type",
    "landings": "type",
    "groups": "materializedBy",
    "materializations": "materializedBy",
    "deviceSecrets": "type",
    "outputs": "type",
}


class SchemaError(Exception):
    """The schema could not be evaluated, or does not say what was asked of it."""


@dataclass(frozen=True)
class Target:
    """One declared name, resolved to the plugin that owns it."""

    name: str
    kind: str
    type: str
    attributes: dict[str, Any]

    def describe(self) -> str:
        return f"{self.name} ({self.kind[:-1]}, {self.type})"

    @property
    def plugin(self) -> str:
        """The plugin this target dispatches to.

        Equal to `type` for every kind but `outputs`, where `type` is the transformed
        artifact's plugin (path derivation, ADR-0023) and the mechanism plugin that does
        the actual work is a different one. Every mechanism is owned by exactly one
        plugin (ADR-0078): a format plugin publishing one under `<plugin>-<mechanism>`
        (`age-encrypt` -> `age`, `pgp-paperkey` -> `pgp`) or a mechanism that is its own
        plugin under a bare name (`qrencode` -> `qrencode`) -- either way, `mechanism`
        itself is not the executable name, so this reads `plugin`, which
        `modules/lib/_schema/schema.nix`'s `mechanismOwner` already derived from the
        composed menu at evaluation time rather than guessing at the string.
        """
        if self.kind == "outputs":
            return str(self.attributes["plugin"])

        return self.type


def evaluate(schema: Path) -> dict[str, Any]:
    """Evaluate a schema file into the manifest, by asking Nix."""
    evaluator = os.environ.get(EVALUATOR)

    if not evaluator:
        raise SchemaError(
            f"{EVALUATOR} is unset: this cryptid was not built with a schema evaluator"
        )

    if not schema.is_file():
        raise SchemaError(f"{schema} does not exist; there is no schema to read")

    argv = [
        "nix-instantiate",
        "--eval",
        "--strict",
        "--json",
        "--argstr",
        "file",
        str(schema.resolve()),
        evaluator,
    ]

    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise SchemaError(f"nix-instantiate: {error}") from error

    if completed.returncode != 0:
        # Nix's refusals are the product, not an implementation detail to be summarized.
        raise SchemaError(completed.stderr.decode(errors="replace").strip())

    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise SchemaError(f"the evaluator emitted no usable JSON: {error}") from error


@dataclass(frozen=True)
class Manifest:
    """What the schema evaluated to, and name resolution over it."""

    data: dict[str, Any]

    @classmethod
    def read(cls, home: Home) -> "Manifest":
        return cls(evaluate(home.schema / SCHEMA))

    @property
    def provider(self) -> str:
        return self.data["vault"]["provider"]

    @property
    def retain(self) -> int:
        """How many past vault generations `publish` keeps (`vault.retain`).

        `.get` rather than a bare index: `modules/lib/_schema/schema.nix` gives it a
        default, so a real evaluator always emits it, but a fixture built as a bare dict
        (this module's own tests) predates the option and never writes it.
        """
        return self.data["vault"].get("retain", vault.DEFAULT_RETAIN)

    @property
    def settings(self) -> dict[str, Any]:
        """ADR-0036/ADR-0073: `warnings-as-errors` and per-name diagnostic levels.

        `modules/lib/_schema/schema.nix` gives `settings` a default, so a real evaluator
        always emits it; the `.get` here is only for fixtures built as bare dicts (this
        module's own tests, and every plugin's) that predate the block and never write it.
        """
        return self.data.get(
            "settings", {"warnings-as-errors": False, "diagnostics": {}}
        )

    def resolve(self, name: str) -> Target:
        """A declared name, and nothing else.

        Exact names only: no glob, no property filter, no fuzzy suggestion. The schema is
        already Nix, so anything resembling a query is an external script's job and passes
        cryptid the resulting name list (plugins.md, multi-target invocation).
        """
        for kind in KINDS:
            declared = self.data.get(kind, {})

            if name in declared:
                attributes = declared[name]
                return Target(name, kind, attributes[TYPE_FIELD[kind]], attributes)

        # ADR-0081: a landing's two sides, addressed by a trailing `.secret`/`.public` on
        # its own recipe-bearing name rather than a second name `declared()` (and every
        # other generic walk over `landings`, e.g. `endangered.py`) would have to learn to
        # skip. The base name resolves to the same entry either way; only `class` differs,
        # read from `artifacts.<side>`, the same place every other kind's flattened entry
        # already carries its own `class`.
        base, dot, side = name.rpartition(".")
        landings = self.data.get("landings", {})

        if dot and base in landings and side in landings[base].get("artifacts", {}):
            attributes = {**landings[base], **landings[base]["artifacts"][side]}
            return Target(
                base, "landings", attributes[TYPE_FIELD["landings"]], attributes
            )

        raise SchemaError(f"'{name}' is not declared in the schema")

    def declared(self) -> tuple[Target, ...]:
        """Every declared name, in the schema's own order.

        Not a query — there is nothing to ask it, and no way to narrow it. It exists for
        the one caller that is *about* everything rather than about a target somebody
        named: `RECOVERY.md` describes the whole directory or it is not a recovery
        document (recovery.py).
        """
        return tuple(
            Target(name, kind, attributes[TYPE_FIELD[kind]], attributes)
            for kind in KINDS
            for name, attributes in self.data.get(kind, {}).items()
        )

    def expand(self, name: str) -> tuple[str, ...]:
        """A name, fanned out to the credentials it denotes.

        An identity is never a target itself — no artifacts, no directory, no plugin acts
        on it — so naming one expands to every credential that names it, uniformly for
        every command that accepts multiple targets (ADR-0039). Anything else names
        itself.
        """
        if name in self.data.get("identities", {}):
            members = tuple(
                credential
                for credential, attributes in self.data.get("credentials", {}).items()
                if attributes.get("identity") == name
            )

            if not members:
                raise SchemaError(f"identity '{name}' names no credential")

            return members

        return (name,)

    def resolve_all(self, names: list[str]) -> tuple[Target, ...]:
        """A multi-target invocation's list, in the order it was given.

        Each name is expanded first — an identity fans out to many credentials — so
        duplicates are caught on the expanded names, not the operator's literal words.
        """
        if not names:
            raise SchemaError("no target was named")

        expanded = [resolved for name in names for resolved in self.expand(name)]

        seen: set[str] = set()
        for name in expanded:
            if name in seen:
                raise SchemaError(f"'{name}' was named twice in one invocation")
            seen.add(name)

        return tuple(self.resolve(name) for name in expanded)
