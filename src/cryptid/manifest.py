"""The frozen manifest: the schema as core reads it, evaluated where it lies."""

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import vault
from .home import Home

# The environment variable the package's wrapper sets. Not a default path: an unwrapped
EVALUATOR = "CRYPTID_SCHEMA_EVALUATOR"

# Where a name can be declared. Order is resolution order. `credentials`, `groups`, and
# `outputs` are disjoint by construction, since the schema refuses a name declared twice
KINDS = (
    "credentials",
    "landings",
    "groups",
    "materializations",
    "deviceSecrets",
    "outputs",
)

# The attribute that names the plugin a kind dispatches to. A credential declares `type`;
TYPE_FIELD = {
    "artifacts": "type",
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
        """The plugin this target dispatches to."""
        if self.kind == "outputs":
            return str(self.attributes["plugin"])

        return self.type

    @property
    def dispatch_identity(self) -> tuple[str, str]:
        """The kind and name sent to the plugin, independent of side selectors."""
        if self.kind == "artifacts":
            return "credentials", self.attributes["credential"]
        return self.kind, self.name


def evaluate(schema: Path) -> dict[str, Any]:
    """Evaluate a schema file into the manifest, by asking Nix."""
    evaluator = os.environ.get(EVALUATOR)

    if not evaluator:
        raise SchemaError(
            f"{EVALUATOR} is unset: this cryptid was not built with a schema evaluator"
        )

    if not schema.is_file():
        raise SchemaError(f"{schema} does not exist; there is no schema to read")

    # Allow the selected entry and its directory, not the directory of a
    # file-level symlink's destination. A symlink to a whole bundle works.
    schema_dir = schema.parent.resolve()
    schema = schema.resolve()
    evaluator = Path(evaluator).resolve()
    imports = [
        "-I",
        f"cryptid-evaluator={evaluator.parent}",
        "-I",
        f"cryptid-entry={schema}",
    ]
    # A flake may generate a single file directly in the store. That must not
    # implicitly grant access to all other store paths (or the whole host).
    if schema_dir not in (Path("/nix/store"), Path("/")):
        imports += ["-I", f"cryptid-schema={schema_dir}"]

    argv = [
        "nix-instantiate",
        "--eval",
        "--strict",
        "--json",
        "--store",
        "dummy://",
        "--restrict-eval",
        "--option",
        "pure-eval",
        "false",
        "--option",
        "allow-import-from-derivation",
        "false",
        "--option",
        "allow-unsafe-native-code-during-evaluation",
        "false",
        "--option",
        "allowed-uris",
        "",
        "--option",
        "experimental-features",
        "",
        *imports,
        "--argstr",
        "file",
        str(schema),
        str(evaluator),
    ]

    try:
        # Nix treats lookup paths as read permissions under restricted evaluation.
        completed = subprocess.run(
            argv, capture_output=True, env=os.environ | {"NIX_PATH": ""}
        )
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
        return cls(evaluate(home.schema_file))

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
        """/: `warnings-as-errors` and per-name diagnostic levels."""
        return self.data.get(
            "settings", {"warnings-as-errors": False, "diagnostics": {}}
        )

    def resolve(self, name: str) -> Target:
        """A declared name, and nothing else."""
        artifacts = self.data.get("artifacts")
        if artifacts is not None and name in artifacts:
            declared = artifacts[name]
            attributes = {
                **self.data["credentials"][declared["credential"]],
                **declared,
            }
            return Target(name, "artifacts", attributes["type"], attributes)

        for kind in KINDS:
            declared = self.data.get(kind, {})

            if name in declared:
                attributes = declared[name]
                return Target(name, kind, attributes[TYPE_FIELD[kind]], attributes)

        base, dot, side = name.rpartition(".")
        credentials = self.data.get("credentials", {})
        # Older in-memory test manifests omit `artifacts`. Evaluated manifests carry
        # exact side declarations, so unknown credential selectors cannot be invented.
        if (
            artifacts is None
            and dot
            and base in credentials
            and side in ("private", "public")
        ):
            artifact_class = "secret" if side == "private" else "public"
            attributes = {
                **credentials[base],
                "credential": base,
                "side": side,
                "class": artifact_class,
            }
            return Target(name, "artifacts", attributes["type"], attributes)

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
        the callers that are *about* everything rather than about a target somebody named:
        `RECOVERY.md` describes the whole directory or it is not a recovery document
        (recovery.py), and a bare `verify` or `proof` is asking after the schema itself.
        """
        return tuple(
            Target(name, kind, attributes[TYPE_FIELD[kind]], attributes)
            for kind in KINDS
            for name, attributes in self.data.get(kind, {}).items()
        )

    def expand(self, name: str) -> tuple[str, ...]:
        """A name, fanned out to the credentials it denotes."""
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

        Expand identities and resolve selectors before checking that each target is
        dispatched only once.
        """
        if not names:
            raise SchemaError("no target was named")

        expanded = [resolved for name in names for resolved in self.expand(name)]

        seen: dict[tuple[str, str], str] = {}
        targets: list[Target] = []
        for name in expanded:
            target = self.resolve(name)
            identity = target.dispatch_identity
            if identity in seen:
                previous = seen[identity]
                detail = (
                    repr(name) if name == previous else f"{previous!r} and {name!r}"
                )
                raise SchemaError(f"target was named twice in one invocation: {detail}")
            seen[identity] = name
            targets.append(target)

        return tuple(targets)
