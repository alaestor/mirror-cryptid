"""`cascade`: the downstream closure `apply` re-derives alongside what was named."""

from . import artifact, generations, ordering
from .home import Home
from .manifest import Manifest, SchemaError, Target


def _producer(name: str, manifest: Manifest) -> set[str]:
    """The batch target(s) whose apply makes artifact `name` readable."""
    if name in manifest.data.get("groups", {}) or name in manifest.data.get(
        "outputs", {}
    ):
        return {name}
    base, dot, side = name.rpartition(".")
    if dot:
        landing_entry = manifest.data.get("landings", {}).get(base)
        if landing_entry and side in landing_entry.get("artifacts", {}):
            return {base}
    credential = (
        name
        if name in manifest.data.get("credentials", {})
        else artifact.credential_name(name)
    )
    landing = artifact.generated_landing(manifest.data, credential)
    if landing:
        return {landing}
    # An operator may select either the recipe or a side-qualified artifact. Both
    # dispatch the same mint, so whichever is in this batch must precede its consumer.
    return {credential, f"{credential}.private", f"{credential}.public"}


def produced(target: Target, manifest: Manifest) -> set[str]:
    """Artifact names made readable by applying a batch target."""
    if target.kind == "credentials":
        if artifact.generated_landing(manifest.data, target.name):
            return set()
        # The recipe target remains a name in older in-memory manifests. Evaluated
        # schemas require the side-qualified names for actual artifact references.
        return {target.name, f"{target.name}.private", f"{target.name}.public"}
    if target.kind == "artifacts":
        # An artifact selector still dispatches to its credential's apply recipe.
        return produced(manifest.resolve(target.attributes["credential"]), manifest)
    if target.kind == "landings":
        if target.attributes.get("recipe") == "generate-on-card":
            return {f"{target.attributes['credential']}.public"}
        return {target.name}
    return {target.name}


def dependencies(target: Target, manifest: Manifest, home: Home) -> set[str]:
    """Declared artifacts that must precede `target` in one apply batch."""
    attributes = target.attributes
    if target.kind == "groups":
        return set().union(
            *(_producer(member["name"], manifest) for member in attributes["members"])
        )
    if target.kind == "landings":
        device_secrets = set()
        if device := attributes.get("device"):
            physical = ordering.physical_device(device, manifest)
            scoped = ordering.key(target, home)
            # Plugins without a single declared applet retain the conservative
            # dependency on every provisioned applet on the same device.
            device_secrets = {
                name
                for name, secret in manifest.data.get("deviceSecrets", {}).items()
                if ordering.physical_device(secret["device"], manifest) == physical
                and (scoped is None or secret.get("applet") == scoped[1])
            }
        sources = {attributes["credential"], *attributes.get("inputs", [])}
        producers = set().union(*(_producer(source, manifest) for source in sources))
        return (producers - {target.name}) | device_secrets | {attributes["credential"]}
    if target.kind in ("credentials", "artifacts"):
        return set().union(
            *(_producer(name, manifest) for name in attributes.get("inputs", []))
        )
    if target.kind == "outputs":
        return set().union(
            *(_producer(name, manifest) for name in attributes.get("inputs", []))
        )
    if target.kind == "materializations":
        return {f"{target.name}.{applet}" for applet in attributes.get("members", [])}
    return set()


def scheduled(
    targets: tuple[Target, ...], manifest: Manifest, home: Home
) -> tuple[Target, ...]:
    """Stable dependency order, staying on the current applet when useful work is ready."""
    remaining = list(ordering.by_applet(targets, manifest, home))
    included = {target.name for target in targets}
    pending = {
        target.name: dependencies(target, manifest, home) & included
        for target in targets
    }
    scopes = {
        target.name: ordering.physical_key(target, manifest, home) for target in targets
    }
    emitted: list[Target] = []
    seen: set[str] = set()
    current = None

    while remaining:
        ready = [target for target in remaining if not pending[target.name] - seen]
        if not ready:
            blocked = ", ".join(target.name for target in remaining)
            raise SchemaError(f"cannot schedule apply dependency cycle: {blocked}")
        target = next(
            (entry for entry in ready if current and scopes[entry.name] == current),
            ready[0],
        )
        remaining.remove(target)
        emitted.append(target)
        seen.add(target.name)
        current = scopes[target.name]

    return tuple(emitted)


def _has_device_secret(target: Target, home: Home) -> bool:
    secret = target.attributes
    box = home.prospective(
        secret["class"], secret["type"], f"{secret['device']}/{secret['applet']}"
    )
    return generations.current(box) is not None


def downstream(
    start: tuple[Target, ...], manifest: Manifest, home: Home
) -> tuple[Target, ...]:
    """The given targets, plus the derived artifacts they feed."""
    resolved = list(start)
    seen = {target.name for target in resolved}
    available = set().union(*(produced(target, manifest) for target in resolved))
    derived = [
        manifest.resolve(name)
        for kind in ("groups", "materializations", "outputs")
        for name, attributes in manifest.data.get(kind, {}).items()
        if name not in seen and (kind != "outputs" or attributes.get("derived"))
    ]
    changed = True

    while changed:
        changed = False

        for target in derived:
            if target.name in seen:
                continue

            if target.kind == "groups":
                inputs = {member["name"] for member in target.attributes["members"]}
            elif target.kind == "outputs":
                inputs = set(target.attributes["inputs"])
            else:
                inputs = dependencies(target, manifest, home)
            if not inputs & available:
                continue
            if target.kind == "materializations" and home.vault_is_open:
                # An incomplete PIN file must not prevent provisioning applets one at
                # a time. With the vault closed, report the potential cascade instead.
                unselected = inputs - available
                if any(
                    not _has_device_secret(manifest.resolve(name), home)
                    for name in unselected
                ):
                    continue
            resolved.append(target)
            seen.add(target.name)
            available.update(produced(target, manifest))
            changed = True

    return tuple(resolved)
