"""`cascade`: the downstream closure `apply` re-derives alongside what was named."""

from .manifest import Manifest, Target


def _producer(name: str, manifest: Manifest) -> set[str]:
    """The batch target(s) whose apply makes artifact `name` readable."""
    credential = manifest.data.get("credentials", {}).get(name)
    if credential and credential.get("policy", {}).get("maxExposure") == "hardware":
        landings = {
            landing_name
            for landing_name, landing in manifest.data.get("landings", {}).items()
            if landing.get("credential") == name
        }
        if landings:
            return landings
    return {name}


def dependencies(target: Target, manifest: Manifest) -> set[str]:
    """Declared artifacts that must precede `target` in one apply batch."""
    attributes = target.attributes
    if target.kind == "groups":
        return set().union(
            *(_producer(member["name"], manifest) for member in attributes["members"])
        )
    if target.kind == "landings":
        device_secrets = {
            name
            for name, secret in manifest.data.get("deviceSecrets", {}).items()
            if secret.get("device") == attributes.get("device")
        }
        return {attributes["credential"], *device_secrets}
    if target.kind == "credentials":
        certified_by = (attributes.get("config") or {}).get("certifiedBy")
        return {certified_by} if certified_by else set()
    if target.kind == "outputs":
        declared = {
            name
            for kind in ("credentials", "groups", "outputs")
            for name in manifest.data.get(kind, {})
        }
        return {
            value
            for value in (attributes.get("config") or {}).values()
            if isinstance(value, str) and value in declared
        }
    if target.kind == "materializations":
        return {f"{target.name}.{applet}" for applet in attributes.get("members", [])}
    return set()


def scheduled(targets: tuple[Target, ...], manifest: Manifest) -> tuple[Target, ...]:
    """Stable topological order over the declared dependencies present in `targets`."""
    remaining = list(targets)
    included = {target.name for target in targets}
    emitted: list[Target] = []
    seen: set[str] = set()

    while remaining:
        ready = [
            target
            for target in remaining
            if not (dependencies(target, manifest) & included) - seen
        ]
        if not ready:
            # Schema validation owns cycle diagnostics. Preserve deterministic dispatch so
            emitted.extend(remaining)
            break
        for target in ready:
            remaining.remove(target)
            emitted.append(target)
            seen.add(target.name)

    return tuple(emitted)


def downstream(start: tuple[Target, ...], manifest: Manifest) -> tuple[Target, ...]:
    """The given targets, plus every group one of them feeds — transitively."""
    resolved = list(start)
    seen = {target.name for target in resolved}
    changed = True

    while changed:
        changed = False

        for name, group in manifest.data.get("groups", {}).items():
            if name in seen:
                continue

            if any(member["name"] in seen for member in group["members"]):
                resolved.append(manifest.resolve(name))
                seen.add(name)
                changed = True

    return tuple(resolved)
