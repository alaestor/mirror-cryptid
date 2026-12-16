"""Deliberate public phase and touch notices on a separate descriptor, never native stderr."""

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Policy spellings across applets:
# - PIV / age-plugin-yubikey: "never", "always", "cached"
# - OpenPGP (oct): "Off", "On", "Fixed", "Cached", "CachedFixed"
_NO_TOUCH = frozenset({"never", "off"})
_REQUIRED_TOUCH = frozenset({"always", "on", "fixed"})
_CACHED_TOUCH = frozenset({"cached", "cachedfixed"})

_LABELS = {
    "required": "TOUCH REQUIRED",
    "cached": "TOUCH MAY BE REQUIRED (cached)",
    "possible": "TOUCH MAY BE REQUIRED",
    "confirmed": "TOUCH NOW",
}


def _write(request: dict[str, Any], message: str) -> None:
    descriptor = request.get("progress")
    if not isinstance(descriptor, int) or descriptor < 3:
        return
    try:
        os.write(descriptor, message.encode())
    except OSError:
        # A closed display must not turn an already changed device into a new failure.
        pass


def classify_policy(policy: str | None) -> str | None:
    """Map an applet touch policy to 'required', 'cached', 'possible', or None (no touch)."""
    if policy is None:
        return "possible"
    normalized = policy.strip().lower()
    if normalized in _NO_TOUCH:
        return None
    if normalized in _REQUIRED_TOUCH:
        return "required"
    if normalized in _CACHED_TOUCH:
        return "cached"
    return "possible"


@dataclass(frozen=True)
class Wait:
    """One operation that can request presence, not a count of physical touches."""

    operation: str | None = field(kw_only=True)
    device: str
    phase: str
    policy: str
    source: str
    member: str | None = None

    def requirement(self) -> dict[str, Any]:
        details = asdict(self)
        if self.operation is None:
            del details["operation"]
        return {"touch": details}

    @classmethod
    def parse(cls, data: dict[str, Any]) -> "Wait":
        # Older structured reports have only a display phase. Never guess an ID.
        if "operation" in data and (
            not isinstance(data["operation"], str)
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*", data["operation"])
        ):
            raise ValueError("invalid touch operation ID")
        wait = cls(**({"operation": None} | data))
        fields = [wait.device, wait.phase, wait.policy, wait.source]
        if wait.member is not None:
            fields.append(wait.member)
        for value in fields:
            if (
                not isinstance(value, str)
                or not value.strip()
                or not value.isprintable()
            ):
                raise ValueError("expected printable nonempty touch details")
        if classify_policy(wait.policy) is None:
            raise ValueError("touchless policy cannot request a wait")
        return wait

    def describe(self) -> str:
        member = f" ({self.member})" if self.member else ""
        return f"{self.device}{member}: {self.phase} [{self.source}: {self.policy}]"


def touch(
    request: dict[str, Any],
    *,
    phase: str,
    serial: str | None,
    applet: str,
    pin_domain: str,
    certainty: str | None = None,
    policy: str | None = None,
    member: str | None = None,
) -> bool:
    """Emit a visually separated touch notice immediately before a hardware wait.

    Returns True when a notice was emitted, False when the policy requires no touch.
    """
    level = certainty if certainty is not None else classify_policy(policy)
    if level is None:
        return False
    tag = _LABELS.get(level, _LABELS["possible"])
    target_name = request["target"]["name"]
    subject = f"{target_name} ({member})" if member else target_name
    serial_text = str(serial) if serial else "undeclared"
    message = (
        f"\n[{tag}] {subject}: {phase}\n"
        f"  token: serial {serial_text} | applet: {applet} | PIN: {pin_domain}\n"
    )
    _write(request, message)
    return True


def fido(
    request: dict[str, Any],
    phase: str,
    *,
    serial: str | None = None,
    touch_required: bool = True,
    verify_required: bool = True,
    member: str | None = None,
) -> None:
    """Announce a FIDO2 hardware operation immediately before calling ssh-keygen."""
    attributes = request.get("target", {}).get("attributes", {})
    device = attributes.get("device")
    declared_serial = (
        request.get("schema", {}).get("devices", {}).get(device, {}).get("serial")
        if device
        else None
    )
    resolved_serial = serial or attributes.get("serial") or declared_serial
    pin_domain = (
        "FIDO2 PIN (at terminal, not PIV; wrong PIN spends retries)"
        if verify_required
        else "none (verifyRequired=false; FIDO2 PIN only if authenticator demands it)"
    )
    if touch_required:
        touch(
            request,
            phase=phase,
            serial=resolved_serial,
            applet="fido2",
            pin_domain=pin_domain,
            certainty="required",
            member=member,
        )
        return
    target_name = request["target"]["name"]
    subject = f"{target_name} ({member})" if member else target_name
    serial_text = str(resolved_serial) if resolved_serial else "undeclared"
    message = (
        f"\n[FIDO2 PIN] {subject}: {phase}\n"
        f"  token: serial {serial_text} | applet: fido2 | PIN: {pin_domain}\n"
    )
    _write(request, message)
