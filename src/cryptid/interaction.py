"""Deliberate public phase notices on a separate descriptor, never native stderr."""

import os


def fido(request: dict, phase: str) -> None:
    descriptor = request.get("progress")
    if not isinstance(descriptor, int) or descriptor < 3:
        return
    name = request["target"]["name"]
    line = (
        f"{name}: {phase}; use the FIDO PIN, not PIV; PIN and touch may be requested\n"
    )
    try:
        os.write(descriptor, line.encode())
    except OSError:
        # A closed display must not turn an already changed device into a new failure.
        pass
