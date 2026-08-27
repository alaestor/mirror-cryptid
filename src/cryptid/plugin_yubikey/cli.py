"""The JSON-on-stdio entry point (ADR-0021): read one verb name, one request, dispatch."""

import json
import sys

from ..home import Refused as LayoutRefused
from .errors import Refused
from .verbs import VERBS


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv

    if len(arguments) != 1 or arguments[0] not in VERBS:
        known = ", ".join(VERBS)
        print(f"cryptid-plugin-yubikey: expected one of {known}", file=sys.stderr)
        return 2

    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        print(f"cryptid-plugin-yubikey: unreadable request: {error}", file=sys.stderr)
        return 2

    try:
        answer = VERBS[arguments[0]](request)
    except (Refused, LayoutRefused, OSError) as failure:
        print(f"cryptid-plugin-yubikey: {failure}", file=sys.stderr)
        return 1

    print(json.dumps(answer))

    return 0
