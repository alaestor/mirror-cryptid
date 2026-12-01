"""JSON-on-stdio entry point shared by the built-in plugins."""

import json
import sys
from collections.abc import Callable, Mapping
from typing import Any

from .home import Refused as LayoutRefused


def run(
    name: str,
    verbs: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]],
    refused: type[Exception],
    argv: list[str] | None,
) -> int:
    command = f"cryptid-plugin-{name}"
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 1 or arguments[0] not in verbs:
        print(f"{command}: expected one of {', '.join(verbs)}", file=sys.stderr)
        return 2

    try:
        request = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeError) as error:
        print(f"{command}: unreadable request: {error}", file=sys.stderr)
        return 2

    if not isinstance(request, dict):
        print(f"{command}: expected a JSON object", file=sys.stderr)
        return 2

    try:
        answer = verbs[arguments[0]](request)
    except (refused, LayoutRefused, OSError) as failure:
        print(f"{command}: {failure}", file=sys.stderr)
        return 1

    print(json.dumps(answer))
    return 0
