"""The yubikey plugin subprocess entry point."""

from .._plugin_entry import run
from .errors import Refused
from .verbs import VERBS


def main(argv: list[str] | None = None) -> int:
    return run("yubikey", VERBS, Refused, argv)
