"""Command line entry point.

Target resolution and the plugin dispatch it feeds are not built yet; this is the
executable the rest of the walking skeleton grows inside of.
"""

import sys

from . import __version__

USAGE = "usage: cryptid --version"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv == ["--version"]:
        print(f"cryptid {__version__}")
        return 0

    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
