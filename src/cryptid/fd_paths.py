"""Pass small blobs to native tools that accept paths, without writing files."""

import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager


@contextmanager
def paths(*blobs: bytes) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    with ExitStack() as readers:
        fds = []
        for blob in blobs:
            reader, writer = os.pipe()
            readers.callback(os.close, reader)
            try:
                # The child cannot drain the pipe until the caller starts it.
                os.set_blocking(writer, False)
                if os.write(writer, blob) != len(blob):
                    raise OSError("payload does not fit in an anonymous pipe")
            finally:
                os.close(writer)
            fds.append(reader)
        yield [f"/proc/self/fd/{fd}" for fd in fds], tuple(fds)


@contextmanager
def substitute(
    argv: list[str], secrets: dict[str, str]
) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    """Replace placeholder tokens with paths to inherited pipe readers."""
    with paths(*(value.encode() for value in secrets.values())) as (names, fds):
        for token, path in zip(secrets, names, strict=True):
            argv = [argument.replace(token, path) for argument in argv]
        yield argv, fds
