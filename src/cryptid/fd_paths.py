"""Pass in-memory blobs to native tools that accept paths, without writing files."""

import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager


@contextmanager
def paths(*blobs: bytes) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    """Expose each byte blob as an inheritable `/proc/self/fd/<n>` memfd path."""
    with ExitStack() as descriptors:
        fds = []
        for blob in blobs:
            fd = os.memfd_create("cryptid", os.MFD_CLOEXEC)
            descriptors.callback(os.close, fd)
            view = memoryview(blob)
            while view:
                written = os.write(fd, view)
                if not written:
                    raise OSError("short write to memory file descriptor")
                view = view[written:]
            os.lseek(fd, 0, os.SEEK_SET)
            fds.append(fd)
        yield [f"/proc/self/fd/{fd}" for fd in fds], tuple(fds)


@contextmanager
def substitute(
    argv: list[str], secrets: dict[str, str]
) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    """Replace exact placeholder tokens in `argv` with paths to inherited memfds."""
    with paths(*(value.encode() for value in secrets.values())) as (names, fds):
        replacements = dict(zip(secrets, names, strict=True))
        yield [replacements.get(argument, argument) for argument in argv], fds
