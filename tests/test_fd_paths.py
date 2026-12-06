import errno
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptid import fd_paths


class PipePaths(unittest.TestCase):
    def test_child_can_read_exact_bytes_by_path(self):
        with fd_paths.substitute(
            ["--input", "{old}", "Alice {old}"], {"{old}": "maybe sensitive"}
        ) as (
            argv,
            fds,
        ):
            self.assertEqual(argv[0], "--input")
            self.assertEqual(argv[2], "Alice {old}")
            received = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    "import sys; print(open(sys.argv[1]).read())",
                    argv[1],
                ],
                pass_fds=fds,
            )
        self.assertEqual(received, b"maybe sensitive\n")
        self.assert_closed(fds)

    def test_a_failed_second_write_closes_every_allocated_descriptor(self):
        real_memfd = os.memfd_create
        real_write = os.write
        allocated = []

        def memfd(name, flags=0):
            fd = real_memfd(name, flags)
            allocated.append(fd)
            return fd

        def write(fd, blob):
            if bytes(blob) == b"second":
                raise OSError("injected memfd failure")
            return real_write(fd, blob)

        with (
            patch.object(os, "memfd_create", side_effect=memfd),
            patch.object(os, "write", side_effect=write),
            self.assertRaisesRegex(OSError, "injected memfd failure"),
            fd_paths.paths(b"first", b"second"),
        ):
            self.fail("no memfd paths should be exposed after a failed write")
        self.assert_closed(allocated)

    def test_memfd_supports_large_payloads_and_repeated_reads(self):
        big = b"x" * 100_000
        with fd_paths.paths(big) as (names, fds):
            out = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    "import sys; a=open(sys.argv[1],'rb').read(); b=open(sys.argv[1],'rb').read(); print(len(a), len(b))",
                    names[0],
                ],
                pass_fds=fds,
            )
        self.assertEqual(out.strip(), b"100000 100000")
        self.assert_closed(fds)

    def assert_closed(self, fds):
        for fd in fds:
            with self.assertRaises(OSError) as error:
                os.fstat(fd)
            self.assertEqual(error.exception.errno, errno.EBADF)
