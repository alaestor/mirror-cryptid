import errno
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptid import fd_paths


class PipePaths(unittest.TestCase):
    def test_child_can_read_exact_bytes_by_path(self):
        with fd_paths.substitute(["--input={old}"], {"{old}": "maybe sensitive"}) as (
            argv,
            fds,
        ):
            received = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    "import sys; print(open(sys.argv[1]).read())",
                    argv[0].removeprefix("--input="),
                ],
                pass_fds=fds,
            )
        self.assertEqual(received, b"maybe sensitive\n")
        self.assert_closed(fds)

    def test_a_failed_second_write_closes_every_allocated_descriptor(self):
        real_pipe = os.pipe
        real_write = os.write
        allocated = []

        def pipe():
            ends = real_pipe()
            allocated.extend(ends)
            return ends

        def write(fd, blob):
            if blob == b"second":
                raise OSError("injected pipe failure")
            return real_write(fd, blob)

        with (
            patch.object(os, "pipe", side_effect=pipe),
            patch.object(os, "write", side_effect=write),
            self.assertRaisesRegex(OSError, "injected pipe failure"),
            fd_paths.paths(b"first", b"second"),
        ):
            self.fail("no pipe paths should be exposed after a failed write")
        self.assert_closed(allocated)

    def assert_closed(self, fds):
        for fd in fds:
            with self.assertRaises(OSError) as error:
                os.fstat(fd)
            self.assertEqual(error.exception.errno, errno.EBADF)
