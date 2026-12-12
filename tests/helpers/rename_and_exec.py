#!/usr/bin/env python3
"""Rename this process (as any process may: prctl PR_SET_NAME), then run a
command as its child and wait for it.

    rename_and_exec.py <comm> <linger-seconds> <argv...>

The child is forked from the renamed process, so the kernel sees an exec
called by `comm`, with `comm` as its parent. The renamed process stays alive
for <linger-seconds> after the command has finished.
"""

import ctypes
import subprocess
import sys
import time

PR_SET_NAME = 15


def main():
    comm, linger, argv = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NAME, comm.encode(), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NAME)")
    code = subprocess.run(argv).returncode
    time.sleep(linger)
    return code


if __name__ == "__main__":
    sys.exit(main())
