#!/usr/bin/env python3
"""Stand-in for a program that dies of a signal, or nearly does.

    crash.py [--serve [--before N]] ACTION

Prints "PID <pid>" for the process that performs ACTION (and "TID <tid>" for
the thread, where that is not the main one), then performs it:

    segv      read address 0: the kernel raises SIGSEGV
    abort     abort(): the process sends itself SIGABRT
    thread    like segv, from a second thread
    handled   send itself SIGSEGV with a handler installed, then exit 0
    sleep     wait to be killed from outside

With --serve the process first listens on an ephemeral port of 127.0.0.1,
prints "LISTEN <port>", accepts one connection, and performs ACTION in a
forked child (what a fork-per-connection server does). It exits 0 once the
child is gone. With --before N it first serves N connections to their end:
it waits for the client to close each, closes its own end and prints "ENDED".

No core is dumped: the core size limit is set to 0.
"""

import argparse
import ctypes
import os
import resource
import signal
import socket
import sys
import threading
import time


def say(text):
    print(text, flush=True)


def segv():
    ctypes.string_at(0)


def thread():
    def run():
        say(f"TID {threading.get_native_id()}")
        segv()

    t = threading.Thread(target=run)
    t.start()
    t.join()


def handled():
    caught = []
    signal.signal(signal.SIGSEGV, lambda signo, frame: caught.append(signo))
    os.kill(os.getpid(), signal.SIGSEGV)
    assert caught == [signal.SIGSEGV]


PR_SET_DUMPABLE = 4

ACTIONS = {
    "segv": segv,
    "abort": os.abort,
    "thread": thread,
    "handled": handled,
    "sleep": lambda: time.sleep(30),
}


def act(action):
    say(f"PID {os.getpid()}")
    ACTIONS[action]()


def serve(action, before):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        say(f"LISTEN {listener.getsockname()[1]}")
        for _ in range(before):
            ended, _ = listener.accept()
            while ended.recv(4096):
                pass
            ended.close()
            say("ENDED")
        conn, _ = listener.accept()
    if before:
        # The last segments of a closing connection may still be under way.
        time.sleep(0.2)
    pid = os.fork()
    if pid == 0:
        try:
            act(action)
        finally:
            os._exit(0)
    os.waitpid(pid, 0)
    conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--before", type=int, default=0)
    parser.add_argument("action", choices=sorted(ACTIONS))
    args = parser.parse_args()

    # No core dump: the tests expect core_dumped to be false. The limit alone
    # is not enough, as the kernel ignores it when core_pattern is a pipe
    # (apport on Ubuntu, systemd-coredump); a process that is not dumpable is
    # never dumped. Children forked for a connection inherit both.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE)")
    if args.serve:
        serve(args.action, args.before)
    else:
        act(args.action)


if __name__ == "__main__":
    sys.exit(main())
