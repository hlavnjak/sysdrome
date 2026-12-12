#!/usr/bin/env python3
"""Stand-in for a network service that ends up running a shell.

    net_exec.py [--comm NAME] [--host ADDR] [--port N] [--before N] [--after N]
                MODE MARKER

Server modes listen on an ephemeral port of ADDR, print "LISTEN <port>",
accept one connection and then run `sh -c 'true #MARKER'`:

    stdio        fork; the child makes the connection its stdin/stdout/stderr
                 and execs (what a bind shell or inetd-style service does)
    lineage      fork; the child execs without the socket, which is
                 close-on-exec (what a web server running a command does)
    double-fork  like lineage, but through setsid and a second fork, so the
                 shell is no longer a descendant of the server
    ended        like lineage, but only after the connection has ended: the
                 server waits for the client to close or reset it and closes
                 its own end first

With --before N and --after N the server also serves N connections to their
end before, respectively after, accepting the one above: it waits for the
client to close each, closes its own end and prints "ENDED".

Client modes talk to ADDR:PORT and then exec the shell in place:

    outbound     connect over TCP; the socket is close-on-exec
    udp          connect a UDP socket, send one datagram so the peer learns
                 our address, and make the socket stdin
"""

import argparse
import ctypes
import os
import socket
import sys
import time

PR_SET_NAME = 15


def family_of(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def exec_shell(marker):
    os.execv("/bin/sh", ["/bin/sh", "-c", f"true #{marker}"])


def in_child(action):
    """Fork, run `action` (which execs) in the child, wait for it."""
    pid = os.fork()
    if pid == 0:
        try:
            action()
        finally:
            os._exit(127)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def wait_for_end(conn):
    """Wait until the client has closed or reset `conn`, then close it."""
    try:
        while conn.recv(4096):
            pass
    except ConnectionResetError:
        pass
    conn.close()


def serve(args):
    def serve_to_end(listener, count):
        for _ in range(count):
            wait_for_end(listener.accept()[0])
            print("ENDED", flush=True)

    with socket.socket(family_of(args.host), socket.SOCK_STREAM) as listener:
        listener.bind((args.host, 0))
        listener.listen(8)
        print(f"LISTEN {listener.getsockname()[1]}", flush=True)
        serve_to_end(listener, args.before)
        conn, _ = listener.accept()
        serve_to_end(listener, args.after)

    if args.mode == "ended":
        wait_for_end(conn)
    if args.mode == "ended" or args.before or args.after:
        # The last segments of a closing connection may still be under way.
        time.sleep(0.2)

    def stdio():
        for fd in (0, 1, 2):
            os.dup2(conn.fileno(), fd)
        exec_shell(args.marker)

    def lineage():
        exec_shell(args.marker)     # conn is not inheritable: closed by exec

    def double_fork():
        os.setsid()
        if os.fork() == 0:
            exec_shell(args.marker)
        os._exit(0)

    action = {"stdio": stdio, "lineage": lineage, "double-fork": double_fork,
              "ended": lineage}[args.mode]
    code = in_child(action)
    conn.close()
    return code


def outbound(args):
    conn = socket.create_connection((args.host, args.port))
    assert not conn.get_inheritable()
    exec_shell(args.marker)


def udp(args):
    sock = socket.socket(family_of(args.host), socket.SOCK_DGRAM)
    sock.connect((args.host, args.port))
    sock.send(b"hello")
    os.dup2(sock.fileno(), 0)
    exec_shell(args.marker)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--comm")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--before", type=int, default=0)
    parser.add_argument("--after", type=int, default=0)
    parser.add_argument("mode", choices=["stdio", "lineage", "double-fork", "ended",
                                         "outbound", "udp"])
    parser.add_argument("marker")
    args = parser.parse_args()

    if args.comm:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(PR_SET_NAME, args.comm.encode(), 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NAME)")

    if args.mode == "outbound":
        return outbound(args)
    if args.mode == "udp":
        return udp(args)
    return serve(args)


if __name__ == "__main__":
    sys.exit(main())
