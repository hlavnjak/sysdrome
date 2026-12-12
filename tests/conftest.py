"""System-test harness for sysdromed.

The agent loads BPF programs, so it must be able to do that: run the suite as
root, or give the binary the capabilities once after each build:

    cargo build --release --workspace
    sudo setcap cap_bpf,cap_perfmon+ep target/release/sysdromed
    pytest tests

Set SYSDROME_BIN to test a binary somewhere else.
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO / "target" / "release" / "sysdromed"

START_TIMEOUT = 10.0
EVENT_TIMEOUT = 5.0


class Agent:
    """A running sysdromed and a reader for its JSON-lines log."""

    def __init__(self, binary: Path, workdir: Path, mode: str, config: str,
                 report_unattributed: bool = True):
        self.log_path = workdir / "events.jsonl"
        self.stderr_path = workdir / "stderr.txt"
        self.config_path = workdir / "sysdrome.toml"
        self._mode = mode
        self._report_unattributed = report_unattributed
        self.write_config(config)
        self._stderr = open(self.stderr_path, "wb")
        self.proc = subprocess.Popen(
            [str(binary), "--config", str(self.config_path)],
            stdout=subprocess.DEVNULL,
            stderr=self._stderr,
        )
        self._records = []
        self._offset = 0
        self._partial = b""

    # -- configuration ----------------------------------------------------

    def write_config(self, extra: str, raw: bool = False):
        """Replace the config file. `extra` is TOML that follows the mode and
        log settings; with `raw` it is the whole file."""
        unattributed = "true" if self._report_unattributed else "false"
        text = extra if raw else (
            f'mode = "{self._mode}"\nreport_unattributed = {unattributed}\n'
            f'{extra}\n[log]\nfile = "{self.log_path}"\n')
        self.config_path.write_text(text)

    def reload(self, extra: str, raw: bool = False):
        """Rewrite the config, SIGHUP, and return the agent's answer: the
        `config_reloaded` or `error` record."""
        seen = len(self.records())
        self.write_config(extra, raw)
        self.proc.send_signal(signal.SIGHUP)
        self.wait_for(lambda r: r["type"] in ("config_reloaded", "error"),
                      what="reload result", skip=seen)
        return next(r for r in self._records[seen:]
                    if r["type"] in ("config_reloaded", "error"))

    # -- log reading -------------------------------------------------------

    def _poll(self):
        """Read whatever complete lines were appended since the last call."""
        if not self.log_path.exists():
            return
        with open(self.log_path, "rb") as f:
            f.seek(self._offset)
            data = f.read()
        self._offset += len(data)
        *lines, self._partial = (self._partial + data).split(b"\n")
        self._records.extend(json.loads(line) for line in lines if line)

    def records(self):
        self._poll()
        return list(self._records)

    def wait_for(self, predicate, timeout=EVENT_TIMEOUT, what="record", skip=0):
        """First record satisfying `predicate`, ignoring the first `skip`
        records; fails the test on timeout."""
        deadline = time.monotonic() + timeout
        while True:
            for rec in self.records()[skip:]:
                if predicate(rec):
                    return rec
            if self.proc.poll() is not None:
                pytest.fail(f"sysdromed exited with {self.proc.returncode} "
                            f"while waiting for {what}:\n{self.stderr()}")
            if time.monotonic() >= deadline:
                pytest.fail(f"no {what} within {timeout}s; "
                            f"{len(self._records)} records in the log")
            time.sleep(0.02)

    def exec_records(self, pid):
        return [r for r in self.records() if r["type"] == "exec" and r["pid"] == pid]

    @staticmethod
    def _is_marked(rec, marker, exe):
        return (rec["type"] == "exec" and any(marker in a for a in rec["argv"])
                and (exe is None or rec["exe"] == exe))

    def marked(self, marker, exe=None):
        """Exec records whose argv contains `marker` (and, if given, whose
        executable is `exe`)."""
        return [r for r in self.records() if self._is_marked(r, marker, exe)]

    def wait_for_marked(self, marker, exe=None, **kw):
        return self.wait_for(lambda r: self._is_marked(r, marker, exe),
                             what=f"exec record containing {marker}", **kw)

    def final_records(self):
        """Stop the agent and return everything it logged. On SIGTERM the
        agent drains the ring buffer, so every exec that happened before this
        call has been judged: the way to assert that something was *not*
        reported."""
        assert self.stop() == 0, self.stderr()
        return self.records()

    def final_marked(self, marker, exe=None):
        self.final_records()
        return self.marked(marker, exe)

    def wait_for_exec(self, pid, **kw):
        return self.wait_for(lambda r: r["type"] == "exec" and r["pid"] == pid,
                             what=f"exec record for pid {pid}", **kw)

    # -- lifecycle ---------------------------------------------------------

    def stderr(self):
        if not self._stderr.closed:
            self._stderr.flush()
        return self.stderr_path.read_text(errors="replace")

    def wait_started(self):
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline:
            if any(r["type"] == "start" for r in self.records()):
                return
            if self.proc.poll() is not None:
                pytest.fail(
                    f"sysdromed failed to start (exit {self.proc.returncode}). "
                    f"It needs root or cap_bpf,cap_perfmon — see tests/conftest.py.\n"
                    f"{self.stderr()}")
            time.sleep(0.02)
        self.stop()
        pytest.fail(f"sysdromed wrote no start record within {START_TIMEOUT}s:\n{self.stderr()}")

    def stop(self):
        """SIGTERM the agent and return its exit code."""
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if not self._stderr.closed:
            self._stderr.close()
        return self.proc.returncode


@pytest.fixture(scope="session")
def agent_binary():
    binary = Path(os.environ.get("SYSDROME_BIN", DEFAULT_BIN))
    if not binary.is_file():
        pytest.fail(f"{binary} not found: run `cargo build --release --workspace` first "
                    f"(as your own user, not under sudo)")
    return binary


@pytest.fixture
def start_agent(agent_binary, tmp_path):
    """Factory: start_agent(mode="normal", config="") -> Agent that is attached
    and ready. `config` is extra TOML (whitelist, rules, ...).

    Most tests exec things locally, with no connection behind them, so the
    agent is told to report those too. Pass `report_unattributed=False` for
    the agent's default, which drops them."""
    agents = []

    def _start(mode="normal", config="", report_unattributed=True):
        workdir = tmp_path / f"agent{len(agents)}"
        workdir.mkdir()
        agent = Agent(agent_binary, workdir, mode, config, report_unattributed)
        agents.append(agent)
        agent.wait_started()
        return agent

    yield _start
    for agent in agents:
        agent.stop()


HELPERS = Path(__file__).resolve().parent / "helpers"


def run_as(comm, argv, linger=0.0):
    """Run argv as a child of a process that has renamed itself to `comm`.
    With `linger`, that process stays alive for so many seconds afterwards."""
    subprocess.run([sys.executable, str(HELPERS / "rename_and_exec.py"), comm, str(linger), *argv],
                   check=True)


@pytest.fixture
def scratch_dir():
    """A directory that is not under /tmp (so exec-from-writable stays out of
    the way) and is removed afterwards."""
    base = REPO / "target"
    try:
        base.mkdir(exist_ok=True)
        path = Path(tempfile.mkdtemp(dir=base, prefix="systest-"))
    except OSError:
        # The tree may not be writable (the kernel matrix VM on old kernels):
        # /run is outside the writable-directory rule as well.
        path = Path(tempfile.mkdtemp(dir="/run", prefix="systest-"))
    yield path
    shutil.rmtree(path)


NET_EXEC = [sys.executable, str(HELPERS / "net_exec.py")]


def endpoint(addr):
    """A socket address the way the agent prints it."""
    host, port = addr[0], addr[1]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@contextmanager
def served(mode, marker, host="127.0.0.1", comm=None):
    """Run the helper in a server mode and connect to it. Yields the client
    socket, which stays open until the block ends."""
    cmd = [*NET_EXEC, "--host", host, *(["--comm", comm] if comm else []), mode, marker]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as server:
        word, port = server.stdout.readline().split()
        assert word == "LISTEN"
        with socket.create_connection((host, int(port))) as client:
            yield client
            assert server.wait(timeout=10) == 0


class IpcClient:
    """A consumer of the agent's event socket."""

    def __init__(self, path, timeout=EVENT_TIMEOUT):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self._file = self.sock.makefile("rb")

    def recv(self):
        """Next record, or None once the agent has closed the connection."""
        line = self._file.readline()
        return json.loads(line) if line else None

    def send(self, obj):
        self.sock.sendall(json.dumps(obj).encode() + b"\n")

    def subscribe(self, **filters):
        """Set a filter and wait until it is in force. Returns the records
        that were delivered before that, and the acknowledgement."""
        self.send({"type": "subscribe", **filters})
        before = []
        while (rec := self.recv())["type"] != "subscribed":
            before.append(rec)
        return before, rec

    def recv_until(self, predicate):
        """Records up to and including the first satisfying `predicate`."""
        out = []
        while True:
            rec = self.recv()
            assert rec is not None, "connection closed before the expected record"
            out.append(rec)
            if predicate(rec):
                return out

    def recv_all(self):
        """Everything until the agent closes the connection."""
        out = []
        while (rec := self.recv()) is not None:
            out.append(rec)
        return out

    def close(self):
        self._file.close()
        self.sock.close()


@pytest.fixture
def ipc_socket():
    """A socket path short enough for sun_path (pytest's tmp_path is not)."""
    path = Path(tempfile.mkdtemp(prefix="sd-", dir="/tmp"))
    yield path / "events.sock"
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def marker():
    """Unique string to put in argv so a test can recognise its own exec."""
    return f"sysdrome-test-{uuid.uuid4().hex}"
