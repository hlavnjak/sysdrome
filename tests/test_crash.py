"""M6: processes killed by a fault, and the connection they had."""

import signal
import socket
import subprocess
import sys
from contextlib import contextmanager

from conftest import HELPERS, IpcClient, endpoint
from test_attribution import check_inbound

CRASH = [sys.executable, str(HELPERS / "crash.py")]
ENABLED = "[crash]\nenabled = true\n"


def read_tagged(proc, tag):
    """The number on the helper's next output line, which must be `tag`."""
    word, value = proc.stdout.readline().split()
    assert word == tag
    return int(value)


def crash(action):
    """Run the helper, which performs `action` in its own process. Returns
    the Popen object once the process is gone; its pid is the one to look
    for."""
    proc = subprocess.Popen([*CRASH, action], stdout=subprocess.PIPE, text=True)
    assert read_tagged(proc, "PID") == proc.pid
    proc.wait(timeout=10)
    return proc


@contextmanager
def crash_served(action, ended=None):
    """Run the helper as a server, connect, and let the child it forks for
    the connection perform `action`. Yields the client socket and the
    child's pid. With a list as `ended`, a connection is made and brought to
    its end first, and the address its client had is appended to the list."""
    cmd = [*CRASH, "--serve", *(["--before", "1"] if ended is not None else []), action]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as server:
        port = read_tagged(server, "LISTEN")
        if ended is not None:
            with socket.create_connection(("127.0.0.1", port)) as earlier:
                ended.append(endpoint(earlier.getsockname()))
            assert server.stdout.readline().strip() == "ENDED"
        with socket.create_connection(("127.0.0.1", port)) as client:
            pid = read_tagged(server, "PID")
            assert server.wait(timeout=10) == 0
            yield client, pid


def wait_for_crash(agent, pid):
    return agent.wait_for(lambda r: r["type"] == "crash" and r["pid"] == pid,
                          what=f"crash record for pid {pid}")


def crashes(records):
    return [r for r in records if r["type"] == "crash"]


def test_crash_local(start_agent):
    agent = start_agent(config=ENABLED, report_unattributed=False)
    assert agent.records()[0]["crash"] == "on"

    proc = crash("segv")
    assert proc.returncode == -signal.SIGSEGV
    rec = wait_for_crash(agent, proc.pid)

    assert (rec["signal"], rec["signo"]) == ("SIGSEGV", signal.SIGSEGV)
    assert (rec["si_code"], rec["cause"]) == (1, "SEGV_MAPERR")
    assert rec["fault_addr"] == "0x0"
    assert int(rec["pc"], 16) > 0
    assert rec["tid"] == proc.pid, "the main thread faulted"
    assert rec["core_dumped"] is False
    assert rec["severity"] == "warning"
    assert rec["comm"].startswith("python")
    assert rec["ancestors"]
    # Reported although nobody can be blamed, even with the agent's default
    # of dropping unattributed execs.
    assert rec["connections"] == []

    stats = agent.final_records()[-1]
    assert stats["crashes_seen"] >= 1 and stats["crashes_reported"] >= 1


def test_crash_fork_server(start_agent):
    agent = start_agent(config=ENABLED)

    with crash_served("segv") as (client, pid):
        rec = wait_for_crash(agent, pid)

        assert rec["signal"] == "SIGSEGV"
        assert len(rec["connections"]) == 1
        check_inbound(rec["connections"][0], client, "medium", "lineage")


def test_crash_ended_connection_ranks_below_open(start_agent):
    agent = start_agent(config=ENABLED)

    ended = []
    with crash_served("segv", ended) as (client, pid):
        rec = wait_for_crash(agent, pid)

        assert len(rec["connections"]) == 2
        check_inbound(rec["connections"][0], client, "medium", "lineage")
        old = rec["connections"][1]
        assert (old["confidence"], old["reason"], old["closed"]) == ("low", "lineage", True)
        assert [old["remote"]] == ended


def test_crash_abort(start_agent):
    agent = start_agent(config=ENABLED)

    with crash_served("abort") as (client, pid):
        rec = wait_for_crash(agent, pid)

        assert (rec["signal"], rec["cause"]) == ("SIGABRT", "SI_TKILL")
        assert "fault_addr" not in rec
        check_inbound(rec["connections"][0], client, "medium", "lineage")


def test_crash_threads(start_agent):
    agent = start_agent(config=ENABLED)

    proc = subprocess.Popen([*CRASH, "thread"], stdout=subprocess.PIPE, text=True)
    assert read_tagged(proc, "PID") == proc.pid
    tid = read_tagged(proc, "TID")
    assert proc.wait(timeout=10) == -signal.SIGSEGV
    rec = wait_for_crash(agent, proc.pid)

    assert tid != proc.pid
    assert rec["tid"] == tid
    assert rec["comm"].startswith("python"), "the name is the process's, not the thread's"
    assert len([r for r in crashes(agent.final_records()) if r["pid"] == proc.pid]) == 1


def test_crash_handled(start_agent):
    agent = start_agent(config=ENABLED)

    proc = crash("handled")
    assert proc.returncode == 0

    assert [r for r in crashes(agent.final_records()) if r["pid"] == proc.pid] == []


def test_crash_external_kill(start_agent):
    agent = start_agent(config=ENABLED)

    proc = subprocess.Popen([*CRASH, "sleep"], stdout=subprocess.PIPE, text=True)
    assert read_tagged(proc, "PID") == proc.pid
    proc.send_signal(signal.SIGSEGV)
    assert proc.wait(timeout=10) == -signal.SIGSEGV

    assert [r for r in crashes(agent.final_records()) if r["pid"] == proc.pid] == []


def test_crash_signal_selection(start_agent):
    agent = start_agent(config='[crash]\nenabled = true\nsignals = ["SIGABRT"]\nseverity = "critical"\n')

    segv = crash("segv")
    abort = crash("abort")
    rec = wait_for_crash(agent, abort.pid)

    assert rec["severity"] == "critical"
    assert [r["pid"] for r in crashes(agent.final_records()) if r["pid"] in (segv.pid, abort.pid)] == [abort.pid]


def test_crash_whitelist(start_agent):
    # This test process is an ancestor of the helper.
    comm = open("/proc/self/comm").read().strip()
    agent = start_agent(config=f'{ENABLED}[whitelist]\nnames = ["{comm}"]\n')

    proc = crash("segv")

    records = agent.final_records()
    assert [r for r in crashes(records) if r["pid"] == proc.pid] == []
    assert records[-1]["whitelisted"] >= 1


def test_crash_disabled_by_default(start_agent):
    agent = start_agent()
    assert agent.records()[0]["crash"] == "off"

    crash("segv")

    records = agent.final_records()
    assert crashes(records) == []
    assert records[-1]["crashes_seen"] == 0


def test_crash_without_attribution(start_agent):
    agent = start_agent(config=f"{ENABLED}[bpf]\nattribution = false\n")
    start = agent.records()[0]
    assert (start["attribution"], start["crash"]) == ("off", "on")

    with crash_served("segv") as (_, pid):
        rec = wait_for_crash(agent, pid)

    assert rec["connections"] == []


def test_crash_ipc_filters(start_agent, ipc_socket):
    agent = start_agent(config=f'{ENABLED}[ipc]\nenabled = true\nsocket = "{ipc_socket}"\n')
    client = IpcClient(ipc_socket)
    assert client.recv()["type"] == "hello"
    client.subscribe(with_connections=True)

    local = crash("segv")
    with crash_served("segv") as (_, pid):
        wait_for_crash(agent, pid)
    wait_for_crash(agent, local.pid)

    agent.stop()
    got = crashes(client.recv_all())
    client.close()
    assert pid in [r["pid"] for r in got]
    assert local.pid not in [r["pid"] for r in got]
