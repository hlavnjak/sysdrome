"""M1: exec capture, the built-in shell rule, and paranoid mode."""

import os
import subprocess
from pathlib import Path

TRUE = "/bin/true"
SH = "/bin/sh"


def own_comm():
    return Path("/proc/self/comm").read_text().rstrip("\n")


def run(argv):
    """Run argv to completion and return the pid it ran as."""
    proc = subprocess.Popen(argv)
    assert proc.wait() == 0
    return proc.pid


def test_shell_reported(start_agent, marker):
    agent = start_agent("normal")
    argv = [SH, "-c", f"true #{marker}"]

    pid = run(argv)
    rec = agent.wait_for_exec(pid)

    assert rec["rules"] == ["shell-exec"]
    assert rec["severity"] == "warning"
    assert rec["mode"] == "normal"
    assert rec["exe"] == SH
    assert rec["argv"] == argv
    assert rec["argv_truncated"] is False
    assert rec["uid"] == os.getuid()
    assert rec["euid"] == os.geteuid()
    assert rec["ppid"] == os.getpid()
    assert rec["caller_comm"] == own_comm()
    assert rec["ancestors"][0] == {"pid": os.getpid(), "comm": own_comm()}
    assert rec["ancestors"][1]["pid"] == os.getppid()
    assert rec["whitelisted"] is False
    assert rec["connections"] == []
    assert len(agent.exec_records(pid)) == 1


def test_benign_not_reported(start_agent, marker):
    agent = start_agent("normal")

    benign_pid = run([TRUE, marker])
    # Events are delivered in order, so once this later shell exec has been
    # logged, the agent has already seen and judged the benign one.
    sentinel_pid = run([SH, "-c", f"true #{marker}"])
    agent.wait_for_exec(sentinel_pid)

    assert agent.exec_records(benign_pid) == []
    assert not any(marker in " ".join(r.get("argv", []))
                   for r in agent.records() if r.get("pid") != sentinel_pid)


def test_paranoid_reports_all(start_agent, marker):
    agent = start_agent("paranoid")

    pid = run([TRUE, marker])
    rec = agent.wait_for_exec(pid)

    assert rec["rules"] == []
    assert rec["severity"] == "info"
    assert rec["mode"] == "paranoid"
    assert rec["exe"] == TRUE
    assert rec["argv"] == [TRUE, marker]
    assert rec["comm"] == "true"
    assert rec["caller_comm"] == own_comm()

    # A shell is still classified in paranoid mode.
    sh_pid = run([SH, "-c", f"true #{marker}"])
    assert agent.wait_for_exec(sh_pid)["rules"] == ["shell-exec"]


def test_clean_shutdown_writes_stats(start_agent, marker):
    agent = start_agent("paranoid")
    pid = run([TRUE, marker])
    agent.wait_for_exec(pid)

    assert agent.stop() == 0

    stats = [r for r in agent.records() if r["type"] == "stats"]
    assert len(stats) == 1
    assert stats[0]["lost"] == 0
    assert stats[0]["errors"] == 0
    assert stats[0]["reported"] == stats[0]["seen"] >= 1
