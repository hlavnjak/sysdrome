"""M2: the built-in rules against real execs."""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

TRUE = "/bin/true"
SH = "/bin/sh"


def test_script_interp(start_agent, marker, scratch_dir):
    script = scratch_dir / "job"
    script.write_text("#!/bin/sh\ntrue\n")
    script.chmod(0o755)
    agent = start_agent()

    subprocess.run([str(script), marker], check=True)
    rec = agent.wait_for_marked(marker)

    assert rec["exe"] == str(script)
    assert rec["interp"] == SH
    assert rec["comm"] == "job"
    assert rec["rules"] == ["shell-exec"]
    assert rec["argv"] == [SH, str(script), marker]


def test_symlinked_shell(start_agent, marker, scratch_dir):
    link = scratch_dir / "innocent"
    link.symlink_to(SH)
    agent = start_agent()

    subprocess.run([str(link), "-c", f"true #{marker}"], check=True)
    rec = agent.wait_for_marked(marker)

    assert rec["exe"] == str(link)
    assert rec["comm"] == "innocent"
    assert rec["rules"] == ["shell-exec"], "recognised by inode, not by name"


def test_exec_from_tmp(start_agent, marker):
    workdir = Path(tempfile.mkdtemp(dir="/tmp", prefix="sysdrome-test-"))
    try:
        payload = workdir / "payload"
        shutil.copy(TRUE, payload)
        try:
            subprocess.run([str(payload)], check=True)
        except PermissionError:
            pytest.skip("/tmp is mounted noexec")
        agent = start_agent()

        subprocess.run([str(payload), marker], check=True)
        rec = agent.wait_for_marked(marker)

        assert rec["rules"] == ["exec-from-writable"]
        assert rec["severity"] == "warning"
    finally:
        shutil.rmtree(workdir)


def test_fileless(start_agent, marker):
    # Whitelisted on purpose: exec-fileless ignores the whitelist.
    comm = Path("/proc/self/comm").read_text().strip()
    agent = start_agent(config=f'[whitelist]\nnames = ["{comm}"]')

    fd = os.memfd_create("payload", 0)  # no MFD_CLOEXEC: must survive into the child
    with open(TRUE, "rb") as src:
        os.write(fd, src.read())
    code = "import os, sys; os.execve(int(sys.argv[1]), ['payload', sys.argv[2]], {})"
    try:
        subprocess.run([sys.executable, "-c", code, str(fd), marker], pass_fds=[fd], check=True)
    finally:
        os.close(fd)

    rec = agent.wait_for(lambda r: r["type"] == "exec" and r["argv"] == ["payload", marker],
                         what="fileless exec record")
    assert rec["rules"] == ["exec-fileless"]
    assert rec["severity"] == "critical"
    assert rec["whitelisted"] is True


def test_argv_regex(start_agent, marker):
    agent = start_agent()

    # ':' ignores its arguments: nothing is opened or connected.
    subprocess.run([SH, "-c", f": /dev/tcp/127.0.0.1/9 {marker}"], check=True)
    rec = agent.wait_for_marked(marker)

    assert rec["rules"] == ["shell-exec", "revshell-argv"]
    assert rec["severity"] == "critical"


def test_argv_truncation(start_agent, marker):
    agent = start_agent("paranoid")

    subprocess.run([TRUE, marker, "A" * 8192], check=True)
    rec = agent.wait_for_marked(marker)

    assert rec["argv_truncated"] is True
    assert rec["argv"][:2] == [TRUE, marker]
    assert set(rec["argv"][2]) == {"A"}
    # The agent is still healthy afterwards.
    subprocess.run([TRUE, marker + "-after"], check=True)
    assert agent.wait_for_marked(marker + "-after")["argv_truncated"] is False


def test_custom_rules_replace_builtin(start_agent, marker):
    agent = start_agent(config=f'''
[[rule]]
id = "marked-true"
severity = "notice"
when = {{ exe_name = ["true"], argv_regex = "{marker}" }}
''')

    subprocess.run([SH, "-c", f"true #{marker}-shell"], check=True)
    subprocess.run([TRUE, "unrelated"], check=True)
    subprocess.run([TRUE, marker], check=True)
    rec = agent.wait_for_marked(marker)
    assert rec["rules"] == ["marked-true"]
    assert rec["severity"] == "notice"

    execs = [r for r in agent.final_records() if r["type"] == "exec"]
    assert [r["argv"] for r in execs] == [[TRUE, marker]]
