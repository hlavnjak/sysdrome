"""M2: whitelisting by process name."""

import os

from conftest import run_as

SH = "/bin/sh"
NAME = "sd-test-term"          # a "terminal" nobody else is called
WL = f'[whitelist]\nnames = ["{NAME}"]\n'


def shell(marker):
    return [SH, "-c", f"true #{marker}"]


def test_whitelist_caller(start_agent, marker):
    agent = start_agent(config=WL + "ancestor_depth = 0\n")

    run_as(NAME, shell(marker))
    run_as("sd-test-other", shell(marker + "-other"))

    records = agent.final_records()
    assert agent.marked(marker + "-other"), "a non-whitelisted caller is reported"
    assert [r for r in agent.marked(marker) if r["caller_comm"] == NAME] == []
    stats = records[-1]
    assert stats["type"] == "stats" and stats["whitelisted"] >= 1


def test_whitelist_caller_paranoid(start_agent, marker):
    agent = start_agent("paranoid", config=WL)

    run_as(NAME, shell(marker))
    rec = agent.wait_for_marked(marker, exe=SH)

    assert rec["whitelisted"] is True
    assert rec["whitelisted_by"]["comm"] == NAME
    assert rec["rules"] == ["shell-exec"]
    assert rec["severity"] == "info"


def test_whitelist_ancestor(start_agent, marker):
    agent = start_agent(config=WL)

    # helper (whitelisted name) -> env -> sh: the shell's caller is "env".
    run_as(NAME, ["env", *shell(marker)])

    assert agent.final_marked(marker) == []


def test_whitelist_depth_zero(start_agent, marker):
    agent = start_agent(config=WL + "ancestor_depth = 0\n")

    run_as(NAME, ["env", *shell(marker)])
    rec = agent.wait_for_marked(marker)

    assert rec["caller_comm"] == "env"
    assert rec["ancestors"][0]["comm"] == NAME
    assert rec["whitelisted"] is False


def test_whitelist_verify_exe(start_agent, marker):
    # The name is right but the executable behind it is python: forged.
    agent = start_agent(config=WL + 'verify_exe = true\npaths = ["/usr/bin/alacritty"]\n')

    run_as(NAME, shell(marker))
    rec = agent.wait_for_marked(marker)

    assert rec["caller_comm"] == NAME
    assert rec["whitelisted"] is False


def test_whitelist_verify_exe_genuine(start_agent, marker):
    # The helper runs under the same interpreter binary as this test. It has
    # to outlive the agent's look at /proc/<pid>/exe: a process that is gone
    # cannot be verified and would (correctly) not count.
    exe = os.readlink("/proc/self/exe")
    agent = start_agent(config=WL + f'verify_exe = true\npaths = ["{exe}"]\n')

    run_as(NAME, shell(marker), linger=1.0)

    assert agent.final_marked(marker) == []
