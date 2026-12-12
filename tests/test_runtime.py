"""M2: reload, flood control, replay, configuration checking."""

import json
import subprocess

from conftest import run_as

SH = "/bin/sh"
NAME = "sd-test-term"


def shell(marker):
    return [SH, "-c", f"true #{marker}"]


def test_reload(start_agent, marker):
    agent = start_agent()

    run_as(NAME, shell(marker + "-1"))
    agent.wait_for_marked(marker + "-1")

    answer = agent.reload(f'[whitelist]\nnames = ["{NAME}"]')
    assert answer["type"] == "config_reloaded"
    assert answer["mode"] == "normal"

    run_as(NAME, shell(marker + "-2"))

    # An invalid file is rejected as a whole; the whitelist stays in force.
    answer = agent.reload('mode = "paranoid"\n[whitelist]\nnames = ["a-name-that-is-far-too-long"]',
                          raw=True)
    assert answer["type"] == "error"
    assert "a-name-that-is-" in answer["message"]

    run_as(NAME, shell(marker + "-3"))
    subprocess.run(shell(marker + "-4"), check=True)   # not whitelisted
    agent.wait_for_marked(marker + "-4")

    agent.final_records()
    assert agent.marked(marker + "-2") == []
    assert agent.marked(marker + "-3") == []
    assert all(r["mode"] == "normal" for r in agent.marked(marker))


def test_reload_switches_mode(start_agent, marker):
    agent = start_agent()
    assert agent.reload(f'mode = "paranoid"\n[log]\nfile = "{agent.log_path}"\n',
                        raw=True)["mode"] == "paranoid"

    subprocess.run(["/bin/true", marker], check=True)
    assert agent.wait_for_marked(marker)["rules"] == []


def test_flood_control(start_agent, marker):
    agent = start_agent(config="[flood]\nburst = 3\nper_second = 0.01\n")

    for _ in range(10):
        subprocess.run(shell(marker), check=True)

    records = agent.final_records()
    assert len(agent.marked(marker)) == 3
    mine = [r for r in records if r["type"] == "suppressed" and r["exe"] == SH
            and r["caller_comm"] == agent.marked(marker)[0]["caller_comm"]]
    assert len(mine) == 1
    assert mine[0]["count"] == 7
    assert mine[0]["rules"] == ["shell-exec"]
    assert records[-1]["suppressed"] >= 7


def test_replay(agent_binary, tmp_path):
    """The decision pipeline without the kernel: no privileges involved."""
    events = [
        {"pid": 1, "filename": "/usr/bin/ls", "argv": ["ls"], "caller_comm": "bash"},
        {"pid": 2, "filename": "/bin/sh", "argv": ["sh", "-c", "id"], "caller_comm": "nginx",
         "ancestors": [{"pid": 900, "comm": "nginx"}, {"pid": 1, "comm": "systemd"}]},
        {"pid": 3, "filename": "/bin/bash", "argv": ["bash"], "caller_comm": "alacritty",
         "ancestors": [{"pid": 800, "comm": "alacritty"}]},
        {"pid": 4, "filename": "/bin/bash", "argv": ["bash", "-i"], "caller_comm": "alacritty",
         "stdio": [{"proto": 6, "cookie": 77, "local": "10.0.0.5:51822",
                    "remote": "203.0.113.9:4444"}] * 3,
         "conns": [{"proto": 6, "cookie": 12, "dir": "in", "ts_ns": 1,
                    "local": "10.0.0.5:22", "remote": "198.51.100.7:50000"}]},
        {"pid": 5, "filename": "/dev/fd/3", "argv": ["x"], "fileless": True},
    ]
    replay = tmp_path / "events.jsonl"
    replay.write_text("# recorded events\n" + "\n".join(json.dumps(e) for e in events) + "\n")
    config = tmp_path / "sysdrome.toml"

    def run(text):
        config.write_text(text)
        out = subprocess.run([str(agent_binary), "--config", str(config), "--replay", str(replay)],
                             capture_output=True, text=True, check=True)
        return [json.loads(line) for line in out.stdout.splitlines()]

    # By default only matches that some connection can be blamed for.
    records = run('[whitelist]\nnames = ["alacritty"]\n')
    assert records[0]["report_unattributed"] is False
    assert [r["pid"] for r in records if r["type"] == "exec"] == [4]
    stats = records[-1]
    assert (stats["seen"], stats["reported"], stats["whitelisted"], stats["unattributed"]) == (5, 1, 1, 2)

    records = run('report_unattributed = true\n[whitelist]\nnames = ["alacritty"]\n')
    assert records[0]["type"] == "start" and records[0]["source"] == "replay"
    assert records[0]["report_unattributed"] is True
    execs = {r["pid"]: r for r in records if r["type"] == "exec"}
    assert sorted(execs) == [2, 4, 5]
    assert execs[2]["rules"] == ["shell-exec", "service-spawns-shell"]
    assert execs[2]["severity"] == "critical"
    assert execs[4]["rules"] == ["shell-exec", "stdio-socket", "revshell-argv"]
    assert execs[4]["whitelisted"] is True and execs[4]["severity"] == "critical"
    assert [(c["confidence"], c["reason"], c["remote"], c["cookie"]) for c in execs[4]["connections"]] == [
        ("high", "stdio", "203.0.113.9:4444", 77),
        ("medium", "lineage", "198.51.100.7:50000", 12),
    ]
    assert execs[2]["connections"] == []
    assert execs[5]["rules"] == ["exec-fileless"]
    stats = records[-1]
    assert (stats["seen"], stats["reported"], stats["whitelisted"], stats["unattributed"]) == (5, 3, 1, 0)


def test_check_config(agent_binary, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text('mode = "paranoid"\n')
    bad = tmp_path / "bad.toml"
    bad.write_text('[[rule]]\nid = "x"\nseverity = "warning"\nwhen = { argv_regex = "(" }\n')

    ok = subprocess.run([str(agent_binary), "--check-config", "--config", str(good)],
                        capture_output=True, text=True)
    assert ok.returncode == 0 and "OK" in ok.stdout

    fail = subprocess.run([str(agent_binary), "--check-config", "--config", str(bad)],
                          capture_output=True, text=True)
    assert fail.returncode == 1
    assert 'rule "x"' in fail.stderr and "argv_regex" in fail.stderr
