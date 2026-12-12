"""M4: the event socket for other daemons."""

import grp
import json
import os
import stat
import subprocess

from conftest import IpcClient, served

SH = "/bin/sh"
TRUE = "/bin/true"


def ipc_config(path, extra=""):
    return f'[ipc]\nenabled = true\nsocket = "{path}"\n{extra}'


def shell(marker):
    return [SH, "-c", f"true #{marker}"]


def is_marked(marker):
    return lambda r: r["type"] == "exec" and any(marker in a for a in r["argv"])


def test_ipc_stream_matches_log(start_agent, ipc_socket, marker):
    agent = start_agent(config=ipc_config(ipc_socket))
    client = IpcClient(ipc_socket)

    hello = client.recv()
    assert hello["type"] == "hello"
    assert hello["proto"] == 1
    assert hello["mode"] == "normal"
    assert hello["agent"] == agent.records()[0]["agent"]

    subprocess.run(shell(marker), check=True)
    from_socket = client.recv_until(is_marked(marker))[-1]
    assert from_socket == agent.wait_for_marked(marker)

    # The connection is on record in the log, with who it was.
    event = agent.wait_for(lambda r: r["type"] == "ipc_client", what="ipc_client record")
    assert (event["event"], event["pid"], event["uid"]) == ("connected", os.getpid(), os.getuid())

    # On shutdown the client gets the final statistics, then end of stream.
    assert agent.stop() == 0
    rest = client.recv_all()
    assert rest[-1]["type"] == "stats"
    assert all(r["type"] != "ipc_client" for r in rest), "not echoed to clients"
    client.close()


def test_ipc_handshake_and_filter(start_agent, ipc_socket, marker):
    agent = start_agent(config=ipc_config(ipc_socket))
    client = IpcClient(ipc_socket)
    assert client.recv()["type"] == "hello"

    _, ack = client.subscribe(min_severity="critical")
    assert ack == {"type": "subscribed", "min_severity": "critical", "with_connections": False}

    subprocess.run(shell(marker + "-warning"), check=True)
    subprocess.run([SH, "-c", f": /dev/tcp/127.0.0.1/9 {marker}-critical"], check=True)
    got = client.recv_until(is_marked(marker + "-critical"))

    assert agent.wait_for_marked(marker + "-warning")["severity"] == "warning"   # logged...
    assert not any(is_marked(marker + "-warning")(r) for r in got)               # ...not sent
    assert all(r["severity"] == "critical" for r in got if r["type"] == "exec")
    client.close()


def test_ipc_filter_with_connections(start_agent, ipc_socket, marker):
    start_agent(config=ipc_config(ipc_socket))
    client = IpcClient(ipc_socket)
    client.recv()
    client.subscribe(with_connections=True)

    subprocess.run(shell(marker + "-plain"), check=True)
    with served("stdio", marker + "-net"):
        got = client.recv_until(lambda r: is_marked(marker + "-net")(r) and r["exe"] == SH)

    execs = [r for r in got if r["type"] == "exec"]
    assert all(r["connections"] for r in execs)
    assert not any(is_marked(marker + "-plain")(r) for r in execs)
    assert execs[-1]["connections"][0]["confidence"] == "high"
    client.close()


def test_ipc_bad_request(start_agent, ipc_socket, marker):
    start_agent(config=ipc_config(ipc_socket))
    client = IpcClient(ipc_socket)
    client.recv()

    client.send({"type": "drop_connection", "cookie": 1})
    assert client.recv()["type"] == "error"

    # Still subscribed to everything.
    subprocess.run(shell(marker), check=True)
    client.recv_until(is_marked(marker))
    client.close()


def test_ipc_slow_client(start_agent, ipc_socket, marker):
    total = 3000
    agent = start_agent("paranoid", config=ipc_config(ipc_socket, "queue = 64\n"))
    slow = IpcClient(ipc_socket, timeout=30)
    assert slow.recv()["type"] == "hello"

    # A reference point both sides agree on: while the client is still
    # reading, nothing has been dropped, so from this record on the log and
    # the stream must account for exactly the same records.
    subprocess.run([TRUE, marker + "-first"], check=True)
    slow.recv_until(is_marked(marker + "-first"))
    agent.wait_for_marked(marker + "-first")
    first = next(i for i, r in enumerate(agent.records()) if is_marked(marker + "-first")(r))

    # Now far more reports than the queue and the socket buffer can hold,
    # while the client reads nothing.
    loop = f"i=0; while [ $i -lt {total} ]; do {TRUE}; i=$((i+1)); done"
    subprocess.run([SH, "-c", loop], check=True)
    subprocess.run([TRUE, marker + "-last"], check=True)
    agent.wait_for_marked(marker + "-last")

    # The agent kept up: everything is in the log.
    burst = [r for r in agent.records() if r["type"] == "exec" and r["exe"] == TRUE]
    assert len(burst) >= total + 2

    got = slow.recv_until(is_marked(marker + "-last"))
    assert agent.stop() == 0
    got += slow.recv_all()
    slow.close()

    # The client lost the oldest records, was told how many, and nothing
    # else is missing.
    gaps = [r for r in got if r["type"] == "gap"]
    delivered = [r for r in got if r["type"] != "gap"]
    published = [r for r in agent.records()[first + 1:] if r["type"] != "ipc_client"]
    assert gaps and all(g["dropped"] > 0 for g in gaps)
    assert len(delivered) + sum(g["dropped"] for g in gaps) == len(published)
    # What did arrive is in the order it was published.
    position = {json.dumps(r, sort_keys=True): i for i, r in enumerate(published)}
    order = [position[json.dumps(r, sort_keys=True)] for r in delivered]
    assert order == sorted(order)
    assert agent.records()[-1]["lost"] == 0


def test_ipc_client_disconnect(start_agent, ipc_socket, marker):
    agent = start_agent(config=ipc_config(ipc_socket))
    first = IpcClient(ipc_socket)
    first.recv()
    first.close()

    subprocess.run(shell(marker + "-1"), check=True)
    agent.wait_for_marked(marker + "-1")
    agent.wait_for(lambda r: r["type"] == "ipc_client" and r["event"] == "disconnected",
                   what="disconnect record")

    second = IpcClient(ipc_socket)
    assert second.recv()["type"] == "hello"
    subprocess.run(shell(marker + "-2"), check=True)
    second.recv_until(is_marked(marker + "-2"))
    second.close()


def test_ipc_hello_follows_reload(start_agent, ipc_socket):
    agent = start_agent(config=ipc_config(ipc_socket))
    answer = agent.reload(f'mode = "paranoid"\n[log]\nfile = "{agent.log_path}"\n'
                          + ipc_config(ipc_socket), raw=True)
    assert answer["type"] == "config_reloaded"

    client = IpcClient(ipc_socket)
    assert client.recv()["mode"] == "paranoid"
    client.close()


def test_ipc_socket_permissions(start_agent, ipc_socket):
    # A group this user may hand files to: any it is a member of. Root may
    # have no supplementary groups (as in a bare VM) but can use any group.
    groups = [g for g in os.getgroups() if g != os.getgid()]
    if not groups and os.geteuid() == 0:
        groups = [g.gr_gid for g in grp.getgrall() if g.gr_gid != os.getgid()]
    gid = groups[-1] if groups else os.getgid()
    group = grp.getgrgid(gid).gr_name
    agent = start_agent(config=ipc_config(ipc_socket, f'group = "{group}"\n'))

    st = os.stat(ipc_socket)
    assert stat.S_ISSOCK(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o660
    assert st.st_gid == gid

    assert agent.stop() == 0
    assert not ipc_socket.exists()


def test_ipc_socket_in_use(start_agent, agent_binary, ipc_socket, tmp_path):
    start_agent(config=ipc_config(ipc_socket))
    config = tmp_path / "second.toml"
    config.write_text(ipc_config(ipc_socket))

    second = subprocess.run([str(agent_binary), "--config", str(config)],
                            capture_output=True, text=True, timeout=10)

    assert second.returncode == 1
    assert "in use by another process" in second.stderr
    assert ipc_socket.exists(), "the running agent's socket is untouched"


def test_ipc_disabled_by_default(start_agent, marker):
    agent = start_agent()
    subprocess.run(shell(marker), check=True)
    agent.wait_for_marked(marker)
    assert not any(r["type"] == "ipc_client" for r in agent.final_records())
