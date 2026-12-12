"""M3: which connection an exec came from."""

import os
import socket
import struct
import subprocess
import sys

import pytest

from conftest import NET_EXEC, endpoint, served

SH = "/bin/sh"
NETNS = os.stat("/proc/self/ns/net").st_ino


def check_inbound(conn, client, confidence, reason):
    """`conn` describes, from the server's side, the connection `client` made."""
    assert conn["confidence"] == confidence
    assert conn["reason"] == reason
    assert conn["proto"] == "tcp"
    assert conn["dir"] == "in"
    assert conn["local"] == endpoint(client.getpeername())
    assert conn["remote"] == endpoint(client.getsockname())
    assert conn["netns"] == NETNS
    assert isinstance(conn["cookie"], int) and conn["cookie"] > 0
    assert 0 <= conn["age_ms"] < 10_000
    assert "closed" not in conn, "the connection is still open"


def test_attr_stdio(start_agent, marker):
    agent = start_agent()
    assert agent.records()[0]["attribution"] == "on"

    with served("stdio", marker) as client:
        rec = agent.wait_for_marked(marker, exe=SH)

        assert rec["rules"] == ["shell-exec", "stdio-socket"]
        assert rec["severity"] == "critical"
        assert len(rec["connections"]) == 1
        check_inbound(rec["connections"][0], client, "high", "stdio")
        assert rec["connections"][0]["family"] == "inet"


def test_attr_stdio_ignores_whitelist(start_agent, marker):
    name = "sd-test-term"
    agent = start_agent(config=f'[whitelist]\nnames = ["{name}"]\n')

    with served("stdio", marker, comm=name):
        rec = agent.wait_for_marked(marker, exe=SH)

    assert rec["whitelisted"] is True
    assert rec["whitelisted_by"]["comm"] == name
    assert "stdio-socket" in rec["rules"]
    assert rec["severity"] == "critical"
    assert rec["connections"][0]["confidence"] == "high"


def test_attr_lineage(start_agent, marker):
    agent = start_agent()

    with served("lineage", marker) as client:
        rec = agent.wait_for_marked(marker, exe=SH)

        assert rec["rules"] == ["shell-exec"], "the socket did not survive the exec"
        assert len(rec["connections"]) == 1
        check_inbound(rec["connections"][0], client, "medium", "lineage")


def test_attr_double_fork(start_agent, marker):
    agent = start_agent()

    with served("double-fork", marker) as client:
        rec = agent.wait_for_marked(marker, exe=SH)

        assert len(rec["connections"]) == 1
        check_inbound(rec["connections"][0], client, "medium", "lineage")


def start_server(mode, marker, *options):
    """Run the helper in a server mode. Returns it and its port."""
    server = subprocess.Popen([*NET_EXEC, *options, mode, marker], stdout=subprocess.PIPE, text=True)
    word, port = server.stdout.readline().split()
    assert word == "LISTEN"
    return server, int(port)


def ended_connection(server, port):
    """Make a connection and close it, and wait until the helper has closed
    its end as well. Returns what the client's address was."""
    with socket.create_connection(("127.0.0.1", port)) as client:
        addr = endpoint(client.getsockname())
    assert server.stdout.readline().strip() == "ENDED"
    return addr


def test_attr_ended_connection_ranks_below_open(start_agent, marker):
    agent = start_agent()

    server, port = start_server("lineage", marker, "--before", "1")
    with server:
        ended = ended_connection(server, port)
        with socket.create_connection(("127.0.0.1", port)) as client:
            rec = agent.wait_for_marked(marker, exe=SH)

            assert len(rec["connections"]) == 2
            check_inbound(rec["connections"][0], client, "medium", "lineage")
            old = rec["connections"][1]
            assert (old["confidence"], old["reason"], old["closed"]) == ("low", "lineage", True)
            assert old["remote"] == ended
            assert server.wait(timeout=10) == 0


def test_attr_open_connection_outlasts_ended_ones(start_agent, marker):
    agent = start_agent()

    server, port = start_server("lineage", marker, "--after", "4")
    with server:
        with socket.create_connection(("127.0.0.1", port)) as client:
            ended = [ended_connection(server, port) for _ in range(4)]
            rec = agent.wait_for_marked(marker, exe=SH)

            # Four connections are kept. Five were made: the oldest that had
            # ended went, not the oldest.
            assert len(rec["connections"]) == 4
            check_inbound(rec["connections"][0], client, "medium", "lineage")
            rest = rec["connections"][1:]
            assert all(c["closed"] is True and c["confidence"] == "low" for c in rest)
            assert [c["remote"] for c in rest] == ended[:0:-1], "newest first"
            assert server.wait(timeout=10) == 0


def test_attr_reset_connection_still_reported(start_agent, marker):
    # Resetting the connection before the shell starts must not make the
    # exec look local, which by default would leave it unreported.
    agent = start_agent(report_unattributed=False)

    server, port = start_server("ended", marker)
    with server:
        client = socket.create_connection(("127.0.0.1", port))
        addr = endpoint(client.getsockname())
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()      # sends RST
        rec = agent.wait_for_marked(marker, exe=SH)
        assert server.wait(timeout=10) == 0

    assert len(rec["connections"]) == 1
    conn = rec["connections"][0]
    assert (conn["confidence"], conn["reason"], conn["closed"]) == ("medium", "lineage", True)
    assert conn["remote"] == addr


def test_attr_outbound(start_agent, marker):
    agent = start_agent()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        with subprocess.Popen([*NET_EXEC, "--port", str(port), "outbound", marker]) as helper:
            peer, peer_addr = listener.accept()
            with peer:
                assert helper.wait(timeout=10) == 0
                rec = agent.wait_for_exec(helper.pid)

    assert len(rec["connections"]) == 1
    conn = rec["connections"][0]
    assert (conn["confidence"], conn["reason"], conn["dir"]) == ("medium", "lineage", "out")
    assert conn["proto"] == "tcp"
    assert conn["local"] == endpoint(peer_addr)
    assert conn["remote"] == f"127.0.0.1:{port}"
    assert conn["cookie"] > 0


def test_attr_udp_connected(start_agent, marker):
    agent = start_agent()

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(10)
        port = receiver.getsockname()[1]
        with subprocess.Popen([*NET_EXEC, "--port", str(port), "udp", marker]) as helper:
            _, helper_addr = receiver.recvfrom(16)
            assert helper.wait(timeout=10) == 0
        rec = agent.wait_for_exec(helper.pid)

    assert "stdio-socket" in rec["rules"]
    assert len(rec["connections"]) == 1
    conn = rec["connections"][0]
    assert (conn["confidence"], conn["reason"], conn["proto"]) == ("high", "stdio", "udp")
    assert conn["dir"] == "unknown"
    assert conn["local"] == endpoint(helper_addr)
    assert conn["remote"] == f"127.0.0.1:{port}"


def test_attr_ipv6(start_agent, marker):
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError:
        pytest.skip("no IPv6 loopback")
    agent = start_agent()

    with served("stdio", marker, host="::1") as client:
        rec = agent.wait_for_marked(marker, exe=SH)

        conn = rec["connections"][0]
        check_inbound(conn, client, "high", "stdio")
        assert conn["family"] == "inet6"
        assert conn["remote"].startswith("[::1]:")


def test_attr_none(start_agent, marker):
    agent = start_agent()

    subprocess.run([SH, "-c", f"true #{marker}"], check=True)

    assert agent.wait_for_marked(marker)["connections"] == []


def test_unattributed_dropped_by_default(start_agent, marker):
    agent = start_agent(report_unattributed=False)
    assert agent.records()[0]["report_unattributed"] is False

    subprocess.run([SH, "-c", f"true #{marker}-none"], check=True)
    with served("lineage", marker + "-l"):
        lineage = agent.wait_for_marked(marker + "-l", exe=SH)
    with served("stdio", marker + "-s"):
        stdio = agent.wait_for_marked(marker + "-s", exe=SH)

    assert lineage["connections"][0]["reason"] == "lineage"
    assert stdio["connections"][0]["reason"] == "stdio"
    records = agent.final_records()
    assert agent.marked(marker + "-none") == []
    assert all(r["connections"] for r in records if r["type"] == "exec")
    assert records[-1]["unattributed"] >= 1


def test_unattributed_follows_reload(start_agent, marker):
    agent = start_agent(report_unattributed=False)

    subprocess.run([SH, "-c", f"true #{marker}-1"], check=True)
    answer = agent.reload(f'report_unattributed = true\n[log]\nfile = "{agent.log_path}"\n',
                          raw=True)
    assert answer["report_unattributed"] is True
    subprocess.run([SH, "-c", f"true #{marker}-2"], check=True)
    assert agent.wait_for_marked(marker + "-2")["connections"] == []

    agent.final_records()
    assert agent.marked(marker + "-1") == []


def test_unattributed_ignored_in_paranoid(start_agent, marker):
    agent = start_agent("paranoid", report_unattributed=False)
    assert agent.records()[0]["report_unattributed"] is True

    subprocess.run(["/bin/true", marker], check=True)
    assert agent.wait_for_marked(marker)["connections"] == []


def test_attribution_disabled(start_agent, marker):
    agent = start_agent(config="[bpf]\nattribution = false\n")
    assert agent.records()[0]["attribution"] == "off"

    with served("lineage", marker + "-l"):
        lineage = agent.wait_for_marked(marker + "-l", exe=SH)
    with served("stdio", marker + "-s") as client:
        stdio = agent.wait_for_marked(marker + "-s", exe=SH)
        remote = endpoint(client.getsockname())

    # Without connection tracking there is no lineage record...
    assert lineage["connections"] == []
    # ...but a socket on stdio is read from the fd table and still found.
    assert "stdio-socket" in stdio["rules"]
    conn = stdio["connections"][0]
    assert (conn["confidence"], conn["remote"]) == ("high", remote)
    assert (conn["dir"], conn["age_ms"]) == ("unknown", None)
