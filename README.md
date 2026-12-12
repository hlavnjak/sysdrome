# sysdrome

Exec and crash monitoring agent for Linux, a tool for spotting remote code
execution (RCE) and denial-of-service (DoS) attacks on network services: eBPF
capture in the kernel, detection and logging in Rust. It provides exec
capture, detection rules, a whitelist, flood control, configuration reload,
connection attribution and an IPC event socket, plus crash detection (off by
default: `[crash] enabled = true`). The system tests run on kernels 5.15, 6.1,
6.6, 6.12 and 6.18.

## Build

Needs Rust, clang, `bpftool`, libelf and zlib headers, and a kernel with BTF
(`/sys/kernel/btf/vmlinux`).

    cargo build --release --workspace

## Run

    sudo target/release/sysdromed --paranoid                 # every exec, to stdout
    sudo target/release/sysdromed --config config/sysdrome.example.toml

Without `--paranoid` only execs matching a detection rule are reported, minus those
whitelisted by process name, and of those only the ones some connection can be
blamed for (a non-empty `connections` list). Set `report_unattributed = true`
to report detections without a connection as well.
`kill -HUP` reloads the configuration and reopens the log.

    target/release/sysdromed --check-config --config my.toml   # validate only
    target/release/sysdromed --replay events.jsonl             # judge recorded events, no privileges

## Configuration

A short example; every setting left out keeps its default.
`config/sysdrome.example.toml` documents all of them.

```toml
mode = "normal"                    # "paranoid" reports every exec
report_unattributed = false        # true: also report matches no connection can be blamed for

[log]
file   = "/var/log/sysdrome/events.jsonl"
stdout = false

[ipc]
enabled = true                     # event socket for other local daemons
socket  = "/run/sysdrome/events.sock"
group   = "sysdrome"               # group allowed to connect

[crash]
enabled = true                     # report processes killed by a fault
signals = ["SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGSYS"]

[whitelist]
names = ["agetty", "login", "tmux: server"]
verify_exe = true                  # a name counts only for these executables
paths = ["/sbin/agetty", "/bin/login", "/usr/bin/tmux"]

[flood]
burst = 20                         # identical reports before limiting
per_second = 5.0

# Defining any rule replaces the whole built-in set.
[[rule]]
id = "shell-exec"
severity = "warning"
when = { shell = true }

[[rule]]
id = "web-spawns-shell"
severity = "critical"
ignore_whitelist = true
when = { shell = true, lineage_name = ["nginx", "php-fpm"] }
```

## Example event

A reverse shell started through a PHP page served by Apache in a container,
as the agent reported it. Each record is one line in the log; this one is
wrapped for reading.

```json
{
  "type": "exec",
  "v": 1,
  "id": "6b1d14c7-45",
  "ts": "2026-12-12T09:38:25.569669849Z",
  "boot_ns": 2859745962146,
  "mode": "normal",
  "severity": "critical",
  "rules": ["shell-exec", "stdio-socket", "service-spawns-shell", "revshell-argv"],
  "whitelisted": false,
  "pid": 27378,
  "ppid": 27377,
  "uid": 33,
  "euid": 33,
  "user": "www-data",
  "comm": "bash",
  "caller_comm": "bash",
  "exe": "/usr/bin/bash",
  "interp": "/usr/bin/bash",
  "argv": ["bash", "-i"],
  "argv_truncated": false,
  "ancestors": [
    {"pid": 27377, "comm": "bash"},
    {"pid": 27376, "comm": "sh"},
    {"pid": 27278, "comm": "apache2"},
    {"pid": 2136, "comm": "apache2"},
    {"pid": 2112, "comm": "containerd-shim"},
    {"pid": 1, "comm": "systemd"}
  ],
  "cgroup_id": 6889,
  "pidns": 4026532367,
  "connections": [
    {"confidence": "high", "reason": "stdio", "proto": "tcp", "dir": "out",
     "family": "inet", "local": "172.18.0.3:50596", "remote": "172.18.0.1:4444",
     "netns": 4026532369, "cookie": 8810, "age_ms": 0},
    {"confidence": "medium", "reason": "lineage", "proto": "tcp", "dir": "in",
     "family": "inet", "local": "172.18.0.3:80", "remote": "172.18.0.1:58300",
     "netns": 4026532369, "cookie": 4729, "age_ms": 425},
    {"confidence": "low", "reason": "lineage", "proto": "tcp", "dir": "in",
     "family": "inet", "local": "172.18.0.3:80", "remote": "172.18.0.1:58280",
     "netns": 4026532369, "cookie": 4725, "age_ms": 2373, "closed": true}
  ]
}
```

The `connections` are the candidates for where the exec came from, most
convincing first:

- `high`: the shell's own stdin/stdout, the connection back to the attacker.
- `medium`: the only request the web server worker still had open, the one
  that started the shell.
- `low` with `"closed": true`: an earlier request to the same worker. Its TCP
  connection had already ended, so it is listed last and does not lower the
  confidence of the open one.

## Test

    cargo test --release --workspace                         # unit tests, unprivileged
    sudo setcap cap_bpf,cap_perfmon+ep target/release/sysdromed
    pytest tests                                             # system tests

`setcap` has to be repeated after every rebuild. Alternatively run
`sudo pytest tests` (build as your own user first).

## Event socket

With `[ipc] enabled = true` other local programs can follow the reports live:

    socat - UNIX-CONNECT:/run/sysdrome/events.sock
    {"type":"hello","proto":1,"agent":"0.1.0","mode":"normal"}
    {"type":"subscribe","min_severity":"critical","with_connections":true}   <- typed by the client
    {"type":"subscribed","min_severity":"critical","with_connections":true}
    {"type":"exec", ...}

The agent only reports; it never kills or blocks anything. Each report says
which TCP or UDP connection the exec most likely came from, so a separate
response component can act on it. The record types are in the
`sysdrome-proto` crate (`crates/sysdrome-proto`) for consumers written in
Rust.

## Running as a service

`packaging/sysdromed.service` (systemd) and `packaging/sysdromed.initd`
(OpenRC) expect the binary at `/usr/sbin/sysdromed` and the configuration at
`/etc/sysdrome/sysdrome.toml`. The systemd unit is in use on Ubuntu 24.04 and
the OpenRC script on Gentoo. Step-by-step setup for Gentoo/OpenRC, with a
ready-made configuration (`config/sysdrome.gentoo.toml`):
[docs/gentoo-openrc.md](docs/gentoo-openrc.md).

## Other kernels

    scripts/kernel-matrix.sh            # system tests under 5.15, 6.1, 6.6, 6.12

Needs virtme-ng, QEMU and KVM. The tests pass on all four;
`.github/workflows/ci.yml` runs the same matrix in CI.

## License

MIT, see [LICENSE](LICENSE). The BPF sources in `bpf/` are dual licensed,
GPL-2.0 or MIT, because the kernel requires a GPL-compatible license for the
helpers they call.
