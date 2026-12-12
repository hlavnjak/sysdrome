# Running sysdromed as an OpenRC service on Gentoo

Uses `packaging/sysdromed.initd` and `config/sysdrome.gentoo.toml`. The init
script expects the binary at `/usr/sbin/sysdromed` and the configuration at
`/etc/sysdrome/sysdrome.toml`.

## 1. Install the binary, init script and config

    cargo build --release --workspace

    sudo install -m 0755 target/release/sysdromed /usr/sbin/sysdromed
    sudo install -m 0755 packaging/sysdromed.initd /etc/init.d/sysdromed
    sudo install -d -m 0755 /etc/sysdrome
    sudo install -m 0644 config/sysdrome.gentoo.toml /etc/sysdrome/sysdrome.toml

## 2. Capture the daemon's own errors

The init script uses `supervise-daemon`, which discards stderr unless told
otherwise. Create `/etc/conf.d/sysdromed`:

    error_log="/var/log/sysdrome/sysdromed.err"

## 3. The config

`config/sysdrome.gentoo.toml` defines no `[[rule]]` table, so the six built-in
rules stay active. What it adds is a whitelist of the process names that
legitimately spawn shells on a Gentoo/OpenRC desktop:

| Names | Covers |
|---|---|
| `login`, `agetty`, `alacritty` | interactive sessions (tty login → shell → compositor → terminal) |
| `openrc`, `openrc-run`, `openrc-run.sh` | init scripts at boot, shutdown and via `rc-service` |
| `crond` | cron jobs, each of which is `sh -c ...` |
| `emerge`, `sandbox` | Portage builds, which run thousands of shells and binaries from `/var/tmp` |

Things to know:

- **Interactive use:** a session hangs off `login`, so everything typed in a
  terminal is whitelisted, including `sudo emerge`. Replace `alacritty` with
  your terminal emulator; a display manager needs its own name added.
- **Expected remaining noise:** the list is a starting point, not the result
  of a long observation run. Likely leftovers are Docker/Podman containers,
  NetworkManager dispatcher scripts and VPN daemons. Tune as described in
  step 5.
- **Container starts:** `exec-fileless` and `stdio-socket` ignore the
  whitelist. If runc re-executes itself from a memfd, every container start
  logs a critical `exec-fileless`. The only way around that is defining your
  own `[[rule]]` tables, which replaces the whole built-in set.
- **Forgeable names:** process names can be faked. Once the list is stable,
  set `verify_exe = true` and fill `paths` with the executables behind the
  names (`/bin/login`, `/sbin/agetty`, `/usr/bin/alacritty`,
  `/usr/sbin/crond`, ...).

## 4. Start and enable

    sudo rc-service sysdromed start
    sudo rc-service sysdromed status
    sudo rc-update add sysdromed default
    sudo rc-service sysdromed reload     # after config edits; validates first, then SIGHUP

## 5. Which logs to read

- **Events:** `/var/log/sysdrome/events.jsonl`, one JSON record per line.
  Follow it with `tail -f`.
- **Daemon errors:** `/var/log/sysdrome/sysdromed.err` (from step 2). Look
  here first if the service does not start, for example on a BPF load failure.

To tune after a day of running, count what fires and who called it:

    python3 -c '
    import json,sys,collections
    c=collections.Counter()
    for l in sys.stdin:
        r=json.loads(l)
        if "rules" in r and "caller_comm" in r:
            c[(",".join(r["rules"]), r["caller_comm"], r.get("exe",""))]+=1
    for k,n in c.most_common(30): print(n,*k)
    ' < /var/log/sysdrome/events.jsonl

Each record also has an `ancestors` list. Pick the highest legitimate ancestor
name (at most 15 characters, as the kernel truncates it), add it to
`[whitelist].names`, and reload.

Nothing rotates the events file by default, so it grows without bound. With
logrotate, or by hand: move the file, then run `rc-service sysdromed reload`
so the daemon reopens it.
