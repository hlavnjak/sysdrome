//! Owned, decoded forms of the records the kernel puts in the ring buffer.

use std::ffi::c_char;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::bpf::types;

pub const F_ARGV_TRUNCATED: u32 = 1 << 0;
pub const F_FILENAME_TRUNCATED: u32 = 1 << 1;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Ancestor {
    pub pid: u32,
    pub comm: String,
}

pub use sysdrome_proto::Dir;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// An IPv4/IPv6 socket as the kernel saw it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sock {
    /// Kernel socket cookie; 0 if none was assigned.
    #[serde(default)]
    pub cookie: u64,
    /// When the connection was recorded (boot clock); 0 if unknown.
    #[serde(default)]
    pub ts_ns: u64,
    #[serde(default)]
    pub netns: u32,
    /// IP protocol number.
    pub proto: u8,
    #[serde(default)]
    pub dir: Dir,
    pub local: SocketAddr,
    /// Port 0 on an unspecified address for an unconnected socket.
    pub remote: SocketAddr,
    /// The connection had ended when the event happened. Known for TCP
    /// connections on record only.
    #[serde(default)]
    pub closed: bool,
}

impl Sock {
    /// Whether two records describe the same socket.
    pub fn same_socket(&self, other: &Sock) -> bool {
        if self.cookie != 0 && other.cookie != 0 {
            return self.cookie == other.cookie;
        }
        (self.proto, self.netns, self.local, self.remote)
            == (other.proto, other.netns, other.local, other.remote)
    }

    fn decode(raw: &types::sock_info) -> Option<Self> {
        let addr = |bytes: &[u8; 16], port: u16| -> Option<SocketAddr> {
            let ip = match i32::from(raw.family) {
                libc::AF_INET => IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
                // An IPv4 peer on an IPv6 socket is IPv4 on the wire, and
                // that is what a firewall or conntrack entry will show.
                libc::AF_INET6 => Ipv6Addr::from(*bytes).to_canonical(),
                _ => return None,
            };
            Some(SocketAddr::new(ip, port))
        };
        Some(Self {
            cookie: raw.cookie,
            ts_ns: raw.ts_ns,
            netns: raw.netns_inum,
            proto: raw.proto,
            dir: match raw.dir {
                1 => Dir::In,
                2 => Dir::Out,
                _ => Dir::Unknown,
            },
            local: addr(&raw.laddr, raw.lport)?,
            remote: addr(&raw.raddr, raw.rport)?,
            closed: raw.closed != 0,
        })
    }
}

/// Also the line format of `--replay` files; absent fields take their default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecEvent {
    /// Nanoseconds on the boot clock.
    pub ts_ns: u64,
    pub cgroup_id: u64,
    pub exe_ino: u64,
    pub exe_dev: u32,
    /// The executed file has no name on disk: a memfd, or unlinked.
    pub fileless: bool,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub pidns: u32,
    pub comm: String,
    /// Process name just before the exec; empty if the exec started before
    /// the agent attached.
    pub caller_comm: String,
    pub filename: String,
    pub interp: String,
    pub argv: Vec<String>,
    pub argv_truncated: bool,
    pub filename_truncated: bool,
    /// IPv4/IPv6 sockets among stdin, stdout and stderr, in fd order. The
    /// same socket usually appears more than once.
    pub stdio: Vec<Sock>,
    /// Recent connections of this process and the ones it was forked from.
    pub conns: Vec<Sock>,
    /// Nearest first.
    pub ancestors: Vec<Ancestor>,
}

fn as_bytes(s: &[c_char]) -> &[u8] {
    // SAFETY: c_char and u8 have the same size and alignment.
    unsafe { std::slice::from_raw_parts(s.as_ptr().cast::<u8>(), s.len()) }
}

/// Text up to the first NUL (or the whole buffer if there is none).
fn cstr(s: &[c_char]) -> String {
    let b = as_bytes(s);
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Split the kernel's NUL-separated argument block.
fn split_argv(block: &[u8]) -> Vec<String> {
    if block.is_empty() {
        return Vec::new();
    }
    // A complete block ends with a NUL; a truncated one may not.
    let block = block.strip_suffix(&[0]).unwrap_or(block);
    block.split(|&c| c == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

impl ExecEvent {
    /// stdin, stdout or stderr is an IPv4/IPv6 socket.
    pub fn stdio_socket(&self) -> bool {
        !self.stdio.is_empty()
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let want = std::mem::size_of::<types::exec_event>();
        if data.len() < want {
            bail!("short exec_event: {} bytes, expected {want}", data.len());
        }
        // SAFETY: the length was checked and exec_event is plain data, valid
        // for any bit pattern. The ring buffer gives no alignment guarantee
        // we want to rely on, hence read_unaligned.
        let raw: types::exec_event = unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };

        let argv_len = usize::from(raw.argv_len).min(raw.argv.len());
        let n_anc = usize::from(raw.n_ancestors).min(raw.ancestors.len());

        Ok(Self {
            ts_ns: raw.ts_ns,
            cgroup_id: raw.cgroup_id,
            exe_ino: raw.exe_ino,
            exe_dev: raw.exe_dev,
            fileless: raw.exe_nlink == 0,
            pid: raw.tgid,
            ppid: raw.ppid,
            uid: raw.uid,
            euid: raw.euid,
            gid: raw.gid,
            pidns: raw.pidns_inum,
            comm: cstr(&raw.comm),
            caller_comm: cstr(&raw.caller_comm),
            filename: cstr(&raw.filename),
            interp: cstr(&raw.interp),
            argv: split_argv(&as_bytes(&raw.argv)[..argv_len]),
            argv_truncated: raw.flags & F_ARGV_TRUNCATED != 0,
            filename_truncated: raw.flags & F_FILENAME_TRUNCATED != 0,
            stdio: raw.stdio.iter().filter_map(Sock::decode).collect(),
            conns: raw.conns.c.iter().filter_map(Sock::decode).collect(),
            ancestors: raw.ancestors[..n_anc]
                .iter()
                .map(|a| Ancestor { pid: a.tgid, comm: cstr(&a.comm) })
                .collect(),
        })
    }
}

/// A thread group that died of a signal it brought on itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrashEvent {
    /// When the signal was raised, in nanoseconds on the boot clock.
    pub ts_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    /// The thread that raised the signal.
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub pidns: u32,
    pub comm: String,
    pub signo: i32,
    pub si_code: i32,
    /// `si_addr` as the kernel filled it in; see `crash::has_fault_addr`.
    pub fault_addr: u64,
    /// User instruction pointer of the thread when the signal was raised;
    /// 0 if unknown.
    pub pc: u64,
    pub core_dumped: bool,
    /// Recent connections of this process and the ones it was forked from.
    pub conns: Vec<Sock>,
    /// Nearest first.
    pub ancestors: Vec<Ancestor>,
}

impl CrashEvent {
    pub fn decode(data: &[u8]) -> Result<Self> {
        let want = std::mem::size_of::<types::crash_event>();
        if data.len() < want {
            bail!("short crash_event: {} bytes, expected {want}", data.len());
        }
        // SAFETY: as for exec_event.
        let raw: types::crash_event = unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
        let n_anc = usize::from(raw.n_ancestors).min(raw.ancestors.len());

        Ok(Self {
            ts_ns: raw.fault.ts_ns,
            cgroup_id: raw.cgroup_id,
            pid: raw.tgid,
            tid: raw.fault.tid,
            ppid: raw.ppid,
            uid: raw.uid,
            euid: raw.euid,
            pidns: raw.pidns_inum,
            comm: cstr(&raw.comm),
            signo: raw.fault.sig,
            si_code: raw.fault.si_code,
            fault_addr: raw.fault.addr,
            pc: raw.fault.pc,
            core_dumped: raw.core_dumped != 0,
            conns: raw.conns.c.iter().filter_map(Sock::decode).collect(),
            ancestors: raw.ancestors[..n_anc]
                .iter()
                .map(|a| Ancestor { pid: a.tgid, comm: cstr(&a.comm) })
                .collect(),
        })
    }
}

/// EVENT_EXEC and EVENT_CRASH in bpf/sysdrome.h.
const EVENT_EXEC: u32 = 1;
const EVENT_CRASH: u32 = 2;

/// One record from the ring buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Exec(ExecEvent),
    Crash(CrashEvent),
}

impl Event {
    pub fn decode(data: &[u8]) -> Result<Self> {
        let Some(tag) = data.first_chunk::<4>() else {
            bail!("short event: {} bytes", data.len());
        };
        match u32::from_ne_bytes(*tag) {
            EVENT_EXEC => ExecEvent::decode(data).map(Self::Exec),
            EVENT_CRASH => CrashEvent::decode(data).map(Self::Crash),
            other => bail!("unknown event type {other}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_of<T>(raw: &T) -> &[u8] {
        // SAFETY: the event structs are plain data without padding holes
        // that matter here; this is only read back by decode.
        unsafe { std::slice::from_raw_parts((raw as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
    }

    #[test]
    fn events_are_told_apart_by_their_tag() {
        let mut exec = types::exec_event { r#type: EVENT_EXEC, tgid: 41, ..Default::default() };
        assert!(matches!(Event::decode(bytes_of(&exec)), Ok(Event::Exec(e)) if e.pid == 41));

        let mut crash = types::crash_event { r#type: EVENT_CRASH, tgid: 42, ..Default::default() };
        crash.fault.tid = 43;
        crash.fault.sig = libc::SIGSEGV;
        crash.fault.si_code = 1;
        crash.fault.addr = 0x4141;
        crash.fault.ts_ns = 5;
        crash.core_dumped = 1;
        crash.n_ancestors = 1;
        crash.ancestors[0].tgid = 1;
        crash.conns.c[0].family = libc::AF_INET as u16;
        crash.conns.c[0].proto = IPPROTO_TCP;
        let Ok(Event::Crash(c)) = Event::decode(bytes_of(&crash)) else { panic!("not a crash") };
        assert_eq!((c.pid, c.tid, c.signo, c.si_code, c.fault_addr), (42, 43, libc::SIGSEGV, 1, 0x4141));
        assert_eq!((c.ts_ns, c.core_dumped, c.ancestors.len(), c.conns.len()), (5, true, 1, 1));

        exec.r#type = 77;
        assert!(Event::decode(bytes_of(&exec)).is_err());
        assert!(Event::decode(&[1, 0]).is_err());
        // The tag says exec, the length does not.
        assert!(Event::decode(&bytes_of(&exec)[..64]).is_err());
    }

    #[test]
    fn argv_splitting() {
        assert_eq!(split_argv(b""), Vec::<String>::new());
        assert_eq!(split_argv(b"sh\0-c\0true\0"), ["sh", "-c", "true"]);
        // Empty arguments are real arguments.
        assert_eq!(split_argv(b"a\0\0b\0"), ["a", "", "b"]);
        // Truncated block without the final NUL.
        assert_eq!(split_argv(b"a\0bc"), ["a", "bc"]);
    }

    #[test]
    fn socket_decoding() {
        let mut raw = types::sock_info::default();
        assert_eq!(Sock::decode(&raw), None, "empty slot");

        raw.family = libc::AF_INET as u16;
        raw.proto = IPPROTO_TCP;
        raw.dir = 1;
        raw.lport = 8080;
        raw.rport = 51000;
        raw.laddr[..4].copy_from_slice(&[10, 0, 0, 5]);
        raw.raddr[..4].copy_from_slice(&[203, 0, 113, 9]);
        let s = Sock::decode(&raw).unwrap();
        assert_eq!(s.local.to_string(), "10.0.0.5:8080");
        assert_eq!(s.remote.to_string(), "203.0.113.9:51000");
        assert_eq!((s.dir, s.closed), (Dir::In, false));
        raw.closed = 1;
        assert!(Sock::decode(&raw).unwrap().closed);

        raw.family = libc::AF_INET6 as u16;
        raw.laddr = Ipv6Addr::LOCALHOST.octets();
        raw.raddr = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets();
        let s = Sock::decode(&raw).unwrap();
        assert_eq!(s.local.to_string(), "[::1]:8080");
        assert_eq!(s.remote.to_string(), "192.0.2.1:51000", "v4-mapped shown as IPv4");
    }

    #[test]
    fn socket_identity() {
        let a = Sock {
            cookie: 7, ts_ns: 0, netns: 1, proto: IPPROTO_TCP, dir: Dir::In,
            local: "10.0.0.5:80".parse().unwrap(), remote: "10.0.0.9:5000".parse().unwrap(),
            closed: false,
        };
        assert!(a.same_socket(&Sock { ts_ns: 99, dir: Dir::Unknown, ..a.clone() }));
        assert!(!a.same_socket(&Sock { cookie: 8, ..a.clone() }), "cookies decide when both known");
        assert!(a.same_socket(&Sock { cookie: 0, ..a.clone() }), "tuple decides otherwise");
        assert!(!a.same_socket(&Sock { cookie: 0, remote: "10.0.0.9:5001".parse().unwrap(), ..a.clone() }));
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(ExecEvent::decode(&[0u8; 16]).is_err());
    }
}
