//! The records `sysdromed` writes to its log and event socket, and the
//! requests it accepts there. One definition for the agent that produces
//! them and for the programs that consume them.
//!
//! Compatibility: within a protocol version fields are only ever added.
//! Readers ignore fields and record types they do not know, which is why
//! nothing here uses `deny_unknown_fields`.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Version of the record layout (`v` in records).
pub const RECORD_VERSION: u32 = 1;
/// Version of the event-socket protocol (`proto` in `hello`).
pub const PROTO_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Notice,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Report only execs that match a rule and are not whitelisted.
    #[default]
    Normal,
    /// Report every exec.
    Paranoid,
}

/// Direction of a connection, from the reported process's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    #[default]
    Unknown,
    /// Accepted by the process.
    In,
    /// Opened by the process.
    Out,
}

/// How sure the agent is that an exec or a crash came from a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// The socket is the new program's stdin, stdout or stderr.
    High,
    /// The only connection on record for the process lineage that was
    /// still open, or the only one on record if none was.
    Medium,
    /// One of several such connections, or one that had ended while
    /// another was still open.
    Low,
}

/// Why a connection is a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Stdio,
    Lineage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Inet,
    Inet6,
}

/// A connection an exec or a crash may have come from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Candidate {
    pub confidence: Confidence,
    pub reason: Reason,
    /// "tcp", "udp", or the IP protocol number.
    pub proto: String,
    pub dir: Dir,
    pub family: Family,
    pub local: SocketAddr,
    /// `None` for a socket that is not connected.
    pub remote: Option<SocketAddr>,
    /// Inode of the network namespace.
    pub netns: u32,
    /// Kernel socket cookie; `None` when the kernel has not assigned one.
    pub cookie: Option<u64>,
    /// How long before the exec or crash the connection was recorded.
    pub age_ms: Option<u64>,
    /// The connection had ended (TCP state CLOSE) when the exec or crash
    /// happened. Absent otherwise: the connection was open, or its state is
    /// not tracked (UDP).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProcRef {
    pub pid: u32,
    pub comm: String,
}

/// One reported exec.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ExecRecord {
    pub v: u32,
    /// Unique per host: `<agent start>-<sequence>`.
    pub id: String,
    /// Wall-clock time of the exec, RFC 3339.
    pub ts: String,
    /// The same instant on the boot clock, in nanoseconds. Comparable with
    /// process start times, which is how a consumer tells the reported
    /// process from a later one that reused its pid.
    pub boot_ns: u64,
    pub mode: Mode,
    /// Highest severity among the rules that count after whitelisting.
    pub severity: Severity,
    /// Every rule that matched, whitelisted or not.
    pub rules: Vec<String>,
    /// The subset of `rules` that the whitelist cancelled. Empty unless
    /// `whitelisted`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_rules: Vec<String>,
    pub whitelisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whitelisted_by: Option<ProcRef>,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    #[serde(default)]
    pub user: Option<String>,
    pub comm: String,
    /// Process name just before the exec.
    pub caller_comm: String,
    /// Path as it was passed to exec.
    pub exe: String,
    pub interp: String,
    pub argv: Vec<String>,
    pub argv_truncated: bool,
    /// Nearest first.
    pub ancestors: Vec<ProcRef>,
    pub cgroup_id: u64,
    pub pidns: u32,
    /// Most convincing first.
    pub connections: Vec<Candidate>,
}

impl ExecRecord {
    /// Rules that matched and were not cancelled by the whitelist.
    pub fn effective_rules(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().filter(|r| !self.suppressed_rules.contains(r)).map(String::as_str)
    }
}

/// One process killed by a fault: a signal the kernel raised for a memory
/// or integrity violation, or one the process sent itself (`abort()`), that
/// nothing handled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CrashRecord {
    pub v: u32,
    /// Unique per host, from the same sequence as exec records.
    pub id: String,
    /// Wall-clock time the signal was raised, RFC 3339.
    pub ts: String,
    /// The same instant on the boot clock, in nanoseconds.
    pub boot_ns: u64,
    pub mode: Mode,
    /// As configured for crash records.
    pub severity: Severity,
    pub whitelisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whitelisted_by: Option<ProcRef>,
    pub pid: u32,
    /// The thread that raised the signal.
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    #[serde(default)]
    pub user: Option<String>,
    /// Name of the process (its main thread).
    pub comm: String,
    /// Signal name, such as "SIGSEGV".
    pub signal: String,
    pub signo: i32,
    pub si_code: i32,
    /// Name of `si_code`, such as "SEGV_MAPERR", where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// Address whose access faulted, as "0x…"; only for signals raised by
    /// the kernel for a fault. A string because it does not fit the
    /// integers of every JSON reader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_addr: Option<String>,
    /// User instruction pointer when the signal was raised, as "0x…".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc: Option<String>,
    pub core_dumped: bool,
    /// Nearest first.
    pub ancestors: Vec<ProcRef>,
    pub cgroup_id: u64,
    pub pidns: u32,
    /// Connections of the crashed process, most recent first. A candidate
    /// is the connection the process had, not proof of what crashed it.
    pub connections: Vec<Candidate>,
}

/// Stands in for reports that flood control held back.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SuppressedRecord {
    pub v: u32,
    pub ts: String,
    pub count: u64,
    /// For held-back crash records: `["crash:<signal>"]`, with `exe` empty
    /// and `caller_comm` the name of the crashed process.
    pub rules: Vec<String>,
    pub exe: String,
    pub caller_comm: String,
    pub uid: u32,
}

/// First record on the event socket.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Hello {
    pub proto: u32,
    /// Agent version.
    pub agent: String,
    pub mode: Mode,
}

/// A client's filter. Also the agent's acknowledgement of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct Subscribe {
    /// Deliver exec and crash records of at least this severity.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Deliver only exec and crash records that name at least one connection.
    #[serde(default)]
    pub with_connections: bool,
}

/// The client's queue overflowed and this many records were discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Gap {
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ErrorRecord {
    pub message: String,
}

/// A record on the event socket or in the log, told apart by `type`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Record {
    Exec(Box<ExecRecord>),
    Crash(Box<CrashRecord>),
    Suppressed(SuppressedRecord),
    Hello(Hello),
    Subscribed(Subscribe),
    Gap(Gap),
    Error(ErrorRecord),
    /// Any record type this version does not model (`start`, `stats`,
    /// `config_reloaded`, and whatever is added later).
    #[serde(other)]
    Other,
}

/// What a client may send on the event socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Subscribe(Subscribe),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec() -> ExecRecord {
        ExecRecord {
            v: RECORD_VERSION,
            id: "6b09c997-4".into(),
            ts: "2026-11-27T18:19:04.124444137Z".into(),
            boot_ns: 123_456_789,
            mode: Mode::Normal,
            severity: Severity::Critical,
            rules: vec!["shell-exec".into(), "stdio-socket".into()],
            suppressed_rules: vec![],
            whitelisted: false,
            whitelisted_by: None,
            pid: 48213,
            ppid: 1904,
            uid: 33,
            euid: 33,
            user: Some("www-data".into()),
            comm: "sh".into(),
            caller_comm: "php-fpm".into(),
            exe: "/bin/sh".into(),
            interp: "/bin/sh".into(),
            argv: vec!["sh".into(), "-i".into()],
            argv_truncated: false,
            ancestors: vec![ProcRef { pid: 1904, comm: "php-fpm".into() }],
            cgroup_id: 5121,
            pidns: 4026531836,
            connections: vec![Candidate {
                confidence: Confidence::High,
                reason: Reason::Stdio,
                proto: "tcp".into(),
                dir: Dir::Out,
                family: Family::Inet6,
                local: "[2001:db8::5]:51822".parse().unwrap(),
                remote: Some("[2001:db8::9]:4444".parse().unwrap()),
                netns: 4026531840,
                cookie: Some(8813),
                age_ms: None,
                closed: false,
            }],
        }
    }

    fn crash() -> CrashRecord {
        CrashRecord {
            v: RECORD_VERSION,
            id: "6b09c997-5".into(),
            ts: "2026-12-11T10:15:02.123456Z".into(),
            boot_ns: 223_456_789,
            mode: Mode::Normal,
            severity: Severity::Warning,
            whitelisted: false,
            whitelisted_by: None,
            pid: 4312,
            tid: 4319,
            ppid: 4300,
            uid: 33,
            euid: 33,
            user: Some("www-data".into()),
            comm: "nginx".into(),
            signal: "SIGSEGV".into(),
            signo: 11,
            si_code: 1,
            cause: Some("SEGV_MAPERR".into()),
            fault_addr: Some("0x4141414141414141".into()),
            pc: Some("0x55d0c1a2b3f4".into()),
            core_dumped: true,
            ancestors: vec![ProcRef { pid: 4300, comm: "nginx".into() }],
            cgroup_id: 5121,
            pidns: 4026531836,
            connections: exec().connections,
        }
    }

    #[test]
    fn crash_record_wire_shape() {
        let v = serde_json::to_value(Record::Crash(Box::new(crash()))).unwrap();
        assert_eq!(v["type"], "crash");
        assert_eq!((v["signal"].as_str(), v["cause"].as_str()), (Some("SIGSEGV"), Some("SEGV_MAPERR")));
        assert_eq!(v["fault_addr"], "0x4141414141414141");
        assert!(v.get("whitelisted_by").is_none());

        let mut c = crash();
        (c.cause, c.fault_addr, c.pc) = (None, None, None);
        let v = serde_json::to_value(Record::Crash(Box::new(c))).unwrap();
        assert!(v.get("cause").is_none() && v.get("fault_addr").is_none() && v.get("pc").is_none());
    }

    #[test]
    fn exec_record_wire_shape() {
        let v = serde_json::to_value(Record::Exec(Box::new(exec()))).unwrap();
        assert_eq!(v["type"], "exec");
        assert_eq!(v["severity"], "critical");
        assert_eq!(v["connections"][0]["reason"], "stdio");
        assert_eq!(v["connections"][0]["family"], "inet6");
        assert_eq!(v["connections"][0]["remote"], "[2001:db8::9]:4444");
        assert_eq!(v["connections"][0]["age_ms"], serde_json::Value::Null);
        assert!(v["connections"][0].get("closed").is_none(), "only written when true");

        let mut ended = exec();
        ended.connections[0].closed = true;
        let line = serde_json::to_string(&Record::Exec(Box::new(ended.clone()))).unwrap();
        assert!(line.contains(r#""closed":true"#));
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), Record::Exec(Box::new(ended)));
        // Absent rather than empty or null, so old readers see no new key.
        assert!(v.get("suppressed_rules").is_none());
        assert!(v.get("whitelisted_by").is_none());
    }

    #[test]
    fn records_round_trip() {
        for rec in [
            Record::Exec(Box::new(exec())),
            Record::Crash(Box::new(crash())),
            Record::Hello(Hello { proto: 1, agent: "0.1.0".into(), mode: Mode::Paranoid }),
            Record::Subscribed(Subscribe { min_severity: Some(Severity::Critical), with_connections: true }),
            Record::Gap(Gap { dropped: 7 }),
            Record::Error(ErrorRecord { message: "no".into() }),
        ] {
            let line = serde_json::to_string(&rec).unwrap();
            assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), rec, "{line}");
        }
    }

    #[test]
    fn unknown_record_types_and_fields_are_tolerated() {
        let other: Record = serde_json::from_str(r#"{"type":"stats","seen":3}"#).unwrap();
        assert_eq!(other, Record::Other);
        let future: Record = serde_json::from_str(r#"{"type":"from_the_future"}"#).unwrap();
        assert_eq!(future, Record::Other);
        let gap: Record = serde_json::from_str(r#"{"type":"gap","dropped":2,"new_field":true}"#).unwrap();
        assert_eq!(gap, Record::Gap(Gap { dropped: 2 }));
    }

    #[test]
    fn requests() {
        let req: Request =
            serde_json::from_str(r#"{"type":"subscribe","min_severity":"warning"}"#).unwrap();
        assert_eq!(
            req,
            Request::Subscribe(Subscribe { min_severity: Some(Severity::Warning), with_connections: false })
        );
        let line = serde_json::to_string(&Request::Subscribe(Subscribe::default())).unwrap();
        assert_eq!(line, r#"{"type":"subscribe","min_severity":null,"with_connections":false}"#);
    }

    #[test]
    fn effective_rules_exclude_the_suppressed() {
        let mut e = exec();
        e.suppressed_rules = vec!["shell-exec".into()];
        assert_eq!(e.effective_rules().collect::<Vec<_>>(), ["stdio-socket"]);
    }
}
