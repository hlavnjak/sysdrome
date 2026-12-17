//! The decision pipeline: exec and crash events in, log records out.

use std::collections::{BTreeMap, HashMap};
use std::ffi::CStr;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::attribution;
use crate::config::{Config, Mode};
use crate::crash;
use crate::event::{CrashEvent, ExecEvent};
use crate::flood::{self, FloodControl};
use crate::rules::{default_rules, RuleEngine, Severity, ShellSet};
use crate::whitelist::{proc_exe, Whitelist};

pub use sysdrome_proto::{CrashRecord, ExecRecord, ProcRef, SuppressedRecord, RECORD_VERSION};

/// Looks up the identity (`s_dev`, `i_ino`) the kernel reports for each path
/// it can open, in the form exec events carry it.
pub type ShellIdentifier<'a> = dyn Fn(&[PathBuf]) -> Result<Vec<(u32, u64)>> + 'a;

/// A validated configuration, ready to evaluate events against.
pub struct Policy {
    pub mode: Mode,
    report_unattributed: bool,
    crash_severity: Severity,
    engine: RuleEngine,
    whitelist: Whitelist,
    flood: FloodControl,
}

impl Policy {
    pub fn compile(cfg: &Config) -> Result<Self> {
        let n = cfg.bpf.ringbuf_bytes;
        if !n.is_power_of_two() || n < 4096 {
            bail!("bpf.ringbuf_bytes must be a power of two and at least 4096, got {n}");
        }
        if cfg.ipc.queue == 0 {
            bail!("ipc.queue must be at least 1");
        }
        // Checked even when disabled, so that a typo does not wait for the
        // day the feature is turned on.
        if crash::signal_mask(&cfg.crash.signals)? == 0 && cfg.crash.enabled {
            bail!("crash.enabled is set but crash.signals is empty");
        }
        let shells = ShellSet::new(&cfg.shells.paths)?;
        let engine = match &cfg.rules {
            Some(rules) => RuleEngine::new(shells, rules)?,
            None => RuleEngine::new(shells, &default_rules())?,
        };
        Ok(Self {
            mode: cfg.mode,
            report_unattributed: cfg.report_unattributed,
            crash_severity: cfg.crash.severity,
            engine,
            whitelist: Whitelist::new(&cfg.whitelist)?,
            flood: FloodControl::new(&cfg.flood)?,
        })
    }

    /// Identify the shells the way the kernel does.
    pub fn resolve_shells(&mut self, identify: &ShellIdentifier) -> Result<()> {
        let shells = self.engine.shells_mut();
        let identities = identify(shells.paths())?;
        shells.set_identities(identities);
        Ok(())
    }

    pub fn rule_count(&self) -> usize {
        self.engine.len()
    }

    /// Whether rule matches without any connection on record are dropped.
    pub fn drops_unattributed(&self) -> bool {
        self.mode == Mode::Normal && !self.report_unattributed
    }
}

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Counters {
    /// Exec events evaluated.
    pub seen: u64,
    /// Exec records written.
    pub reported: u64,
    /// Crash events evaluated.
    pub crashes_seen: u64,
    /// Crash records written.
    pub crashes_reported: u64,
    /// Not reported because of the whitelist.
    pub whitelisted: u64,
    /// Not reported because no connection was on record for the exec.
    pub unattributed: u64,
    /// Not reported because of flood control.
    pub suppressed: u64,
    pub rule_hits: BTreeMap<String, u64>,
}

/// Nanoseconds to add to a boot-clock timestamp to get wall-clock time.
fn boot_to_wall_offset_ns() -> i128 {
    clock_ns(libc::CLOCK_REALTIME) as i128 - clock_ns(libc::CLOCK_BOOTTIME) as i128
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid out-pointer; these clocks always exist.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Now, on the clock the kernel stamps events with.
pub fn boot_now_ns() -> u64 {
    clock_ns(libc::CLOCK_BOOTTIME)
}

fn lookup_user(uid: u32) -> Option<String> {
    // SAFETY: passwd is plain data; zeroed is a valid initial value.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the given lengths.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: on success pw_name points to a NUL-terminated string in buf.
    Some(unsafe { CStr::from_ptr(pwd.pw_name) }.to_string_lossy().into_owned())
}

pub struct Reporter {
    policy: Policy,
    wall_offset_ns: i128,
    run_id: String,
    seq: u64,
    users: HashMap<u32, Option<String>>,
    exe_of: Box<dyn Fn(u32) -> Option<PathBuf>>,
    pub counters: Counters,
}

impl Reporter {
    pub fn new(policy: Policy) -> Self {
        let start = OffsetDateTime::now_utc().unix_timestamp();
        Self {
            policy,
            wall_offset_ns: boot_to_wall_offset_ns(),
            run_id: format!("{start:08x}"),
            seq: 0,
            users: HashMap::new(),
            exe_of: Box::new(proc_exe),
            counters: Counters::default(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.policy.mode
    }

    pub fn drops_unattributed(&self) -> bool {
        self.policy.drops_unattributed()
    }

    /// Swap in a new policy. Record ids and counters carry on. Call
    /// `flush` first: pending flood summaries belong to the old policy.
    pub fn policy_mut(&mut self) -> &mut Policy {
        &mut self.policy
    }

    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
        self.users.clear();
    }

    fn timestamp(&self, boot_ns: u64) -> String {
        let wall = i128::from(boot_ns) + self.wall_offset_ns;
        OffsetDateTime::from_unix_timestamp_nanos(wall)
            .ok()
            .and_then(|t| t.format(&Rfc3339).ok())
            .unwrap_or_default()
    }

    /// The record to log for this exec, or `None` if it is not reported.
    pub fn report(&mut self, ev: ExecEvent) -> Option<ExecRecord> {
        self.counters.seen += 1;
        let paranoid = self.policy.mode == Mode::Paranoid;

        let matched = self.policy.engine.matching(&ev);
        if matched.is_empty() && !paranoid {
            return None;
        }
        let hit = self.policy.whitelist.check(&ev, &self.exe_of);

        // Rules that still count once the whitelist is applied.
        let effective = matched.iter().filter(|r| hit.is_none() || r.ignore_whitelist);
        let severity = effective.clone().map(|r| r.severity).max();
        let rules: Vec<String> = matched.iter().map(|r| r.id.clone()).collect();
        let suppressed_rules: Vec<String> = match hit {
            Some(_) => matched.iter().filter(|r| !r.ignore_whitelist).map(|r| r.id.clone()).collect(),
            None => Vec::new(),
        };

        for id in &rules {
            *self.counters.rule_hits.entry(id.clone()).or_default() += 1;
        }
        if !paranoid && severity.is_none() {
            self.counters.whitelisted += 1;
            return None;
        }
        let connections = attribution::candidates(&ev);
        if !paranoid {
            if connections.is_empty() && !self.policy.report_unattributed {
                self.counters.unattributed += 1;
                return None;
            }
            let key = flood::Key {
                rules: rules.clone(),
                exe: ev.filename.clone(),
                caller_comm: ev.caller_comm.clone(),
                uid: ev.uid,
            };
            if !self.policy.flood.allow(key, ev.ts_ns) {
                self.counters.suppressed += 1;
                return None;
            }
        }

        self.seq += 1;
        self.counters.reported += 1;
        let user = self.users.entry(ev.uid).or_insert_with(|| lookup_user(ev.uid)).clone();

        Some(ExecRecord {
            v: RECORD_VERSION,
            id: format!("{}-{}", self.run_id, self.seq),
            ts: self.timestamp(ev.ts_ns),
            boot_ns: ev.ts_ns,
            mode: self.policy.mode,
            severity: severity.unwrap_or(Severity::Info),
            rules,
            suppressed_rules,
            whitelisted: hit.is_some(),
            whitelisted_by: hit.map(|h| ProcRef { pid: h.pid, comm: h.comm }),
            pid: ev.pid,
            ppid: ev.ppid,
            uid: ev.uid,
            euid: ev.euid,
            user,
            comm: ev.comm,
            caller_comm: ev.caller_comm,
            exe: ev.filename,
            interp: ev.interp,
            argv: ev.argv,
            argv_truncated: ev.argv_truncated,
            ancestors: ev.ancestors.into_iter().map(|a| ProcRef { pid: a.pid, comm: a.comm }).collect(),
            cgroup_id: ev.cgroup_id,
            pidns: ev.pidns,
            connections,
        })
    }

    /// The record to log for this crash, or `None` if it is not reported.
    ///
    /// Unlike an exec, a crash is reported whether or not a connection is on
    /// record for it: a service that dies is worth a line either way. The
    /// whitelist applies to the crashed process's own name and its
    /// ancestors, so that programs crashing under a developer's terminal
    /// stay quiet.
    pub fn report_crash(&mut self, ev: CrashEvent) -> Option<CrashRecord> {
        self.counters.crashes_seen += 1;
        let paranoid = self.policy.mode == Mode::Paranoid;
        let signal = crash::signal_name(ev.signo);

        let hit = self.policy.whitelist.check_lineage(ev.pid, &ev.comm, &ev.ancestors, &self.exe_of);
        if !paranoid {
            if hit.is_some() {
                self.counters.whitelisted += 1;
                return None;
            }
            let key = flood::Key {
                rules: vec![format!("crash:{signal}")],
                exe: String::new(),
                caller_comm: ev.comm.clone(),
                uid: ev.uid,
            };
            if !self.policy.flood.allow(key, ev.ts_ns) {
                self.counters.suppressed += 1;
                return None;
            }
        }

        self.seq += 1;
        self.counters.crashes_reported += 1;
        let user = self.users.entry(ev.uid).or_insert_with(|| lookup_user(ev.uid)).clone();
        let connections = attribution::crash_candidates(&ev);
        let hex = |v: u64| format!("{v:#x}");

        Some(CrashRecord {
            v: RECORD_VERSION,
            id: format!("{}-{}", self.run_id, self.seq),
            ts: self.timestamp(ev.ts_ns),
            boot_ns: ev.ts_ns,
            mode: self.policy.mode,
            severity: self.policy.crash_severity,
            whitelisted: hit.is_some(),
            whitelisted_by: hit.map(|h| ProcRef { pid: h.pid, comm: h.comm }),
            pid: ev.pid,
            tid: ev.tid,
            ppid: ev.ppid,
            uid: ev.uid,
            euid: ev.euid,
            user,
            comm: ev.comm,
            signal,
            signo: ev.signo,
            si_code: ev.si_code,
            cause: crash::cause(ev.signo, ev.si_code).map(String::from),
            fault_addr: crash::has_fault_addr(ev.signo, ev.si_code).then(|| hex(ev.fault_addr)),
            pc: (ev.pc != 0).then(|| hex(ev.pc)),
            core_dumped: ev.core_dumped,
            ancestors: ev.ancestors.into_iter().map(|a| ProcRef { pid: a.pid, comm: a.comm }).collect(),
            cgroup_id: ev.cgroup_id,
            pidns: ev.pidns,
            connections,
        })
    }

    fn summaries(&mut self, now_ns: u64, all: bool) -> Vec<SuppressedRecord> {
        let ts = self.timestamp(now_ns);
        self.policy
            .flood
            .collect(now_ns, all)
            .into_iter()
            .map(|s| SuppressedRecord {
                v: RECORD_VERSION,
                ts: ts.clone(),
                count: s.count,
                rules: s.key.rules,
                exe: s.key.exe,
                caller_comm: s.key.caller_comm,
                uid: s.key.uid,
            })
            .collect()
    }

    /// Periodic work: flood summaries that have become due.
    pub fn tick(&mut self, now_ns: u64) -> Vec<SuppressedRecord> {
        self.summaries(now_ns, false)
    }

    /// Every pending flood summary (shutdown, reload, end of replay).
    pub fn flush(&mut self, now_ns: u64) -> Vec<SuppressedRecord> {
        self.summaries(now_ns, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Ancestor;

    /// A reporter that keeps unattributed reports, so that tests about
    /// rules, the whitelist and flood control need no connections.
    fn reporter(toml: &str) -> Reporter {
        strict_reporter(&format!("report_unattributed = true\n{toml}"))
    }

    /// A reporter with exactly the given configuration.
    fn strict_reporter(toml: &str) -> Reporter {
        let policy = Policy::compile(&Config::parse(toml).unwrap()).unwrap();
        let mut r = Reporter::new(policy);
        r.exe_of = Box::new(|_| None);
        r
    }

    fn with_conn(mut ev: ExecEvent) -> ExecEvent {
        ev.conns = vec![crate::attribution::tests::sock(9, "10.0.0.5:22", "198.51.100.7:50000")];
        ev
    }

    fn event(filename: &str, caller: &str) -> ExecEvent {
        ExecEvent {
            ts_ns: 1_000_000_000,
            pid: 100,
            ppid: 99,
            comm: crate::rules::basename(filename).to_string(),
            caller_comm: caller.into(),
            filename: filename.into(),
            interp: filename.into(),
            argv: vec![filename.into()],
            ancestors: vec![Ancestor { pid: 99, comm: caller.into() }, Ancestor { pid: 1, comm: "init".into() }],
            ..ExecEvent::default()
        }
    }

    #[test]
    fn example_config_is_valid() {
        let cfg = Config::parse(include_str!("../config/sysdrome.example.toml")).unwrap();
        let policy = Policy::compile(&cfg).unwrap();
        assert_eq!(policy.rule_count(), default_rules().len());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let bad = |t: &str| Config::parse(t).and_then(|c| Policy::compile(&c).map(|_| ())).is_err();
        assert!(bad("moed = 'paranoid'"));
        assert!(bad("mode = 'loud'"));
        assert!(bad("report_unattributed = 'yes'"));
        assert!(bad("[bpf]\nringbuf_bytes = 5000"));
        assert!(bad("[whitelist]\nnames = ['gnome-terminal-server']"));
        assert!(bad("[flood]\nper_second = -1.0"));
        assert!(bad("[ipc]\nqueue = 0"));
        assert!(bad("[crash]\nsignals = ['SIGKILL']"));
        assert!(bad("[crash]\nenabled = true\nsignals = []"));
        assert!(bad("[crash]\nseverity = 'loud'"));
        assert!(bad("[crash]\ntrack_reads = true"));
        assert!(!bad("[crash]\nenabled = true\nsignals = ['SIGSEGV']\nseverity = 'critical'"));
        assert!(bad("[[rule]]\nid = 'x'\nseverity = 'loud'\nwhen = { shell = true }"));
        assert!(bad("[[rule]]\nid = 'x'\nseverity = 'info'\nwhen = { argv_regex = '(' }"));
        assert!(!bad(""));
    }

    #[test]
    fn normal_mode_reports_only_rule_matches() {
        let mut r = reporter("");
        assert!(r.report(event("/bin/true", "cron")).is_none());
        let rec = r.report(event("/bin/sh", "cron")).unwrap();
        assert_eq!(rec.rules, ["shell-exec"]);
        assert_eq!(rec.severity, Severity::Warning);
        assert!(!rec.whitelisted);
        assert_eq!(r.counters.seen, 2);
        assert_eq!(r.counters.reported, 1);
    }

    #[test]
    fn unattributed_matches_are_dropped_by_default() {
        let mut r = strict_reporter("");
        assert!(r.drops_unattributed());
        assert!(r.report(event("/bin/sh", "nginx")).is_none());
        assert_eq!(r.counters.unattributed, 1);
        assert_eq!(r.counters.reported, 0);
        assert_eq!(r.counters.rule_hits["shell-exec"], 1);

        // A connection in the lineage is enough...
        let rec = r.report(with_conn(event("/bin/sh", "nginx"))).unwrap();
        assert_eq!(rec.connections.len(), 1);
        // ...and so is a socket on stdio.
        let mut ev = event("/bin/sh", "cron");
        ev.stdio = vec![crate::attribution::tests::sock(7, "10.0.0.5:51822", "203.0.113.9:4444")];
        assert_eq!(r.report(ev).unwrap().connections.len(), 1);
        assert_eq!((r.counters.unattributed, r.counters.reported), (1, 2));

        // A connection does not make an exec reportable by itself.
        assert!(r.report(with_conn(event("/bin/true", "nginx"))).is_none());
        assert_eq!(r.counters.unattributed, 1);
    }

    #[test]
    fn unattributed_drops_come_after_the_whitelist_and_before_flood_control() {
        let mut r = strict_reporter("[whitelist]\nnames = ['alacritty']\n[flood]\nburst = 1\nper_second = 0.0");
        assert!(r.report(event("/bin/sh", "alacritty")).is_none());
        assert_eq!((r.counters.whitelisted, r.counters.unattributed), (1, 0));

        // Dropped execs use up none of the flood allowance.
        assert!((0..5).all(|_| r.report(event("/bin/sh", "cron")).is_none()));
        assert!(r.report(with_conn(event("/bin/sh", "cron"))).is_some());
        assert_eq!((r.counters.unattributed, r.counters.suppressed), (5, 0));
    }

    #[test]
    fn report_unattributed_and_paranoid_keep_unattributed_execs() {
        let mut r = strict_reporter("report_unattributed = true");
        assert!(!r.drops_unattributed());
        assert!(r.report(event("/bin/sh", "cron")).unwrap().connections.is_empty());

        let mut r = strict_reporter("mode = 'paranoid'");
        assert!(!r.drops_unattributed());
        assert!(r.report(event("/bin/true", "cron")).is_some());
        assert_eq!(r.counters.unattributed, 0);
    }

    #[test]
    fn severity_is_the_highest_matching() {
        let mut r = reporter("");
        let rec = r.report(event("/bin/sh", "nginx")).unwrap();
        assert_eq!(rec.rules, ["shell-exec", "service-spawns-shell"]);
        assert_eq!(rec.severity, Severity::Critical);
    }

    #[test]
    fn whitelist_suppresses_in_normal_mode() {
        let mut r = reporter("[whitelist]\nnames = ['alacritty']");
        assert!(r.report(event("/bin/sh", "alacritty")).is_none());
        assert!(r.report(event("/bin/sh", "cron")).is_some());
        assert_eq!(r.counters.whitelisted, 1);
        assert_eq!(r.counters.rule_hits["shell-exec"], 2);
    }

    #[test]
    fn ignore_whitelist_rules_survive_the_whitelist() {
        let mut r = reporter("[whitelist]\nnames = ['alacritty']");
        let mut ev = event("/bin/sh", "alacritty");
        ev.stdio = vec![crate::attribution::tests::sock(7, "10.0.0.5:51822", "203.0.113.9:4444")];
        let rec = r.report(ev).unwrap();
        // All matches are listed, but only the surviving rule sets severity.
        assert_eq!(rec.rules, ["shell-exec", "stdio-socket"]);
        assert_eq!(rec.severity, Severity::Critical);
        assert!(rec.whitelisted);
        assert_eq!(rec.whitelisted_by, Some(ProcRef { pid: 100, comm: "alacritty".into() }));
        assert_eq!(rec.connections.len(), 1);
        assert_eq!(rec.connections[0].remote, Some("203.0.113.9:4444".parse().unwrap()));
        assert_eq!(rec.suppressed_rules, ["shell-exec"]);
        assert_eq!(rec.boot_ns, 1_000_000_000);
    }

    #[test]
    fn paranoid_reports_everything_and_marks_whitelisted() {
        let mut r = reporter("mode = 'paranoid'\n[whitelist]\nnames = ['alacritty']\n[flood]\nburst = 1");
        let benign = r.report(event("/bin/true", "cron")).unwrap();
        assert!(benign.rules.is_empty());
        assert_eq!(benign.severity, Severity::Info);

        let wl = r.report(event("/bin/sh", "alacritty")).unwrap();
        assert!(wl.whitelisted);
        assert_eq!(wl.rules, ["shell-exec"]);
        assert_eq!(wl.severity, Severity::Info, "whitelisted rule does not raise severity");
        assert_eq!(wl.suppressed_rules, ["shell-exec"]);
        assert!(benign.suppressed_rules.is_empty());

        // Flood control is off in paranoid mode.
        assert!((0..50).all(|_| r.report(event("/bin/sh", "cron")).is_some()));
        assert_ne!(benign.id, wl.id);
    }

    #[test]
    fn flood_control_limits_and_summarises() {
        let mut r = reporter("[flood]\nburst = 3\nper_second = 0.0");
        let reported = (0..10).filter(|_| r.report(event("/bin/sh", "cron")).is_some()).count();
        assert_eq!(reported, 3);
        // A different caller is a different report.
        assert!(r.report(event("/bin/sh", "atd")).is_some());

        assert!(r.tick(2_000_000_000).is_empty(), "summary not due yet");
        let s = r.flush(2_000_000_000);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].count, s[0].exe.as_str(), s[0].caller_comm.as_str()), (7, "/bin/sh", "cron"));
        assert_eq!(r.counters.suppressed, 7);
        assert!(r.flush(3_000_000_000).is_empty());
    }

    #[test]
    fn custom_rules_replace_the_defaults() {
        let mut r = reporter(
            "[[rule]]\nid = 'any-curl'\nseverity = 'notice'\nwhen = { exe_name = ['curl'] }",
        );
        assert!(r.report(event("/bin/sh", "cron")).is_none());
        let rec = r.report(event("/usr/bin/curl", "cron")).unwrap();
        assert_eq!((rec.rules, rec.severity), (vec!["any-curl".to_string()], Severity::Notice));
    }

    #[test]
    fn policy_swap_keeps_ids_unique() {
        let mut r = reporter("");
        let a = r.report(event("/bin/sh", "cron")).unwrap();
        r.set_policy(Policy::compile(&Config::parse("").unwrap()).unwrap());
        assert!(r.report(event("/bin/sh", "cron")).is_none(), "the new policy drops unattributed");
        r.set_policy(Policy::compile(&Config::parse("mode = 'paranoid'").unwrap()).unwrap());
        let b = r.report(event("/bin/true", "cron")).unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(r.mode(), Mode::Paranoid);
    }

    fn crash_of(comm: &str, parent: &str) -> CrashEvent {
        CrashEvent {
            ts_ns: 1_000_000_000,
            pid: 100,
            tid: 104,
            ppid: 99,
            comm: comm.into(),
            signo: libc::SIGSEGV,
            si_code: 1,
            fault_addr: 0x4141_4141_4141_4141,
            pc: 0x55d0_c1a2_b3f4,
            core_dumped: true,
            ancestors: vec![Ancestor { pid: 99, comm: parent.into() }, Ancestor { pid: 1, comm: "init".into() }],
            ..CrashEvent::default()
        }
    }

    #[test]
    fn crashes_are_reported_with_or_without_a_connection() {
        // The strict default drops unattributed execs, but not crashes.
        let mut r = strict_reporter("");
        let rec = r.report_crash(crash_of("nginx", "nginx")).unwrap();
        assert_eq!((rec.signal.as_str(), rec.signo, rec.cause.as_deref()), ("SIGSEGV", libc::SIGSEGV, Some("SEGV_MAPERR")));
        assert_eq!(rec.fault_addr.as_deref(), Some("0x4141414141414141"));
        assert_eq!(rec.pc.as_deref(), Some("0x55d0c1a2b3f4"));
        assert_eq!((rec.pid, rec.tid, rec.core_dumped), (100, 104, true));
        assert_eq!(rec.severity, Severity::Warning);
        assert_eq!(rec.boot_ns, 1_000_000_000);
        assert!(rec.connections.is_empty());

        let mut ev = crash_of("nginx", "nginx");
        ev.conns = vec![crate::attribution::tests::sock(9, "10.0.0.5:443", "198.51.100.7:50000")];
        let rec2 = r.report_crash(ev).unwrap();
        assert_eq!(rec2.connections.len(), 1);
        assert_eq!(rec2.connections[0].confidence, attribution::Confidence::Medium);
        assert_ne!(rec.id, rec2.id);
        assert_eq!((r.counters.crashes_seen, r.counters.crashes_reported, r.counters.seen), (2, 2, 0));
    }

    #[test]
    fn crash_details_that_do_not_apply_are_left_out() {
        let mut r = strict_reporter("[crash]\nseverity = 'critical'");
        let mut ev = crash_of("worker", "init");
        (ev.signo, ev.si_code, ev.pc, ev.core_dumped) = (libc::SIGABRT, -6, 0, false);
        let rec = r.report_crash(ev).unwrap();
        assert_eq!((rec.signal.as_str(), rec.cause.as_deref()), ("SIGABRT", Some("SI_TKILL")));
        assert_eq!((rec.fault_addr, rec.pc), (None, None), "abort() has no fault address");
        assert_eq!(rec.severity, Severity::Critical);
    }

    #[test]
    fn crash_whitelist_and_flood_control() {
        let mut r = strict_reporter("[whitelist]\nnames = ['alacritty', 'crashy']\n[flood]\nburst = 2\nper_second = 0.0");
        assert!(r.report_crash(crash_of("a.out", "alacritty")).is_none(), "ancestor is whitelisted");
        assert!(r.report_crash(crash_of("crashy", "init")).is_none(), "own name is whitelisted");
        assert_eq!(r.counters.whitelisted, 2);

        let reported = (0..5).filter(|_| r.report_crash(crash_of("nginx", "init")).is_some()).count();
        assert_eq!(reported, 2);
        // Another signal, or another program, is another report.
        let mut abrt = crash_of("nginx", "init");
        abrt.signo = libc::SIGABRT;
        assert!(r.report_crash(abrt).is_some());
        assert!(r.report_crash(crash_of("redis-server", "init")).is_some());

        let s = r.flush(2_000_000_000);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].count, s[0].rules.as_slice(), s[0].caller_comm.as_str(), s[0].exe.as_str()),
                   (3, ["crash:SIGSEGV".to_string()].as_slice(), "nginx", ""));
        assert_eq!((r.counters.crashes_seen, r.counters.crashes_reported, r.counters.suppressed), (9, 4, 3));
    }

    #[test]
    fn paranoid_reports_whitelisted_crashes_and_marks_them() {
        let mut r = strict_reporter("mode = 'paranoid'\n[whitelist]\nnames = ['alacritty']\n[flood]\nburst = 1");
        let rec = r.report_crash(crash_of("a.out", "alacritty")).unwrap();
        assert!(rec.whitelisted);
        assert_eq!(rec.whitelisted_by, Some(ProcRef { pid: 99, comm: "alacritty".into() }));
        assert!((0..5).all(|_| r.report_crash(crash_of("nginx", "init")).is_some()));
    }

    #[test]
    fn timestamps_are_rfc3339() {
        let ts = reporter("").timestamp(1_000_000_000);
        assert!(ts.contains('T') && ts.ends_with('Z'), "{ts}");
    }
}
