//! sysdromed — exec monitoring agent.

mod attribution;
mod bpf;
mod config;
mod crash;
mod event;
mod flood;
mod ipc;
mod log;
mod replay;
mod report;
mod rules;
mod whitelist;

use std::cell::RefCell;
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use libbpf_rs::RingBufferBuilder;
use serde::Serialize;
use serde_json::json;
use sysdrome_proto::Record;

use crate::config::{Config, Mode};
use crate::event::{CrashEvent, Event, ExecEvent};
use crate::ipc::{IpcServer, ReportMeta};
use crate::log::LogSink;
use crate::report::{boot_now_ns, Policy, Reporter, ShellIdentifier, RECORD_VERSION};

#[derive(Parser, Debug)]
#[command(name = "sysdromed", version, about = "Exec monitoring agent")]
struct Cli {
    /// Configuration file (TOML). Built-in defaults are used without it.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Report every exec, regardless of the configured mode.
    #[arg(long)]
    paranoid: bool,

    /// Validate the configuration and exit.
    #[arg(long)]
    check_config: bool,

    /// Evaluate recorded events from this JSON-lines file instead of
    /// monitoring the kernel, then exit. Needs no privileges.
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,
}

impl Cli {
    /// The configuration with command-line overrides applied, validated.
    fn load_config(&self) -> Result<(Config, Policy)> {
        let mut cfg = match &self.config {
            Some(path) => Config::load(path)?,
            None => Config::default(),
        };
        if self.paranoid {
            cfg.mode = Mode::Paranoid;
        }
        let policy = Policy::compile(&cfg).context("invalid configuration")?;
        Ok((cfg, policy))
    }
}

struct Pipeline {
    reporter: Reporter,
    sink: LogSink,
    ipc: Option<IpcServer>,
    errors: u64,
}

/// Tell systemd (Type=notify) about a state change. Does nothing when not
/// started by systemd.
fn sd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = UnixDatagram::unbound() else { return };
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let _ = match bytes.strip_prefix(b"@") {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|addr| sock.send_to_addr(state.as_bytes(), &addr))
        }
        None => sock.send_to(state.as_bytes(), &path),
    };
}

impl Pipeline {
    fn fail(&mut self, e: anyhow::Error) {
        self.errors += 1;
        // Say it once; a broken sink would otherwise repeat per exec.
        if self.errors == 1 {
            eprintln!("sysdromed: {e:#}");
        }
    }

    /// Send one record to the log and to IPC clients. `meta` is given for
    /// exec and crash reports, which clients may filter.
    fn emit_with<T: Serialize>(&mut self, record: &T, meta: Option<ReportMeta>) {
        let line: Arc<str> = match serde_json::to_string(record) {
            Ok(mut s) => {
                s.push('\n');
                s.into()
            }
            Err(e) => return self.fail(anyhow!(e).context("serialize record")),
        };
        if let Err(e) = self.sink.write_line(&line) {
            self.fail(e);
        }
        if let Some(ipc) = &self.ipc {
            ipc.publish(&line, meta);
        }
    }

    fn emit<T: Serialize>(&mut self, record: &T) {
        self.emit_with(record, None);
    }

    fn handle(&mut self, ev: ExecEvent) {
        if let Some(record) = self.reporter.report(ev) {
            let meta = ReportMeta {
                severity: record.severity,
                has_connections: !record.connections.is_empty(),
            };
            self.emit_with(&Record::Exec(Box::new(record)), Some(meta));
        }
    }

    fn handle_crash(&mut self, ev: CrashEvent) {
        if let Some(record) = self.reporter.report_crash(ev) {
            let meta = ReportMeta {
                severity: record.severity,
                has_connections: !record.connections.is_empty(),
            };
            self.emit_with(&Record::Crash(Box::new(record)), Some(meta));
        }
    }

    fn handle_raw(&mut self, data: &[u8]) {
        match Event::decode(data) {
            Ok(Event::Exec(ev)) => self.handle(ev),
            Ok(Event::Crash(ev)) => self.handle_crash(ev),
            Err(e) => self.fail(e),
        }
    }

    fn tick(&mut self) {
        for s in self.reporter.tick(boot_now_ns()) {
            self.emit(&Record::Suppressed(s));
        }
        // Who connected to the event stream is worth a line in the log, but
        // is not sent back out to the clients themselves.
        let events = self.ipc.as_ref().map(IpcServer::take_events).unwrap_or_default();
        for mut ev in events {
            ev["v"] = json!(RECORD_VERSION);
            let line = format!("{ev}\n");
            if let Err(e) = self.sink.write_line(&line) {
                self.fail(e);
            }
        }
    }

    fn flush(&mut self) {
        for s in self.reporter.flush(boot_now_ns()) {
            self.emit(&Record::Suppressed(s));
        }
    }

    fn start(&mut self, source: &str, features: Option<bpf::Features>) {
        self.emit(&json!({
            "type": "start",
            "v": RECORD_VERSION,
            "agent": env!("CARGO_PKG_VERSION"),
            "mode": self.reporter.mode(),
            "report_unattributed": !self.reporter.drops_unattributed(),
            "source": source,
            "attribution": features.map(|f| f.attribution),
            "crash": features.map(|f| f.crash),
            "pid": std::process::id(),
        }));
    }

    /// SIGHUP: re-read the configuration and reopen the log. A configuration
    /// that does not validate changes nothing.
    fn reload(&mut self, cli: &Cli, identify: &ShellIdentifier) {
        let loaded = if cli.config.is_none() {
            Err(anyhow!("no configuration file was given, nothing to reload"))
        } else {
            cli.load_config().and_then(|(cfg, mut policy)| {
                policy.resolve_shells(identify).context("cannot identify the shells")?;
                Ok((LogSink::open(&cfg.log)?, policy))
            })
        };
        match loaded {
            Ok((sink, policy)) => {
                self.flush();
                let rules = policy.rule_count();
                self.reporter.set_policy(policy);
                self.sink = sink;
                if let Some(ipc) = &self.ipc {
                    ipc.set_mode(self.reporter.mode());
                }
                self.emit(&json!({
                    "type": "config_reloaded",
                    "v": RECORD_VERSION,
                    "mode": self.reporter.mode(),
                    "report_unattributed": !self.reporter.drops_unattributed(),
                    "rules": rules,
                }));
            }
            Err(e) => {
                let message = format!("configuration reload failed, keeping the old one: {e:#}");
                eprintln!("sysdromed: {message}");
                self.emit(&json!({ "type": "error", "v": RECORD_VERSION, "message": message }));
            }
        }
    }

    fn finish(&mut self, lost: u64) {
        self.flush();
        let c = &self.reporter.counters;
        let stats = json!({
            "type": "stats",
            "v": RECORD_VERSION,
            "seen": c.seen,
            "reported": c.reported,
            "crashes_seen": c.crashes_seen,
            "crashes_reported": c.crashes_reported,
            "whitelisted": c.whitelisted,
            "unattributed": c.unattributed,
            "suppressed": c.suppressed,
            "rule_hits": c.rule_hits,
            "lost": lost,
            "errors": self.errors,
        });
        self.emit(&stats);
        if let Some(ipc) = &self.ipc {
            ipc.shutdown();
        }
    }
}

fn run_replay(mut pipeline: Pipeline, path: &std::path::Path) -> Result<()> {
    let events = replay::read_events(path)?;
    pipeline.start("replay", None);
    for ev in events {
        pipeline.handle(ev);
    }
    pipeline.finish(0);
    Ok(())
}

fn run_bpf(pipeline: Pipeline, cli: &Cli, cfg: &Config) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, Arc::clone(&stop)).context("install signal handler")?;
    }
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload))
        .context("install signal handler")?;

    // Validated when the policy was compiled.
    let crash_sigmask = if cfg.crash.enabled { crash::signal_mask(&cfg.crash.signals)? } else { 0 };
    let mut storage = [const { MaybeUninit::uninit() }; bpf::LOAD_ATTEMPTS];
    let (skel, features) =
        bpf::load(&mut storage, cfg.bpf.ringbuf_bytes, cfg.bpf.attribution, crash_sigmask)?;

    let identify = |paths: &[PathBuf]| bpf::file_identities(&skel, paths);
    let mut pipeline = pipeline;
    pipeline
        .reporter
        .policy_mut()
        .resolve_shells(&identify)
        .context("cannot identify the shells")?;

    let pipeline = RefCell::new(pipeline);
    let mut builder = RingBufferBuilder::new();
    builder
        .add(&skel.maps.events, |data| {
            pipeline.borrow_mut().handle_raw(data);
            0
        })
        .context("cannot set up the ring buffer")?;
    let ring = builder.build().context("cannot open the ring buffer")?;

    // Written only once the programs are attached: readers may treat this
    // record as "every exec from now on is seen".
    if features.attribution != bpf::Feature::On && pipeline.borrow().reporter.drops_unattributed() {
        eprintln!(
            "sysdromed: connection tracking is not active, so only execs with a socket on \
             stdin/stdout/stderr will be reported; set report_unattributed = true to report the rest"
        );
    }
    pipeline.borrow_mut().start("bpf", Some(features));
    sd_notify("READY=1");

    while !stop.load(Ordering::Relaxed) {
        if reload.swap(false, Ordering::Relaxed) {
            pipeline.borrow_mut().reload(cli, &identify);
        }
        match ring.poll(Duration::from_millis(100)) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("ring buffer poll failed"),
        }
        pipeline.borrow_mut().tick();
    }

    sd_notify("STOPPING=1");
    // Pick up whatever was submitted before the signal arrived.
    ring.consume().context("ring buffer drain failed")?;
    let lost = bpf::lost_events(&skel)?;
    pipeline.borrow_mut().finish(lost);
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let (cfg, policy) = cli.load_config()?;
    if cli.check_config {
        println!("configuration OK ({} rules)", policy.rule_count());
        return Ok(());
    }
    let mode = policy.mode;
    let mut pipeline =
        Pipeline { reporter: Reporter::new(policy), sink: LogSink::open(&cfg.log)?, ipc: None, errors: 0 };
    match &cli.replay {
        Some(path) => run_replay(pipeline, path),
        None => {
            if cfg.ipc.enabled {
                pipeline.ipc = Some(IpcServer::start(&cfg.ipc, mode).context("cannot start the IPC socket")?);
            }
            run_bpf(pipeline, &cli, &cfg)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sysdromed: {e:#}");
            ExitCode::FAILURE
        }
    }
}
