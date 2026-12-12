//! Configuration file model.
//!
//! This is only the on-disk shape. `policy::Policy::compile` turns it into
//! what the pipeline evaluates, and is where most validation happens.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::rules::Severity;

/// The kernel keeps 15 characters of a process name.
pub const COMM_MAX: usize = 15;
/// Ancestors captured per event (ANCESTORS_MAX in bpf/sysdrome.h).
pub const ANCESTORS_MAX: u32 = 16;

pub use sysdrome_proto::Mode;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub mode: Mode,
    /// Also report rule matches for which no connection is on record. Off by
    /// default: an exec that cannot be tied to any connection is most often
    /// local activity. Has no bearing on paranoid mode, which reports all.
    pub report_unattributed: bool,
    pub log: LogConfig,
    pub ipc: IpcConfig,
    pub bpf: BpfConfig,
    pub crash: CrashConfig,
    pub shells: ShellsConfig,
    pub whitelist: WhitelistConfig,
    pub flood: FloodConfig,
    /// `[[rule]]` tables. When absent, the built-in rule set is used; when
    /// present, it replaces the built-in set entirely.
    #[serde(rename = "rule")]
    pub rules: Option<Vec<RuleConfig>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// JSON-lines file, opened for append.
    pub file: Option<PathBuf>,
    /// Also write records to stdout. Implied when no file is set.
    pub stdout: bool,
}

/// Event stream for other local daemons. Read at startup only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IpcConfig {
    pub enabled: bool,
    /// Unix socket path. Created with mode 0660.
    pub socket: PathBuf,
    /// Group that may connect, besides the user the agent runs as.
    pub group: Option<String>,
    /// Records queued per client before its oldest are discarded.
    pub queue: u32,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self { enabled: false, socket: "/run/sysdrome/events.sock".into(), group: None, queue: 1024 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BpfConfig {
    /// Not reloadable: takes effect at startup only.
    pub ringbuf_bytes: u32,
    /// Track connections so that execs can be attributed to them. Not
    /// reloadable.
    pub attribution: bool,
}

impl Default for BpfConfig {
    fn default() -> Self {
        Self { ringbuf_bytes: 8 * 1024 * 1024, attribution: true }
    }
}

/// Reporting of processes killed by a fault.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CrashConfig {
    /// Not reloadable: takes effect at startup only.
    pub enabled: bool,
    /// Deaths by these signals are crashes. Not reloadable.
    pub signals: Vec<String>,
    /// Severity given to crash records.
    pub severity: Severity,
}

impl Default for CrashConfig {
    fn default() -> Self {
        Self { enabled: false, signals: crate::crash::default_signals(), severity: Severity::Warning }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ShellsConfig {
    pub paths: Vec<PathBuf>,
}

impl Default for ShellsConfig {
    fn default() -> Self {
        let paths = [
            "/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/bin/ash", "/bin/ksh",
            "/usr/bin/fish", "/bin/busybox",
        ];
        Self { paths: paths.iter().map(PathBuf::from).collect() }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WhitelistConfig {
    /// Process names (comm). Empty by default: nothing is whitelisted until
    /// the administrator says so.
    pub names: Vec<String>,
    /// How many ancestors to check besides the caller; 0 = caller only.
    pub ancestor_depth: u32,
    /// Require a matching ancestor's executable to be one of `paths`.
    pub verify_exe: bool,
    pub paths: Vec<PathBuf>,
}

impl Default for WhitelistConfig {
    fn default() -> Self {
        Self { names: Vec::new(), ancestor_depth: ANCESTORS_MAX, verify_exe: false, paths: Vec::new() }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FloodConfig {
    /// Identical reports let through before limiting starts; 0 disables.
    pub burst: u32,
    /// Sustained rate of identical reports afterwards.
    pub per_second: f64,
}

impl Default for FloodConfig {
    fn default() -> Self {
        Self { burst: 20, per_second: 5.0 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    pub severity: Severity,
    #[serde(default)]
    pub ignore_whitelist: bool,
    pub when: WhenConfig,
}

/// Every field that is set must hold for the rule to match.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct WhenConfig {
    /// The binary or its #! interpreter is one of `[shells].paths`.
    pub shell: Option<bool>,
    /// Basename of the binary or its interpreter.
    pub exe_name: Option<Vec<String>>,
    /// Globs on the path as it was passed to exec.
    pub exe_path: Option<Vec<String>>,
    /// Regex on the arguments joined by single spaces.
    pub argv_regex: Option<String>,
    /// stdin, stdout or stderr is a TCP/UDP socket.
    pub stdio_socket: Option<bool>,
    /// The binary has no name on disk (memfd, or unlinked).
    pub fileless: Option<bool>,
    /// The caller or any captured ancestor has one of these names.
    pub lineage_name: Option<Vec<String>>,
    pub uid: Option<Vec<u32>>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).context("invalid configuration")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }
}
