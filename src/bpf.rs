//! Loading and attaching the kernel programs.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, OpenObject};

mod skel {
    #![allow(clippy::all, dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals)]
    include!(concat!(env!("OUT_DIR"), "/sysdrome.skel.rs"));
}

pub use skel::types;
pub use skel::SysdromeSkel;

/// State of an optional part of the kernel side, as reported in `start`
/// records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Feature {
    On,
    /// Disabled in the configuration.
    Off,
    /// Wanted, but this kernel would not take the programs for it.
    Degraded,
}

impl Feature {
    fn state(wanted: bool, loaded: bool) -> Self {
        match (wanted, loaded) {
            (false, _) => Self::Off,
            (true, true) => Self::On,
            (true, false) => Self::Degraded,
        }
    }
}

/// What was loaded besides exec monitoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Features {
    /// Connection tracking. Without it, `connections` shows stdio sockets
    /// only.
    pub attribution: Feature,
    /// Crash detection.
    pub crash: Feature,
}

/// One attempt per combination of the two optional parts.
pub const LOAD_ATTEMPTS: usize = 4;

/// Open, size, load and attach. With `network` false, the programs that
/// track connections are left out; with `crash_sigmask` 0, the ones that
/// detect crashes.
fn try_load<'obj>(
    storage: &'obj mut MaybeUninit<OpenObject>,
    ringbuf_bytes: u32,
    network: bool,
    crash_sigmask: u64,
) -> Result<SysdromeSkel<'obj>> {
    let mut open = skel::SysdromeSkelBuilder::default()
        .open(storage)
        .context("cannot open BPF object")?;
    open.maps
        .events
        .set_max_entries(ringbuf_bytes)
        .context("cannot size the event ring buffer")?;
    open.maps
        .rodata_data
        .as_deref_mut()
        .context("BPF object has no read-only data")?
        .crash_sigmask = crash_sigmask;
    let crash = crash_sigmask != 0;
    let p = &mut open.progs;
    if !network {
        p.on_accept.set_autoload(false);
        p.on_tcp_connect.set_autoload(false);
        p.on_udp4_connect.set_autoload(false);
        p.on_udp6_connect.set_autoload(false);
        p.on_sock_state.set_autoload(false);
    }
    if !crash {
        p.on_signal.set_autoload(false);
    }
    // Fork and exit maintain the per-process state of both.
    if !network && !crash {
        p.on_fork.set_autoload(false);
        p.on_exit.set_autoload(false);
    }
    let mut skel = open.load().context(
        "cannot load BPF programs (needs root or CAP_BPF+CAP_PERFMON, \
         and a kernel with BTF at /sys/kernel/btf/vmlinux)",
    )?;
    skel.attach().context("cannot attach BPF programs")?;
    Ok(skel)
}

/// Load the kernel side. Exec monitoring must work; connection tracking and
/// crash detection are dropped, each on its own if possible, if the kernel
/// refuses them. `crash_sigmask` 0 means crash detection is not wanted.
/// Every failed attempt uses up one storage, and all must outlive the
/// returned skeleton.
pub fn load<'obj>(
    storage: &'obj mut [MaybeUninit<OpenObject>; LOAD_ATTEMPTS],
    ringbuf_bytes: u32,
    want_attribution: bool,
    crash_sigmask: u64,
) -> Result<(SysdromeSkel<'obj>, Features)> {
    let want_crash = crash_sigmask != 0;
    // Most capable first; the last is exec monitoring alone.
    let mut attempts = vec![(want_attribution, want_crash)];
    for fallback in [(want_attribution, false), (false, want_crash), (false, false)] {
        if !attempts.contains(&fallback) {
            attempts.push(fallback);
        }
    }

    let mut first_error = None;
    for (storage, (network, crash)) in storage.iter_mut().zip(attempts) {
        match try_load(storage, ringbuf_bytes, network, if crash { crash_sigmask } else { 0 }) {
            Ok(skel) => {
                let features = Features {
                    attribution: Feature::state(want_attribution, network),
                    crash: Feature::state(want_crash, crash),
                };
                if let Some(e) = &first_error {
                    let mut missing = Vec::new();
                    if features.attribution == Feature::Degraded {
                        missing.push("connection tracking");
                    }
                    if features.crash == Feature::Degraded {
                        missing.push("crash detection");
                    }
                    eprintln!("sysdromed: continuing without {}: {e:#}", missing.join(" and "));
                }
                return Ok((skel, features));
            }
            // If nothing loads, the first failure is the one to report.
            Err(e) => first_error = first_error.or(Some(e)),
        }
    }
    Err(first_error.expect("at least one attempt was made"))
}

/// Events the kernel dropped because the ring buffer was full.
pub fn lost_events(skel: &SysdromeSkel<'_>) -> Result<u64> {
    let key = 0u32.to_ne_bytes();
    let per_cpu = skel
        .maps
        .lost
        .lookup_percpu(&key, MapFlags::ANY)
        .context("cannot read the lost-event counter")?
        .unwrap_or_default();
    Ok(per_cpu
        .iter()
        .filter_map(|v| v.get(..8))
        .map(|v| u64::from_ne_bytes(v.try_into().expect("8-byte slice")))
        .sum())
}

/// The identity (`s_dev`, `i_ino`) the kernel reports in an exec event for
/// each of `paths`, symlinks followed. Paths that cannot be opened are left
/// out.
///
/// The kernel is asked rather than `stat`: on overlayfs and btrfs `st_dev`
/// is a number made up for user space, and nothing an exec event carries
/// would ever equal it.
pub fn file_identities(skel: &SysdromeSkel<'_>, paths: &[PathBuf]) -> Result<Vec<(u32, u64)>> {
    // O_PATH: execute-only binaries count too, and nothing is read.
    let files: Vec<File> = paths
        .iter()
        .filter_map(|p| {
            File::options().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(p).ok()
        })
        .collect();
    if files.is_empty() {
        return Ok(Vec::new());
    }

    let link = skel.links.file_ident.as_ref().context("the file iterator is not attached")?;
    let mut raw = Vec::new();
    libbpf_rs::Iter::new(link)
        .context("cannot open the file iterator")?
        .read_to_end(&mut raw)
        .context("cannot read the file iterator")?;

    // Every thread of this process is listed with the same table.
    let mut by_fd = HashMap::new();
    const RECORD: usize = std::mem::size_of::<types::file_ident>();
    for rec in raw.as_chunks::<RECORD>().0 {
        let field = |at: usize, len: usize| &rec[at..at + len];
        let fd = u32::from_ne_bytes(field(0, 4).try_into().expect("4 bytes"));
        let dev = u32::from_ne_bytes(field(4, 4).try_into().expect("4 bytes"));
        let ino = u64::from_ne_bytes(field(8, 8).try_into().expect("8 bytes"));
        by_fd.insert(fd, (dev, ino));
    }
    files
        .iter()
        .map(|f| {
            by_fd
                .get(&(f.as_raw_fd() as u32))
                .copied()
                .context("the file iterator did not list a file this process has open")
        })
        .collect()
}
