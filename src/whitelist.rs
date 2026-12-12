//! Whitelisting by process name.

use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::config::{WhitelistConfig, ANCESTORS_MAX};
use crate::event::{Ancestor, ExecEvent};
use crate::rules::check_comm_names;

/// The process whose name made an exec whitelisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub pid: u32,
    pub comm: String,
}

#[derive(Debug)]
pub struct Whitelist {
    names: HashSet<String>,
    depth: usize,
    verify_exe: bool,
    paths: HashSet<PathBuf>,
}

/// Executable of a live process, as the kernel resolves it.
pub fn proc_exe(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

impl Whitelist {
    pub fn new(cfg: &WhitelistConfig) -> Result<Self> {
        check_comm_names("whitelist.names", &cfg.names)?;
        if cfg.ancestor_depth > ANCESTORS_MAX {
            bail!(
                "whitelist.ancestor_depth is {}, but only {ANCESTORS_MAX} ancestors are captured",
                cfg.ancestor_depth
            );
        }
        if cfg.verify_exe && !cfg.names.is_empty() && cfg.paths.is_empty() {
            bail!("whitelist.verify_exe is set but whitelist.paths is empty: nothing could ever match");
        }
        // /proc/<pid>/exe is fully resolved, so resolve the configured paths
        // the same way (/bin/x may be a symlink to /usr/bin/x). A path that
        // does not exist here is kept as written.
        let paths = cfg
            .paths
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect();
        Ok(Self {
            names: cfg.names.iter().cloned().collect(),
            depth: cfg.ancestor_depth as usize,
            verify_exe: cfg.verify_exe,
            paths,
        })
    }

    /// Whether the exec is whitelisted, and by whom.
    ///
    /// The caller is checked first, then ancestors nearest first. With
    /// `verify_exe`, only ancestors can match: the caller's own executable
    /// was replaced by the exec, so its name cannot be verified any more.
    /// In the usual fork-then-exec case the caller's name is its parent's,
    /// which is the first ancestor.
    ///
    /// `exe_of` resolves a pid to its executable; a process that has already
    /// exited resolves to `None` and does not match.
    pub fn check(&self, ev: &ExecEvent, exe_of: &dyn Fn(u32) -> Option<PathBuf>) -> Option<Hit> {
        self.check_lineage(ev.pid, &ev.caller_comm, &ev.ancestors, exe_of)
    }

    /// The same check for any process: `name` is the name process `pid`
    /// goes by, and is not trusted under `verify_exe`.
    pub fn check_lineage(
        &self,
        pid: u32,
        name: &str,
        ancestors: &[Ancestor],
        exe_of: &dyn Fn(u32) -> Option<PathBuf>,
    ) -> Option<Hit> {
        if self.names.is_empty() {
            return None;
        }
        if !self.verify_exe && self.names.contains(name) {
            return Some(Hit { pid, comm: name.to_string() });
        }
        ancestors
            .iter()
            .take(self.depth)
            .find(|a| {
                self.names.contains(&a.comm)
                    && (!self.verify_exe || exe_of(a.pid).is_some_and(|p| self.paths.contains(&p)))
            })
            .map(|a| Hit { pid: a.pid, comm: a.comm.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Ancestor;

    fn cfg(names: &[&str]) -> WhitelistConfig {
        WhitelistConfig { names: names.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    fn ev(caller: &str, ancestors: &[(u32, &str)]) -> ExecEvent {
        ExecEvent {
            pid: 100,
            caller_comm: caller.into(),
            ancestors: ancestors.iter().map(|&(pid, c)| Ancestor { pid, comm: c.into() }).collect(),
            ..ExecEvent::default()
        }
    }

    fn no_exe(_: u32) -> Option<PathBuf> {
        None
    }

    #[test]
    fn empty_whitelist_matches_nothing() {
        let w = Whitelist::new(&cfg(&[])).unwrap();
        assert_eq!(w.check(&ev("", &[(1, "")]), &no_exe), None);
    }

    #[test]
    fn caller_and_ancestors() {
        let w = Whitelist::new(&cfg(&["alacritty"])).unwrap();
        assert_eq!(
            w.check(&ev("alacritty", &[(50, "alacritty")]), &no_exe),
            Some(Hit { pid: 100, comm: "alacritty".into() })
        );
        assert_eq!(
            w.check(&ev("make", &[(60, "make"), (50, "zsh"), (40, "alacritty"), (1, "systemd")]), &no_exe),
            Some(Hit { pid: 40, comm: "alacritty".into() })
        );
        assert_eq!(w.check(&ev("nginx", &[(60, "nginx"), (1, "systemd")]), &no_exe), None);
    }

    #[test]
    fn depth_limits_the_ancestor_search() {
        let lineage = [(60, "make"), (50, "zsh"), (40, "alacritty")];
        let with_depth = |d| Whitelist::new(&WhitelistConfig { ancestor_depth: d, ..cfg(&["alacritty"]) }).unwrap();
        assert!(with_depth(3).check(&ev("make", &lineage), &no_exe).is_some());
        assert!(with_depth(2).check(&ev("make", &lineage), &no_exe).is_none());
        assert!(with_depth(0).check(&ev("make", &lineage), &no_exe).is_none());
        // Depth 0 still checks the caller.
        assert!(with_depth(0).check(&ev("alacritty", &lineage), &no_exe).is_some());
    }

    #[test]
    fn verify_exe_requires_a_listed_executable() {
        let w = Whitelist::new(&WhitelistConfig {
            verify_exe: true,
            paths: vec!["/nonexistent/bin/alacritty".into()],
            ..cfg(&["alacritty"])
        })
        .unwrap();
        let e = ev("alacritty", &[(40, "alacritty")]);
        let real = |pid: u32| (pid == 40).then(|| PathBuf::from("/nonexistent/bin/alacritty"));
        let forged = |_: u32| Some(PathBuf::from("/usr/bin/python3"));

        assert_eq!(w.check(&e, &real), Some(Hit { pid: 40, comm: "alacritty".into() }));
        assert_eq!(w.check(&e, &forged), None);
        assert_eq!(w.check(&e, &no_exe), None, "exited process cannot be verified");
        // The caller's name alone is not enough under verify_exe.
        assert_eq!(w.check(&ev("alacritty", &[(60, "zsh")]), &real), None);
    }

    #[test]
    fn rejects_bad_config() {
        assert!(Whitelist::new(&cfg(&["gnome-terminal-server"])).is_err());
        assert!(Whitelist::new(&WhitelistConfig { ancestor_depth: 17, ..cfg(&[]) }).is_err());
        assert!(Whitelist::new(&WhitelistConfig { verify_exe: true, ..cfg(&["a"]) }).is_err());
    }
}
