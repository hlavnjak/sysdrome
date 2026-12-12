//! Signals that count as a crash, and their names.

use anyhow::{bail, Result};

/// Signals a `[crash] signals` entry may name: the ones raised for a fault
/// or by a process against itself when it finds its own state corrupt.
const SIGNALS: [(&str, i32); 7] = [
    ("SIGSEGV", libc::SIGSEGV),
    ("SIGBUS", libc::SIGBUS),
    ("SIGILL", libc::SIGILL),
    ("SIGFPE", libc::SIGFPE),
    ("SIGABRT", libc::SIGABRT),
    ("SIGSYS", libc::SIGSYS),
    ("SIGTRAP", libc::SIGTRAP),
];

pub fn default_signals() -> Vec<String> {
    ["SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGSYS"].map(String::from).to_vec()
}

/// The kernel-side filter: bit n set means signal n is watched.
pub fn signal_mask(names: &[String]) -> Result<u64> {
    let mut mask = 0u64;
    for name in names {
        let Some(&(_, signo)) = SIGNALS.iter().find(|(n, _)| n == name) else {
            let known: Vec<&str> = SIGNALS.iter().map(|(n, _)| *n).collect();
            bail!("crash.signals: unknown signal {name:?} (one of {})", known.join(", "));
        };
        mask |= 1 << signo;
    }
    Ok(mask)
}

pub fn signal_name(signo: i32) -> String {
    match SIGNALS.iter().find(|(_, n)| *n == signo) {
        Some((name, _)) => (*name).into(),
        None => format!("SIG{signo}"),
    }
}

/// Whether `si_addr` means something for this signal and code.
pub fn has_fault_addr(signo: i32, si_code: i32) -> bool {
    si_code > 0
        && si_code != SI_KERNEL
        && [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE].contains(&signo)
}

const SI_KERNEL: i32 = 0x80;

/// Name of an `si_code`, where it has one. Codes above zero are specific to
/// the signal; the rest say who sent it.
pub fn cause(signo: i32, si_code: i32) -> Option<&'static str> {
    let table: &[&str] = match (si_code, signo) {
        (SI_KERNEL, _) => return Some("SI_KERNEL"),
        (0, _) => return Some("SI_USER"),
        (-1, _) => return Some("SI_QUEUE"),
        (-6, _) => return Some("SI_TKILL"),
        (_, libc::SIGSEGV) => &["SEGV_MAPERR", "SEGV_ACCERR", "SEGV_BNDERR", "SEGV_PKUERR"],
        (_, libc::SIGBUS) => {
            &["BUS_ADRALN", "BUS_ADRERR", "BUS_OBJERR", "BUS_MCEERR_AR", "BUS_MCEERR_AO"]
        }
        (_, libc::SIGILL) => &[
            "ILL_ILLOPC", "ILL_ILLOPN", "ILL_ILLADR", "ILL_ILLTRP", "ILL_PRVOPC", "ILL_PRVREG",
            "ILL_COPROC", "ILL_BADSTK",
        ],
        (_, libc::SIGFPE) => &[
            "FPE_INTDIV", "FPE_INTOVF", "FPE_FLTDIV", "FPE_FLTOVF", "FPE_FLTUND", "FPE_FLTRES",
            "FPE_FLTINV", "FPE_FLTSUB",
        ],
        (_, libc::SIGSYS) => &["SYS_SECCOMP"],
        _ => return None,
    };
    usize::try_from(si_code).ok().and_then(|c| table.get(c.checked_sub(1)?)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_has_one_bit_per_signal() {
        assert_eq!(signal_mask(&[]).unwrap(), 0);
        let mask = signal_mask(&["SIGSEGV".into(), "SIGABRT".into()]).unwrap();
        assert_eq!(mask, 1 << libc::SIGSEGV | 1 << libc::SIGABRT);
        assert_eq!(signal_mask(&default_signals()).unwrap().count_ones(), 6);
        assert!(signal_mask(&["SIGKILL".into()]).is_err());
        assert!(signal_mask(&["segv".into()]).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(signal_name(libc::SIGSEGV), "SIGSEGV");
        assert_eq!(signal_name(63), "SIG63");
        assert_eq!(cause(libc::SIGSEGV, 1), Some("SEGV_MAPERR"));
        assert_eq!(cause(libc::SIGSEGV, 2), Some("SEGV_ACCERR"));
        assert_eq!(cause(libc::SIGSEGV, 99), None);
        assert_eq!(cause(libc::SIGFPE, 1), Some("FPE_INTDIV"));
        assert_eq!(cause(libc::SIGABRT, -6), Some("SI_TKILL"));
        assert_eq!(cause(libc::SIGSEGV, 0x80), Some("SI_KERNEL"));
        assert_eq!(cause(libc::SIGABRT, 3), None);
    }

    #[test]
    fn fault_address_only_for_faults() {
        assert!(has_fault_addr(libc::SIGSEGV, 1));
        assert!(!has_fault_addr(libc::SIGSEGV, 0x80));
        assert!(!has_fault_addr(libc::SIGABRT, -6));
        assert!(!has_fault_addr(libc::SIGSYS, 1));
    }
}
