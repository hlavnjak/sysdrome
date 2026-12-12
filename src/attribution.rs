//! Which connection did this exec, or this crash, most likely come from?
//!
//! There is no exact answer, so the result is a ranked list of candidates
//! with a stated confidence.

pub use sysdrome_proto::{Candidate, Confidence};
use sysdrome_proto::{Family, Reason};

use crate::event::{CrashEvent, ExecEvent, Sock, IPPROTO_TCP, IPPROTO_UDP};

fn candidate(s: &Sock, confidence: Confidence, reason: Reason, event_ts_ns: u64) -> Candidate {
    let connected = s.remote.port() != 0 || !s.remote.ip().is_unspecified();
    Candidate {
        confidence,
        reason,
        proto: match s.proto {
            IPPROTO_TCP => "tcp".into(),
            IPPROTO_UDP => "udp".into(),
            n => n.to_string(),
        },
        dir: s.dir,
        family: if s.local.is_ipv4() { Family::Inet } else { Family::Inet6 },
        local: s.local,
        remote: connected.then_some(s.remote),
        netns: s.netns,
        cookie: (s.cookie != 0).then_some(s.cookie),
        age_ms: (s.ts_ns != 0).then(|| event_ts_ns.saturating_sub(s.ts_ns) / 1_000_000),
        closed: s.closed,
    }
}

/// Candidates for an exec, most convincing first.
pub fn candidates(ev: &ExecEvent) -> Vec<Candidate> {
    // stdio: one entry per distinct socket (fd 0, 1 and 2 are usually the
    // same one). If the lineage record knows the socket too, it supplies
    // what the fd table cannot: direction and age.
    let mut stdio: Vec<Sock> = Vec::new();
    for s in &ev.stdio {
        if stdio.iter().any(|seen| seen.same_socket(s)) {
            continue;
        }
        let mut s = s.clone();
        if let Some(known) = ev.conns.iter().find(|c| c.same_socket(&s)) {
            s.dir = known.dir;
            s.ts_ns = known.ts_ns;
            if s.cookie == 0 {
                s.cookie = known.cookie;
            }
        }
        stdio.push(s);
    }

    let lineage = ev.conns.iter().filter(|c| !stdio.iter().any(|s| s.same_socket(c))).collect();

    stdio
        .iter()
        .map(|s| candidate(s, Confidence::High, Reason::Stdio, ev.ts_ns))
        .chain(lineage_candidates(lineage, ev.ts_ns))
        .collect()
}

/// Connections on record for a lineage: the ones still open first, then the
/// ones that had ended, each newest first. A connection that had ended does
/// not count while another was open. Of those that count, one is a fair
/// guess; with several there is no telling which.
fn lineage_candidates(mut conns: Vec<&Sock>, event_ts_ns: u64) -> impl Iterator<Item = Candidate> + '_ {
    conns.sort_by_key(|c| (c.closed, std::cmp::Reverse(c.ts_ns)));
    let open = conns.iter().filter(|c| !c.closed).count();
    let counted = if open > 0 { open } else { conns.len() };
    conns.into_iter().enumerate().map(move |(i, c)| {
        let confidence = if counted == 1 && i == 0 { Confidence::Medium } else { Confidence::Low };
        candidate(c, confidence, Reason::Lineage, event_ts_ns)
    })
}

/// Candidates for a crash: the connections the crashed process (or the one
/// it was forked from) accepted or opened, open ones first. Whether any of
/// them was being served is not known.
pub fn crash_candidates(ev: &CrashEvent) -> Vec<Candidate> {
    lineage_candidates(ev.conns.iter().collect(), ev.ts_ns).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::Dir;

    fn remote(c: &Candidate) -> Option<String> {
        c.remote.map(|a| a.to_string())
    }

    pub(crate) fn sock(cookie: u64, local: &str, remote: &str) -> Sock {
        Sock {
            cookie,
            ts_ns: 0,
            netns: 4026531840,
            proto: IPPROTO_TCP,
            dir: Dir::Unknown,
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            closed: false,
        }
    }

    fn closed(c: Sock) -> Sock {
        Sock { closed: true, ..c }
    }

    fn conn(cookie: u64, remote: &str, dir: Dir, ts_ns: u64) -> Sock {
        Sock { dir, ts_ns, ..sock(cookie, "10.0.0.5:80", remote) }
    }

    const SEC: u64 = 1_000_000_000;

    fn ev(stdio: Vec<Sock>, conns: Vec<Sock>) -> ExecEvent {
        ExecEvent { ts_ns: 100 * SEC, stdio, conns, ..ExecEvent::default() }
    }

    #[test]
    fn nothing_known() {
        assert!(candidates(&ev(vec![], vec![])).is_empty());
    }

    #[test]
    fn stdio_socket_is_high_and_listed_once() {
        let s = sock(7, "10.0.0.5:51822", "203.0.113.9:4444");
        let c = candidates(&ev(vec![s.clone(), s.clone(), s], vec![]));
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].confidence, c[0].reason), (Confidence::High, Reason::Stdio));
        assert_eq!(remote(&c[0]).as_deref(), Some("203.0.113.9:4444"));
        assert_eq!((c[0].proto.as_str(), c[0].family), ("tcp", Family::Inet));
        assert_eq!((c[0].cookie, c[0].age_ms), (Some(7), None));
        assert_eq!(c[0].dir, Dir::Unknown);
    }

    #[test]
    fn stdio_takes_direction_and_age_from_the_lineage_record() {
        let s = sock(7, "10.0.0.5:80", "203.0.113.9:4444");
        let known = conn(7, "203.0.113.9:4444", Dir::In, 98 * SEC);
        let c = candidates(&ev(vec![s], vec![known]));
        assert_eq!(c.len(), 1, "not listed again as lineage");
        assert_eq!((c[0].confidence, c[0].dir, c[0].age_ms), (Confidence::High, Dir::In, Some(2000)));
    }

    #[test]
    fn stdio_without_cookie_is_matched_by_tuple() {
        let s = sock(0, "10.0.0.5:80", "203.0.113.9:4444");
        let known = conn(7, "203.0.113.9:4444", Dir::In, 99 * SEC);
        let c = candidates(&ev(vec![s], vec![known]));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].cookie, Some(7));
    }

    #[test]
    fn single_lineage_connection_is_medium() {
        let c = candidates(&ev(vec![], vec![conn(3, "198.51.100.2:6000", Dir::In, 99 * SEC)]));
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].confidence, c[0].reason, c[0].dir), (Confidence::Medium, Reason::Lineage, Dir::In));
        assert_eq!(c[0].age_ms, Some(1000));
    }

    #[test]
    fn several_lineage_connections_are_low_and_newest_first() {
        let c = candidates(&ev(
            vec![],
            vec![
                conn(1, "198.51.100.1:6000", Dir::In, 10 * SEC),
                conn(2, "198.51.100.2:6000", Dir::In, 90 * SEC),
                conn(3, "198.51.100.3:6000", Dir::Out, 50 * SEC),
            ],
        ));
        assert!(c.iter().all(|c| c.confidence == Confidence::Low));
        assert_eq!(c.iter().map(|c| c.cookie.unwrap()).collect::<Vec<_>>(), [2, 3, 1]);
    }

    #[test]
    fn ended_connections_do_not_count_against_an_open_one() {
        let c = candidates(&ev(
            vec![],
            vec![
                closed(conn(1, "198.51.100.1:6000", Dir::In, 95 * SEC)),
                conn(2, "198.51.100.2:6000", Dir::In, 90 * SEC),
                closed(conn(3, "198.51.100.3:6000", Dir::In, 99 * SEC)),
            ],
        ));
        assert_eq!(c.iter().map(|c| c.cookie.unwrap()).collect::<Vec<_>>(), [2, 3, 1], "open first");
        assert_eq!(
            c.iter().map(|c| (c.confidence, c.closed)).collect::<Vec<_>>(),
            [(Confidence::Medium, false), (Confidence::Low, true), (Confidence::Low, true)]
        );
    }

    #[test]
    fn several_open_connections_stay_low() {
        let c = candidates(&ev(
            vec![],
            vec![
                conn(1, "198.51.100.1:6000", Dir::In, 95 * SEC),
                closed(conn(2, "198.51.100.2:6000", Dir::In, 99 * SEC)),
                conn(3, "198.51.100.3:6000", Dir::In, 90 * SEC),
            ],
        ));
        assert!(c.iter().all(|c| c.confidence == Confidence::Low));
        assert_eq!(c.iter().map(|c| c.cookie.unwrap()).collect::<Vec<_>>(), [1, 3, 2]);
    }

    #[test]
    fn ended_connections_are_judged_among_themselves_when_none_is_open() {
        let one = candidates(&ev(vec![], vec![closed(conn(1, "198.51.100.1:6000", Dir::In, 95 * SEC))]));
        assert_eq!((one[0].confidence, one[0].closed), (Confidence::Medium, true));

        let two = candidates(&ev(
            vec![],
            vec![
                closed(conn(1, "198.51.100.1:6000", Dir::In, 95 * SEC)),
                closed(conn(2, "198.51.100.2:6000", Dir::In, 99 * SEC)),
            ],
        ));
        assert!(two.iter().all(|c| c.confidence == Confidence::Low && c.closed));
    }

    #[test]
    fn crash_candidates_follow_the_lineage_rules() {
        let crash = |conns| CrashEvent { ts_ns: 100 * SEC, conns, ..CrashEvent::default() };
        assert!(crash_candidates(&crash(vec![])).is_empty());

        let c = crash_candidates(&crash(vec![conn(3, "198.51.100.2:6000", Dir::In, 99 * SEC)]));
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].confidence, c[0].reason, c[0].age_ms), (Confidence::Medium, Reason::Lineage, Some(1000)));

        let c = crash_candidates(&crash(vec![
            conn(1, "198.51.100.1:6000", Dir::In, 10 * SEC),
            conn(2, "198.51.100.2:6000", Dir::In, 90 * SEC),
        ]));
        assert!(c.iter().all(|c| c.confidence == Confidence::Low));
        assert_eq!(c.iter().map(|c| c.cookie.unwrap()).collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn stdio_ranks_above_lineage() {
        let s = sock(7, "10.0.0.5:51822", "203.0.113.9:4444");
        let c = candidates(&ev(vec![s], vec![conn(3, "198.51.100.2:6000", Dir::In, 99 * SEC)]));
        assert_eq!(
            c.iter().map(|c| c.confidence).collect::<Vec<_>>(),
            [Confidence::High, Confidence::Medium]
        );
    }

    #[test]
    fn unconnected_udp_has_no_remote() {
        let mut s = sock(0, "0.0.0.0:5353", "0.0.0.0:0");
        s.proto = IPPROTO_UDP;
        let c = candidates(&ev(vec![s], vec![]));
        assert_eq!((c[0].proto.as_str(), c[0].remote, c[0].cookie), ("udp", None, None));
    }

    #[test]
    fn ipv6_formatting() {
        let c = candidates(&ev(vec![sock(1, "[::1]:8080", "[2001:db8::7]:40000")], vec![]));
        assert_eq!(c[0].family, Family::Inet6);
        assert_eq!(remote(&c[0]).as_deref(), Some("[2001:db8::7]:40000"));
    }
}
