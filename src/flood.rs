//! Rate limiting of identical reports.
//!
//! Each distinct report key has a token bucket. A report that finds the
//! bucket empty is counted instead of logged, and the count is written out
//! as a summary a few seconds later (and at shutdown).
//!
//! Time is the events' own boot-clock timestamps, so behaviour is the same
//! live and in replay.

use std::collections::HashMap;

use anyhow::{bail, Result};

use crate::config::FloodConfig;

const NS: f64 = 1e9;
/// How long suppressed reports accumulate before a summary is written.
const SUMMARY_DELAY_NS: u64 = 5_000_000_000;
/// Beyond this many tracked keys, new keys are let through unlimited.
const MAX_KEYS: usize = 16_384;

/// What makes two reports "identical".
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub rules: Vec<String>,
    pub exe: String,
    pub caller_comm: String,
    pub uid: u32,
}

#[derive(Debug, PartialEq)]
pub struct Summary {
    pub key: Key,
    pub count: u64,
}

struct Bucket {
    tokens: f64,
    updated_ns: u64,
    suppressed: u64,
    first_suppressed_ns: u64,
}

pub struct FloodControl {
    burst: f64,
    per_second: f64,
    buckets: HashMap<Key, Bucket>,
}

impl FloodControl {
    pub fn new(cfg: &FloodConfig) -> Result<Self> {
        if !cfg.per_second.is_finite() || cfg.per_second < 0.0 {
            bail!("flood.per_second must be a non-negative number, got {}", cfg.per_second);
        }
        Ok(Self { burst: f64::from(cfg.burst), per_second: cfg.per_second, buckets: HashMap::new() })
    }

    fn enabled(&self) -> bool {
        self.burst > 0.0
    }

    /// Whether a report with this key may be logged now.
    pub fn allow(&mut self, key: Key, now_ns: u64) -> bool {
        if !self.enabled() {
            return true;
        }
        if self.buckets.len() >= MAX_KEYS && !self.buckets.contains_key(&key) {
            return true;
        }
        let (burst, rate) = (self.burst, self.per_second);
        let b = self.buckets.entry(key).or_insert(Bucket {
            tokens: burst,
            updated_ns: now_ns,
            suppressed: 0,
            first_suppressed_ns: 0,
        });
        let elapsed = now_ns.saturating_sub(b.updated_ns) as f64 / NS;
        b.tokens = (b.tokens + elapsed * rate).min(burst);
        b.updated_ns = b.updated_ns.max(now_ns);

        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            if b.suppressed == 0 {
                b.first_suppressed_ns = now_ns;
            }
            b.suppressed += 1;
            false
        }
    }

    /// Summaries that are due, and housekeeping. With `all`, every pending
    /// summary is returned (shutdown, reload, end of replay).
    pub fn collect(&mut self, now_ns: u64, all: bool) -> Vec<Summary> {
        let mut out = Vec::new();
        let (burst, rate) = (self.burst, self.per_second);
        self.buckets.retain(|key, b| {
            if b.suppressed > 0 {
                if all || now_ns.saturating_sub(b.first_suppressed_ns) >= SUMMARY_DELAY_NS {
                    out.push(Summary { key: key.clone(), count: b.suppressed });
                    b.suppressed = 0;
                }
                return true;
            }
            // Forget keys whose bucket has refilled: a fresh bucket is identical.
            let idle = now_ns.saturating_sub(b.updated_ns) as f64 / NS;
            b.tokens + idle * rate < burst
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;

    fn key(exe: &str) -> Key {
        Key { rules: vec!["shell-exec".into()], exe: exe.into(), caller_comm: "cron".into(), uid: 0 }
    }

    fn fc(burst: u32, per_second: f64) -> FloodControl {
        FloodControl::new(&FloodConfig { burst, per_second }).unwrap()
    }

    #[test]
    fn burst_then_suppress_then_refill() {
        let mut f = fc(3, 1.0);
        let allowed = (0..10).filter(|_| f.allow(key("/bin/sh"), 0)).count();
        assert_eq!(allowed, 3);
        // One token per second comes back.
        assert!(f.allow(key("/bin/sh"), SEC));
        assert!(!f.allow(key("/bin/sh"), SEC));
        // Never more than the burst, however long the pause.
        let allowed = (0..10).filter(|_| f.allow(key("/bin/sh"), 1000 * SEC)).count();
        assert_eq!(allowed, 3);
    }

    #[test]
    fn keys_are_independent() {
        let mut f = fc(1, 0.0);
        assert!(f.allow(key("/bin/sh"), 0));
        assert!(!f.allow(key("/bin/sh"), 0));
        assert!(f.allow(key("/bin/bash"), 0));
    }

    #[test]
    fn summaries_after_delay_or_on_demand() {
        let mut f = fc(1, 0.0);
        f.allow(key("/bin/sh"), 0);
        f.allow(key("/bin/sh"), SEC);
        f.allow(key("/bin/sh"), 2 * SEC);
        assert!(f.collect(3 * SEC, false).is_empty(), "not due yet");
        assert_eq!(f.collect(6 * SEC, false), [Summary { key: key("/bin/sh"), count: 2 }]);
        assert!(f.collect(60 * SEC, false).is_empty(), "reported once");

        f.allow(key("/bin/sh"), 61 * SEC);
        assert_eq!(f.collect(61 * SEC, true), [Summary { key: key("/bin/sh"), count: 1 }]);
    }

    #[test]
    fn refilled_buckets_are_forgotten() {
        let mut f = fc(2, 1.0);
        f.allow(key("/bin/sh"), 0);
        f.collect(SEC / 2, false);
        assert_eq!(f.buckets.len(), 1);
        f.collect(2 * SEC, false);
        assert!(f.buckets.is_empty());
    }

    #[test]
    fn zero_burst_disables() {
        let mut f = fc(0, 0.0);
        assert!((0..1000).all(|_| f.allow(key("/bin/sh"), 0)));
        assert!(f.collect(0, true).is_empty());
    }

    #[test]
    fn rejects_bad_rate() {
        assert!(FloodControl::new(&FloodConfig { burst: 1, per_second: -1.0 }).is_err());
        assert!(FloodControl::new(&FloodConfig { burst: 1, per_second: f64::NAN }).is_err());
    }
}
