//! Event source that reads recorded events instead of the kernel.
//!
//! One JSON object per line, in the shape of [`ExecEvent`]; fields left out
//! take their default. Blank lines and lines starting with `#` are skipped.
//! This runs the whole decision pipeline without privileges.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};

use crate::event::ExecEvent;

pub fn read_events(path: &Path) -> Result<Vec<ExecEvent>> {
    let file = File::open(path).with_context(|| format!("cannot open replay file {}", path.display()))?;
    parse_events(BufReader::new(file)).with_context(|| format!("in {}", path.display()))
}

fn parse_events(reader: impl BufRead) -> Result<Vec<ExecEvent>> {
    let mut events = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.context("read error")?;
        let text = line.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        events.push(serde_json::from_str(text).with_context(|| format!("line {}", i + 1))?);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sparse_events_and_skips_comments() {
        let text = "# a comment\n\n\
            {\"pid\": 7, \"filename\": \"/bin/sh\", \"argv\": [\"sh\", \"-i\"]}\n\
            {\"pid\": 8, \"ancestors\": [{\"pid\": 1, \"comm\": \"init\"}], \
             \"stdio\": [{\"proto\": 6, \"local\": \"10.0.0.5:80\", \"remote\": \"[2001:db8::1]:4444\"}]}\n";
        let evs = parse_events(text.as_bytes()).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!((evs[0].pid, evs[0].filename.as_str()), (7, "/bin/sh"));
        assert_eq!(evs[0].argv, ["sh", "-i"]);
        assert!(!evs[0].fileless && !evs[0].stdio_socket());
        assert_eq!(evs[1].ancestors[0].comm, "init");
        assert!(evs[1].stdio_socket());
        assert_eq!(evs[1].stdio[0].remote.to_string(), "[2001:db8::1]:4444");
        assert_eq!(evs[1].stdio[0].cookie, 0);
    }

    #[test]
    fn errors_name_the_line() {
        let err = parse_events("{}\n{\"pid\": \"seven\"}\n".as_bytes()).unwrap_err();
        assert!(format!("{err:#}").contains("line 2"), "{err:#}");
        assert!(parse_events("{\"no_such_field\": 1}\n".as_bytes()).is_err());
    }

    #[test]
    fn events_round_trip() {
        let ev = ExecEvent { pid: 3, filename: "/x".into(), fileless: true, ..ExecEvent::default() };
        let line = serde_json::to_string(&ev).unwrap();
        assert_eq!(parse_events(line.as_bytes()).unwrap(), [ev]);
    }
}
