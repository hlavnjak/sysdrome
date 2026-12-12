//! JSON-lines log sink.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result};

use crate::config::LogConfig;

pub struct LogSink {
    file: Option<File>,
    stdout: bool,
}

impl LogSink {
    pub fn open(cfg: &LogConfig) -> Result<Self> {
        let file = cfg.file.as_deref().map(open_append).transpose()?;
        // With no file configured, stdout is the only place records can go.
        let stdout = cfg.stdout || file.is_none();
        Ok(Self { file, stdout })
    }

    /// Write one serialized record, newline included. Each record is one
    /// `write` call so that readers tailing the file never see a partial line.
    pub fn write_line(&mut self, line: &str) -> Result<()> {
        if let Some(f) = &mut self.file {
            f.write_all(line.as_bytes()).context("write log file")?;
        }
        if self.stdout {
            let mut out = io::stdout().lock();
            out.write_all(line.as_bytes()).and_then(|()| out.flush()).context("write stdout")?;
        }
        Ok(())
    }
}

fn open_append(path: &Path) -> Result<File> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("cannot create log directory {}", dir.display()))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot open log file {}", path.display()))
}
