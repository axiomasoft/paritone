//! Subprocess NDJSON stdio adapter client.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

/// Long-lived NDJSON stdio adapter process (`[op, payload]` -> canonical JCS line).
pub(crate) struct AdapterProcess {
    label: String,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl AdapterProcess {
    /// Spawns an adapter process using `command` (`[program, arg1, ...]`) in `cwd`.
    pub(crate) fn spawn(label: impl Into<String>, command: &[String], cwd: &Path) -> Result<Self> {
        let label = label.into();
        let (program, args) = command
            .split_first()
            .with_context(|| format!("empty adapter command for {label}"))?;
        let mut child = Command::new(program)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning {label} adapter ({program})"))?;
        let stdin = child
            .stdin
            .take()
            .with_context(|| format!("{label} adapter missing stdin"))?;
        let stdout = child
            .stdout
            .take()
            .with_context(|| format!("{label} adapter missing stdout"))?;
        Ok(Self {
            label,
            child: Some(child),
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    /// Sends one `[operation, payload]` request and reads the raw canonical response line.
    pub(crate) fn call(&mut self, operation: &str, payload: &Value) -> Result<String> {
        // Use serde_json (not JCS float64 serializer) so exact i64 inputs like 9007199254740993
        // survive transport without IEEE-754 rounding.
        let frame = serde_json::to_string(&(operation, payload))
            .with_context(|| format!("serializing request for {}:{operation}", self.label))?;
        let stdin = self
            .stdin
            .as_mut()
            .with_context(|| format!("{} adapter stdin already closed", self.label))?;
        writeln!(stdin, "{frame}")
            .with_context(|| format!("writing to {} adapter stdin", self.label))?;
        stdin
            .flush()
            .with_context(|| format!("flushing {} adapter stdin", self.label))?;

        let mut line = String::new();
        let bytes = self
            .stdout
            .read_line(&mut line)
            .with_context(|| format!("reading from {} adapter stdout", self.label))?;
        if bytes == 0 {
            let status = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten());
            bail!(
                "{} adapter closed stdout unexpectedly during '{operation}' (status={status:?})",
                self.label
            );
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }

    /// Gracefully closes stdin and verifies clean exit with no trailing output.
    pub(crate) fn finish(mut self) -> Result<()> {
        drop(self.stdin.take());
        let mut trailing = String::new();
        let extra = self.stdout.read_line(&mut trailing).unwrap_or(0);
        let child = self
            .child
            .take()
            .with_context(|| format!("{} adapter already finished", self.label))?;
        let output = child
            .wait_with_output()
            .with_context(|| format!("waiting for {} adapter exit", self.label))?;
        ensure!(
            output.status.success(),
            "{} adapter exited with {}: {}",
            self.label,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        ensure!(
            extra == 0,
            "{} adapter emitted unexpected trailing stdout: {}",
            self.label,
            trailing.trim()
        );
        Ok(())
    }
}

impl Drop for AdapterProcess {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        if let Some(child) = self.child.as_mut()
            && matches!(child.try_wait(), Ok(None))
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
