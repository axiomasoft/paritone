//! Reusable NDJSON stdio conformance adapter runtime for Rust packages.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::jcs::canonicalize_jcs_value;
use crate::problem::ProblemDetails;

/// Error returned by an adapter operation handler to emit a canonical RFC 9457 ProblemDetails object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    /// Uppercase Paritone or package-specific error code.
    pub code: String,
    /// Optional explicit HTTP status override (otherwise resolved from `error_statuses` or 422).
    pub status: Option<u16>,
}

impl AdapterError {
    /// Creates an error resolved via the adapter's status map.
    #[must_use]
    pub fn code(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            status: None,
        }
    }

    /// Creates an error with an explicit HTTP status code.
    #[must_use]
    pub fn with_status(code: impl Into<String>, status: u16) -> Self {
        Self {
            code: code.into(),
            status: Some(status),
        }
    }
}

/// Runs the NDJSON stdio loop over process stdin/stdout.
///
/// Each input line must be a 2-element JSON array `[operation, payload]`.
/// Each output line is the RFC 8785 JCS-canonicalized result or RFC 9457 problem JSON.
pub fn run_stdio_adapter<F>(error_statuses: &BTreeMap<String, u16>, handler: F) -> Result<()>
where
    F: FnMut(&str, &Value) -> Result<Value, AdapterError>,
{
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    process_stream(reader, &mut writer, error_statuses, handler)
}

/// Stream-oriented variant of [`run_stdio_adapter`] for deterministic unit testing.
pub fn process_stream<R, W, F>(
    reader: R,
    writer: &mut W,
    error_statuses: &BTreeMap<String, u16>,
    mut handler: F,
) -> Result<()>
where
    R: BufRead,
    W: Write,
    F: FnMut(&str, &Value) -> Result<Value, AdapterError>,
{
    for line in reader.lines() {
        let line = line.context("reading NDJSON line")?;
        if line.trim().is_empty() {
            continue;
        }
        let pair: Vec<Value> = serde_json::from_str(&line).context("parsing NDJSON request")?;
        let (Some(op_val), Some(payload)) = (pair.first(), pair.get(1)) else {
            anyhow::bail!("NDJSON request must be a 2-element array [operation, payload]");
        };
        let op = op_val
            .as_str()
            .context("NDJSON operation name must be a string")?;

        let response = match handler(op, payload) {
            Ok(val) => val,
            Err(err) => {
                let status = err
                    .status
                    .or_else(|| error_statuses.get(&err.code).copied())
                    .unwrap_or(422);
                ProblemDetails::new(err.code, status).to_json()
            }
        };

        let canonical =
            canonicalize_jcs_value(&response).context("canonicalizing NDJSON adapter response")?;
        writeln!(writer, "{canonical}").context("writing NDJSON response")?;
    }
    writer.flush().context("flushing NDJSON stdout")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn processes_ok_and_problem_lines_in_jcs_order() {
        let statuses = BTreeMap::from([("BAD_INPUT".to_owned(), 422u16)]);
        let input = "[\"echo\",{\"z\":1,\"a\":2}]\n[\"fail\",null]\n";
        let mut out = Vec::new();
        process_stream(Cursor::new(input), &mut out, &statuses, |op, v| match op {
            "echo" => Ok(v.clone()),
            _ => Err(AdapterError::code("BAD_INPUT")),
        })
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], r#"{"a":2,"z":1}"#);
        assert_eq!(
            serde_json::from_str::<Value>(lines[1]).unwrap(),
            json!({
                "error_code": "BAD_INPUT",
                "status": 422,
                "type": "urn:paritone:problem:BAD_INPUT",
                "title": "BAD INPUT"
            })
        );
    }
}
