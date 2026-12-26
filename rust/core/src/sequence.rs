//! Deterministic `EnvelopeSequence` behavioral state machine.

use anyhow::{Context, Result};
use serde_json::{Value, json};

/// Evaluates an `EnvelopeSequence` scenario input and returns normalized state, results, events, and errors.
pub fn evaluate_envelope_sequence(input: &Value) -> Result<Value> {
    let mut state = input.get("initialState").context("missing initialState")?;
    let seed = input
        .get("id_seed")
        .and_then(Value::as_str)
        .context("missing id_seed")?;
    let clock = input.get("clock").context("missing clock")?;
    let commands = input
        .get("commands")
        .and_then(Value::as_array)
        .context("missing commands")?;

    let mut results = Vec::with_capacity(commands.len());
    let mut events = Vec::new();
    let mut errors = Vec::new();

    for cmd in commands {
        let cur_seq = state
            .get("seq")
            .and_then(Value::as_i64)
            .context("state seq")?;
        let next_seq = cmd.get("seq").and_then(Value::as_i64).context("cmd seq")?;
        let cur_sha = state.get("sha256").and_then(Value::as_str);
        let next_sha = cmd
            .get("sha256")
            .and_then(Value::as_str)
            .context("cmd sha256")?;

        if next_seq > cur_seq {
            state = cmd;
            results.push("advance");
            events.push(json!({
                "id": format!("{seed}-{next_seq}"),
                "at": clock,
                "seq": next_seq,
            }));
        } else if next_seq == cur_seq && cur_sha == Some(next_sha) {
            results.push("noop");
        } else {
            results.push("reject");
            if next_seq < cur_seq {
                errors.push("STALE_ENVELOPE_SEQ");
            } else {
                errors.push("ENVELOPE_CONFLICT");
            }
        }
    }

    Ok(json!({
        "state": state,
        "results": results,
        "events": events,
        "errors": errors,
    }))
}
