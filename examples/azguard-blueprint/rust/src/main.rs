#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use anyhow::Result;
use azguard_blueprint_adapter::{run_decision_pipeline, run_grant_lifecycle};
use paritone_core::adapter::{AdapterError, run_stdio_adapter};

fn main() -> Result<()> {
    let statuses = BTreeMap::from([
        ("UNKNOWN_PANEL".to_owned(), 422u16),
        ("UNKNOWN_PERMISSION".to_owned(), 422u16),
        ("STALE_PANEL_EPOCH".to_owned(), 409u16),
        ("GRANT_NOT_FOUND".to_owned(), 404u16),
    ]);
    run_stdio_adapter(&statuses, |op, payload| match op {
        "decision_pipeline" => Ok(run_decision_pipeline(payload)),
        "grant_lifecycle" => Ok(run_grant_lifecycle(payload)),
        _ => Err(AdapterError::code("UNKNOWN_OPERATION")),
    })
}
