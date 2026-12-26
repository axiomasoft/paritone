//! SQLite3MC migration execution backend.

use anyhow::{Result, ensure};
use rusqlite::{Connection, TransactionBehavior, params};

use crate::manifest::{HISTORY, Plan, RECORD, sha256_hex};
use crate::prefix::validate_prefixes;

impl Plan {
    /// Applies pending `sqlite3mc` migrations atomically inside an `IMMEDIATE` transaction.
    ///
    /// The caller opens and keys the SQLite3MC connection using its single SQLite provider.
    pub fn apply_sqlite(&self, db: &mut Connection) -> Result<usize> {
        let m = &self.0;
        ensure!(m.dialect == "sqlite3mc", "WRONG_DIALECT");
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!(
            "../../../sql/ax_schema_migrations.sqlite3mc.sql"
        ))?;
        let scope = params![m.schema_namespace, m.package_name];
        let others = tx
            .prepare(
                "SELECT prefix FROM ax_schema_prefixes WHERE schema_namespace=?1 AND package_name<>?2",
            )?
            .query_map(scope, |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        validate_prefixes(&m.owned_prefixes, &others)?;
        for p in &m.owned_prefixes {
            tx.execute(
                "INSERT OR IGNORE INTO ax_schema_prefixes VALUES (?1,?2,?3)",
                params![m.schema_namespace, m.package_name, p],
            )?;
        }
        let history = tx
            .prepare(HISTORY)?
            .query_map(
                params![m.schema_namespace, m.package_name, m.dialect],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let pending = self.pending(history)?;
        for step in pending {
            tx.execute_batch(&step.sql)?;
            tx.execute(
                RECORD,
                params![
                    m.schema_namespace,
                    m.package_name,
                    m.dialect,
                    step.version.to_string(),
                    step.sha256,
                    sha256_hex(&step.sql),
                    m.owner_runtime,
                    m.min_reader_version,
                    m.min_writer_version,
                    "executed"
                ],
            )?;
        }
        tx.commit()?;
        Ok(pending.len())
    }
}
