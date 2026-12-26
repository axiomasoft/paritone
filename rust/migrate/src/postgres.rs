//! PostgreSQL 19 migration execution backend.

use anyhow::{Result, ensure};
use sqlx::{AssertSqlSafe, Connection, PgConnection, query, query_as, query_scalar, raw_sql};

use crate::manifest::{DRIFT, HISTORY, Plan, RECORD, sha256_hex};
use crate::prefix::validate_prefixes;

impl Plan {
    /// Applies pending `pg19` migrations over a dedicated direct connection.
    ///
    /// Dropping the connection releases session advisory locks on all exit paths.
    pub async fn apply_pg(&self, dsn: &str) -> Result<usize> {
        let m = &self.0;
        ensure!(m.dialect == "pg19", "WRONG_DIALECT");
        let mut db = PgConnection::connect(dsn).await?;
        let probe = query("SHOW pool_mode").execute(&mut db).await;
        ensure!(
            matches!(probe, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42704")),
            "DIRECT_DSN_REQUIRED"
        );
        let direct: bool = query_scalar(
            "SELECT current_user='ax_migrator' AND current_setting('server_version_num')::int / 10000 = 19
             AND has_schema_privilege($1::text, 'USAGE')",
        )
        .bind(&m.schema_namespace)
        .fetch_one(&mut db)
        .await?;
        ensure!(direct, "PG19_MIGRATOR_REQUIRED");
        let (ns, pkg) = (&m.schema_namespace, &m.package_name);
        query("SELECT pg_advisory_lock(hashtextextended('ax_mig:' || $1 || ':' || $2,0))")
            .bind(ns)
            .bind(pkg)
            .execute(&mut db)
            .await?;
        let mut tx = db.begin().await?;
        query("SELECT pg_advisory_xact_lock(hashtextextended('ax_schema_prefixes',0))")
            .execute(&mut *tx)
            .await?;
        raw_sql("SET search_path=public").execute(&mut *tx).await?;
        raw_sql(include_str!("../../../sql/ax_schema_migrations.pg19.sql"))
            .execute(&mut *tx)
            .await?;
        raw_sql(include_str!("../../../sql/ax_schema_fingerprint.sql"))
            .execute(&mut *tx)
            .await?;
        let others = query_scalar(
            "SELECT prefix FROM ax_schema_prefixes WHERE schema_namespace=$1 AND package_name<>$2",
        )
        .bind(ns)
        .bind(pkg)
        .fetch_all(&mut *tx)
        .await?;
        validate_prefixes(&m.owned_prefixes, &others)?;
        query(
            "INSERT INTO ax_schema_prefixes SELECT $1,$2,unnest($3::text[]) ON CONFLICT DO NOTHING",
        )
        .bind(ns)
        .bind(pkg)
        .bind(&m.owned_prefixes)
        .execute(&mut *tx)
        .await?;
        let history = query_as(HISTORY)
            .bind(ns)
            .bind(pkg)
            .bind(&m.dialect)
            .fetch_all(&mut *tx)
            .await?;
        let pending = self.pending(history)?;
        tx.commit().await?;
        for s in pending {
            let transactional = s.concurrently != Some(true);
            if transactional {
                query("BEGIN").execute(&mut db).await?;
            }
            let source = if let Some(expected) = &s.baseline {
                let live: String = query_scalar("SELECT ax_schema_fingerprint($1,$2)")
                    .bind(ns)
                    .bind(&m.owned_prefixes)
                    .fetch_one(&mut db)
                    .await?;
                ensure!(live == *expected, DRIFT);
                "baseline"
            } else {
                query("SELECT set_config('search_path',quote_ident($1)||',public',false)")
                    .bind(ns)
                    .execute(&mut db)
                    .await?;
                raw_sql(AssertSqlSafe(s.sql.as_str()))
                    .execute(&mut db)
                    .await?;
                raw_sql("SET search_path=public").execute(&mut db).await?;
                "executed"
            };
            query(RECORD)
                .bind(ns)
                .bind(pkg)
                .bind(&m.dialect)
                .bind(s.version.to_string())
                .bind(&s.sha256)
                .bind(sha256_hex(&s.sql))
                .bind(&m.owner_runtime)
                .bind(&m.min_reader_version)
                .bind(&m.min_writer_version)
                .bind(source)
                .execute(&mut db)
                .await?;
            if transactional {
                query("COMMIT").execute(&mut db).await?;
            }
        }
        Ok(pending.len())
    }
}
