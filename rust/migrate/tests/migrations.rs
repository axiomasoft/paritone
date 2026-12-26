#![forbid(unsafe_code)]

use anyhow::Result;
use axioma_paritone_migrate::{Plan, validate_prefixes};
use sha2::{Digest, Sha256};
use std::path::Path;

const CREATE: &str = r#"{"version":2,"file":"create.sql","sha256":"fb2f0e8c788ab602251067b680b31ba1301a59cb350b0f1470e3e99708ea14c1"}"#;
const COLLISION: &str = r#"{"version":10,"file":"collision.sql","sha256":"b7efd63ae5da49ff2fdbd0ca585847cdc9df00b752a4a192e54fd978028440a7"}"#;

fn load(package: &str, prefix: &str, steps: &str) -> Result<Plan> {
    Plan::load(
        &format!(
            r#"{{
        "format":"paritone-migrations.v1","package_name":"{package}",
        "schema_namespace":"demo","dialect":"sqlite3mc","owner_runtime":"rust",
        "min_reader_version":"1.0","min_writer_version":"2.1",
        "owned_prefixes":["{prefix}"],"migrations":[{steps}]
    }}"#
        ),
        Path::new("tests/sql"),
    )
}

#[test]
fn rejects_reserved_and_overlapping_names() {
    for p in ["ax_log_", "pg_", "sql_ext_", "0_", "No_", "abc", ""] {
        assert_eq!(
            validate_prefixes(&[p.into()], &[]).unwrap_err().to_string(),
            "INVALID_PREFIX"
        );
    }
    for p in ["a_", "a_b_", "a_b_c_"] {
        assert_eq!(
            validate_prefixes(&[p.into()], &["a_b_".into()])
                .unwrap_err()
                .to_string(),
            "PREFIX_COLLISION"
        );
    }
}

#[test]
fn rejects_tampered_empty_and_invalid_manifest_entries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("empty.sql"), "   \n")?;
    let empty_sha = hex::encode(Sha256::digest("   \n"));
    let empty_manifest = format!(
        r#"{{"format":"paritone-migrations.v1","package_name":"cat","schema_namespace":"demo","dialect":"pg19","owner_runtime":"php","min_reader_version":"1","min_writer_version":"1","owned_prefixes":["cat_"],"migrations":[{{"version":1,"file":"empty.sql","sha256":"{empty_sha}"}}]}}"#
    );
    assert_eq!(
        Plan::load(&empty_manifest, dir.path())
            .err()
            .unwrap()
            .to_string(),
        "RECONCILIATION_REQUIRED"
    );

    let bad_hash = format!(
        r#"{{"format":"paritone-migrations.v1","package_name":"cat","schema_namespace":"demo","dialect":"pg19","owner_runtime":"php","min_reader_version":"1","min_writer_version":"1","owned_prefixes":["cat_"],"migrations":[{{"version":1,"file":"bad.sql","sha256":"{}"}}]}}"#,
        "0".repeat(64)
    );
    std::fs::write(dir.path().join("bad.sql"), "SELECT 1;")?;
    assert_eq!(
        Plan::load(&bad_hash, dir.path()).err().unwrap().to_string(),
        "RECONCILIATION_REQUIRED"
    );

    let sql = "CREATE TABLE cat_items (id int PRIMARY KEY);";
    let sha = hex::encode(Sha256::digest(sql));
    std::fs::write(dir.path().join("ok.sql"), sql)?;
    let bad_concurrent = format!(
        r#"{{"format":"paritone-migrations.v1","package_name":"cat","schema_namespace":"demo","dialect":"pg19","owner_runtime":"php","min_reader_version":"1","min_writer_version":"1","owned_prefixes":["cat_"],"migrations":[{{"version":1,"file":"ok.sql","sha256":"{sha}","concurrently":true}}]}}"#
    );
    assert_eq!(
        Plan::load(&bad_concurrent, dir.path())
            .err()
            .unwrap()
            .to_string(),
        "INVALID_CONCURRENT_INDEX"
    );

    let both = format!(
        r#"{{"format":"paritone-migrations.v1","package_name":"cat","schema_namespace":"demo","dialect":"pg19","owner_runtime":"php","min_reader_version":"1","min_writer_version":"1","owned_prefixes":["cat_"],"migrations":[{{"version":1,"file":"ok.sql","sha256":"{sha}","baseline":"{}","concurrently":true}}]}}"#,
        "a".repeat(64)
    );
    assert_eq!(
        Plan::load(&both, dir.path()).err().unwrap().to_string(),
        "INVALID_BASELINE"
    );
    Ok(())
}

#[test]
fn rejects_non_monotonic_versions() {
    let reversed = load("catalog", "demo_", &format!("{COLLISION},{CREATE}"));
    assert_eq!(reversed.err().unwrap().to_string(), "INVALID_MANIFEST");
}

#[cfg(feature = "sqlite3mc")]
mod sqlite_tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn strict_history_survives_reopen_and_refuses_drift() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("history.db");
        let plan = load("catalog", "demo_", CREATE)?;
        assert_eq!(plan.apply_sqlite(&mut Connection::open(&path)?)?, 1);
        let mut db = Connection::open(path)?;
        assert_eq!(plan.apply_sqlite(&mut db)?, 0);
        let row = db.query_row(
            "SELECT schema_namespace,package_name,dialect,version,sha256,rendered_sha256,
            owner_runtime,min_reader_version,min_writer_version,adoption_source,typeof(applied_at)
            FROM ax_schema_migrations",
            [],
            |row| {
                (0..11)
                    .map(|i| row.get::<_, String>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            },
        )?;
        assert_eq!(
            row,
            [
                "demo",
                "catalog",
                "sqlite3mc",
                "2",
                "fb2f0e8c788ab602251067b680b31ba1301a59cb350b0f1470e3e99708ea14c1",
                "b7efd63ae5da49ff2fdbd0ca585847cdc9df00b752a4a192e54fd978028440a7",
                "rust",
                "1.0",
                "2.1",
                "executed",
                "text"
            ]
        );
        let key: String = db.query_row(
            "SELECT group_concat(name,',') FROM
            (SELECT name FROM pragma_table_info('ax_schema_migrations') WHERE pk>0 ORDER BY pk)",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(key, "schema_namespace,package_name,dialect,version");
        let strict: i64 = db.query_row(
            "SELECT strict FROM pragma_table_list WHERE name='ax_schema_migrations'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(strict, 1);
        for (sql, code) in [
            ("UPDATE ax_schema_migrations SET sha256=x'01'", 3091),
            ("UPDATE ax_schema_migrations SET owner_runtime='other'", 275),
            (
                "INSERT INTO ax_schema_migrations SELECT * FROM ax_schema_migrations",
                1555,
            ),
        ] {
            let err = db.execute(sql, []).unwrap_err();
            assert_eq!(err.sqlite_error().map(|e| e.extended_code), Some(code));
        }
        for (other, expected) in [
            (load("other", "demo_items_", CREATE)?, "PREFIX_COLLISION"),
            (
                load("catalog", "demo_", COLLISION)?,
                "RECONCILIATION_REQUIRED",
            ),
        ] {
            assert_eq!(
                other.apply_sqlite(&mut db).unwrap_err().to_string(),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn atomic_rollback_on_collision() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let plan = load("catalog", "demo_", &format!("{CREATE},{COLLISION}"))?;
        let error = plan
            .apply_sqlite(&mut db)
            .unwrap_err()
            .downcast::<rusqlite::Error>()?;
        let sqlite = std::error::Error::source(&error)
            .and_then(|e| e.downcast_ref::<rusqlite::ffi::Error>());
        assert_eq!(sqlite.map(|e| e.extended_code), Some(1), "{error}");
        let count: i64 = db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(count, 0);
        Ok(())
    }
}
