//! Paritone Migrations v1 runner for PostgreSQL 19 (`pg19`) and SQLite3MC (`sqlite3mc`).
//!
//! Backends are gated behind Cargo features `pg19` and `sqlite3mc` (both enabled by default).
//! Use `bundled-sqlite` only in standalone binaries or tests without system `libsqlite3-dev`.

#![forbid(unsafe_code)]

mod manifest;
#[cfg(feature = "pg19")]
mod postgres;
mod prefix;
#[cfg(feature = "sqlite3mc")]
mod sqlite;

pub use manifest::Plan;
pub use prefix::validate_prefixes;
