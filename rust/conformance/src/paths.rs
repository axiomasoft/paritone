//! Path resolution helpers for `paritone-conformance`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

/// Returns an environment variable value only when non-empty after trimming.
pub(crate) fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// Resolves the Paritone repository root directory.
pub(crate) fn resolve_paritone_root() -> Result<PathBuf> {
    if let Some(val) = env_non_empty("PARITONE_ROOT") {
        let root = PathBuf::from(val);
        ensure!(
            root.join("paritone.json").is_file(),
            "PARITONE_ROOT does not contain paritone.json: {}",
            root.display()
        );
        return Ok(root);
    }
    let cwd = std::env::current_dir()?;
    if cwd.join("paritone.json").is_file()
        && cwd
            .join("schemas/migrations.manifest.v1.schema.json")
            .is_file()
    {
        return Ok(cwd);
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .context("conformance crate missing Paritone workspace root")?;
    ensure!(
        root.join("paritone.json").is_file(),
        "unable to locate Paritone root from {}",
        manifest_dir.display()
    );
    Ok(root.to_path_buf())
}

/// Resolves the caller's original working directory (respecting `PARITONE_CALLER_PWD`).
pub(crate) fn resolve_caller_pwd() -> Result<PathBuf> {
    if let Some(val) = env_non_empty("PARITONE_CALLER_PWD") {
        return Ok(PathBuf::from(val));
    }
    Ok(std::env::current_dir()?)
}

/// Resolves the built-in PHP conformance adapter script path.
pub(crate) fn php_adapter_path(paritone_root: &Path) -> PathBuf {
    paritone_root.join("php/conformance/adapter.php")
}

/// Resolves the PHP migration class directory (`php/migrate`).
pub(crate) fn php_migrate_dir(paritone_root: &Path) -> PathBuf {
    paritone_root.join("php/migrate")
}
