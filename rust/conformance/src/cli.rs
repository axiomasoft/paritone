//! CLI argument parsing for `paritone-conformance`.

use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};

/// Default packages checked by `run --pg19` when `--packages` is omitted.
pub(crate) const DEFAULT_PG19_PACKAGES: &[&str] = &["tariffler", "billium-rust"];

/// Usage string shown on CLI errors.
pub(crate) const USAGE: &str = "\
usage:
  paritone-conformance run [--offline] [--v1 | --v2 | --all]
  paritone-conformance run --pg19 [--packages <csv_list>]
  paritone-conformance check-contracts
  paritone-conformance verify-package <path> [--pg19] [--offline]
  paritone-conformance fuzz [--count <n>] [--seed <u64>]
  paritone-conformance init <dir> --package <name> --prefix <pfx_>";

/// Corpus selection for `run --offline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Corpus {
    /// Frozen v1 corpus (175 cases, default for backward compatibility).
    V1,
    /// Extended v2 corpus (680 cases).
    V2,
    /// Both v1 and v2 corpora (855 cases).
    All,
}

/// Parsed CLI command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandMode {
    /// Run built-in offline contract & wire/behavior conformance checks.
    Offline { corpus: Corpus },
    /// Run PG19 migration & fingerprint parity checks across packages.
    Pg19 { packages: Vec<String> },
    /// Validate schemas, registries, bindings, resource-binding, and snapshot profiles only.
    CheckContracts,
    /// Verify any dual-language package manifest, migrations, fixtures, and optional PG19 parity.
    VerifyPackage { path: PathBuf, pg19: bool },
    /// Run deterministic differential fuzzing between PHP and Rust adapters.
    Fuzz { count: usize, seed: u64 },
    /// Scaffold a minimal runnable PHP+Rust dual-language package.
    Init {
        dir: PathBuf,
        package: String,
        prefix: String,
    },
}

fn parse_csv_packages(csv: &str, out: &mut Vec<String>) -> Result<()> {
    for part in csv.split(',') {
        let trimmed = part.trim();
        ensure!(!trimmed.is_empty(), "empty package name in --packages");
        if !out.iter().any(|p| p == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    ensure!(!out.is_empty(), "{USAGE}");
    Ok(())
}

/// Parses command-line arguments (excluding `argv[0]`).
pub(crate) fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CommandMode> {
    let mut iter = args.into_iter().skip(1);
    let Some(cmd) = iter.next() else {
        return Ok(CommandMode::Offline { corpus: Corpus::V1 });
    };

    match cmd.as_str() {
        "run" => parse_run(iter),
        "check-contracts" => {
            ensure!(iter.next().is_none(), "{USAGE}");
            Ok(CommandMode::CheckContracts)
        }
        "verify-package" => parse_verify_package(iter),
        "fuzz" => parse_fuzz(iter),
        "init" => parse_init(iter),
        "-h" | "--help" | "help" => bail!("{USAGE}"),
        _ => bail!("{USAGE}"),
    }
}

fn parse_run<I: Iterator<Item = String>>(mut iter: I) -> Result<CommandMode> {
    let mut saw_pg19 = false;
    let mut saw_packages_flag = false;
    let mut packages = Vec::new();
    let mut corpus = Corpus::V1;
    let mut saw_corpus = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--offline" => {}
            "--pg19" => saw_pg19 = true,
            "--v1" => {
                ensure!(!saw_corpus, "{USAGE}");
                saw_corpus = true;
                corpus = Corpus::V1;
            }
            "--v2" => {
                ensure!(!saw_corpus, "{USAGE}");
                saw_corpus = true;
                corpus = Corpus::V2;
            }
            "--all" => {
                ensure!(!saw_corpus, "{USAGE}");
                saw_corpus = true;
                corpus = Corpus::All;
            }
            "--packages" => {
                ensure!(!saw_packages_flag, "{USAGE}");
                saw_packages_flag = true;
                let val = iter.next().with_context(|| USAGE)?;
                ensure!(!val.starts_with('-'), "{USAGE}");
                parse_csv_packages(&val, &mut packages)?;
            }
            _ if arg.starts_with("--packages=") => {
                ensure!(!saw_packages_flag, "{USAGE}");
                saw_packages_flag = true;
                parse_csv_packages(&arg["--packages=".len()..], &mut packages)?;
            }
            _ => bail!("{USAGE}"),
        }
    }

    if saw_pg19 {
        ensure!(!saw_corpus, "{USAGE}");
        if !saw_packages_flag {
            packages = DEFAULT_PG19_PACKAGES
                .iter()
                .map(|pkg| (*pkg).to_owned())
                .collect();
        }
        Ok(CommandMode::Pg19 { packages })
    } else {
        ensure!(!saw_packages_flag, "{USAGE}");
        Ok(CommandMode::Offline { corpus })
    }
}

fn parse_verify_package<I: Iterator<Item = String>>(mut iter: I) -> Result<CommandMode> {
    let path = PathBuf::from(iter.next().with_context(|| USAGE)?);
    let mut pg19 = false;
    for arg in iter {
        match arg.as_str() {
            "--pg19" => pg19 = true,
            "--offline" => {}
            _ => bail!("{USAGE}"),
        }
    }
    Ok(CommandMode::VerifyPackage { path, pg19 })
}

fn parse_fuzz<I: Iterator<Item = String>>(mut iter: I) -> Result<CommandMode> {
    let mut count = 10_000usize;
    let mut seed = 20_261_226u64;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--count" => {
                let raw = iter.next().with_context(|| USAGE)?;
                count = raw.parse().context("invalid --count")?;
                ensure!(count > 0, "--count must be > 0");
            }
            _ if arg.starts_with("--count=") => {
                count = arg["--count=".len()..].parse().context("invalid --count")?;
                ensure!(count > 0, "--count must be > 0");
            }
            "--seed" => {
                let raw = iter.next().with_context(|| USAGE)?;
                seed = raw.parse().context("invalid --seed")?;
            }
            _ if arg.starts_with("--seed=") => {
                seed = arg["--seed=".len()..].parse().context("invalid --seed")?;
            }
            _ => bail!("{USAGE}"),
        }
    }
    Ok(CommandMode::Fuzz { count, seed })
}

fn parse_init<I: Iterator<Item = String>>(mut iter: I) -> Result<CommandMode> {
    let dir = PathBuf::from(iter.next().with_context(|| USAGE)?);
    let mut package = None;
    let mut prefix = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--package" => package = Some(iter.next().with_context(|| USAGE)?),
            _ if arg.starts_with("--package=") => {
                package = Some(arg["--package=".len()..].to_owned());
            }
            "--prefix" => prefix = Some(iter.next().with_context(|| USAGE)?),
            _ if arg.starts_with("--prefix=") => {
                prefix = Some(arg["--prefix=".len()..].to_owned());
            }
            _ => bail!("{USAGE}"),
        }
    }
    let package = package.context("--package is required")?;
    let prefix = prefix.context("--prefix is required")?;
    Ok(CommandMode::Init {
        dir,
        package,
        prefix,
    })
}
