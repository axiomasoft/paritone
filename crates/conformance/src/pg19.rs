use anyhow::{Context, Result, bail, ensure};
use axioma_paritone_core::{canonicalize_jcs_value, scan_json_strict};
use axioma_paritone_migrate::{Plan, validate_prefixes};
use regex::Regex;
use serde_json::{Value as Json, json};
use sqlx::{Connection, PgConnection, query, query_scalar};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const USAGE: &str =
    "usage: paritone-conformance run [--offline] | run --pg19 [--packages <csv_list>]";

pub struct ValidatedPackage {
    pub name: String,
    pub manifest_path: PathBuf,
    pub sql_dir: PathBuf,
    pub plan: Plan,
    pub package_name: String,
    pub schema_namespace: String,
    pub owned_prefixes: Vec<String>,
    pub step_count: usize,
    pub has_baseline: bool,
    pub restricted_roles: Vec<String>,
    pub behavior_count: usize,
}

#[derive(Debug, Clone)]
struct ExternalPg {
    admin_url: String,
    migrator_user: Option<String>,
    migrator_password: Option<String>,
}

struct DockerPg {
    container_id: String,
    docker_host: Option<String>,
    port: u16,
    password: String,
}

impl Drop for DockerPg {
    fn drop(&mut self) {
        let mut cmd = Command::new("docker");
        if let Some(host) = &self.docker_host {
            cmd.env("DOCKER_HOST", host);
        }
        let _ = cmd.args(["rm", "-f", &self.container_id]).output();
    }
}

pub fn usage() -> &'static str {
    USAGE
}

pub fn resolve_paritone_root() -> Result<PathBuf> {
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
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("conformance crate missing paritone root")?
        .to_path_buf())
}

pub fn resolve_caller_pwd() -> Result<PathBuf> {
    if let Some(val) = env_non_empty("PARITONE_CALLER_PWD") {
        return Ok(PathBuf::from(val));
    }
    Ok(std::env::current_dir()?)
}

pub fn run_pg19(paritone_root: &Path, packages: &[String]) -> Result<()> {
    let caller_pwd = resolve_caller_pwd()?;
    let env_override = env_non_empty("PARITONE_PACKAGE_DIR").map(PathBuf::from);
    let mut seen_prefixes = Vec::new();
    let mut validated = Vec::with_capacity(packages.len());
    for pkg in packages {
        let dir = locate_package_dir(
            pkg,
            packages.len(),
            &caller_pwd,
            paritone_root,
            env_override.as_deref(),
        )?;
        let item = validate_package(pkg, &dir, paritone_root, &mut seen_prefixes)?;
        validated.push(item);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(verify_pg19_packages(paritone_root, &validated))
}

pub fn locate_package_dir(
    pkg: &str,
    pkg_count: usize,
    caller_pwd: &Path,
    paritone_root: &Path,
    env_override: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(dir) = env_override {
        ensure!(
            dir.is_dir(),
            "PARITONE_PACKAGE_DIR is not a directory: {}",
            dir.display()
        );
        if pkg_count == 1 {
            if !dir.join("migrations/manifest.json").exists()
                && dir.join(pkg).join("migrations/manifest.json").exists()
            {
                return Ok(dir.join(pkg));
            }
            return Ok(dir.to_path_buf());
        }
        if dir_matches_package(dir, pkg) {
            return Ok(dir.to_path_buf());
        }
        let nested = dir.join(pkg);
        if nested.is_dir() {
            return Ok(nested);
        }
    }

    if dir_matches_package(caller_pwd, pkg) {
        return Ok(caller_pwd.to_path_buf());
    }

    if let Some(sibling) = paritone_root.parent().map(|p| p.join(pkg))
        && sibling.is_dir()
    {
        return Ok(sibling);
    }

    bail!(
        "package directory for '{pkg}' not found (checked PARITONE_PACKAGE_DIR, PWD={}, and ../{pkg} relative to {})",
        caller_pwd.display(),
        paritone_root.display()
    );
}

fn dir_matches_package(dir: &Path, pkg: &str) -> bool {
    if let Some(name) = dir.file_name().and_then(|s| s.to_str())
        && (name == pkg || name.ends_with(&format!("-{pkg}")) || name.ends_with(&format!("_{pkg}")))
    {
        return true;
    }
    if let Some(val) = read_json_field_str(&dir.join("paritone.json"), "package")
        && package_name_matches(&val, pkg)
    {
        return true;
    }
    if let Some(val) = read_json_field_str(&dir.join("migrations/manifest.json"), "package_name")
        && package_name_matches(&val, pkg)
    {
        return true;
    }
    false
}

fn package_name_matches(val: &str, pkg: &str) -> bool {
    val == pkg || val.rsplit('/').next() == Some(pkg)
}

fn read_json_field_str(path: &Path, key: &str) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let json: Json = serde_json::from_slice(&bytes).ok()?;
    json.get(key)?.as_str().map(str::to_string)
}

fn read_strict_json(path: &Path) -> Result<(String, Json)> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    scan_json_strict(&bytes).with_context(|| format!("strict JSON scan {}", path.display()))?;
    let text = String::from_utf8(bytes).with_context(|| format!("UTF-8 {}", path.display()))?;
    let val: Json =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON {}", path.display()))?;
    Ok((text, val))
}

fn safe_relative_path(base: &Path, rel: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    ensure!(
        !rel_path.is_absolute()
            && rel_path
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
        "unsafe relative path: {rel}"
    );
    Ok(base.join(rel_path))
}

pub fn validate_package(
    pkg: &str,
    pkg_dir: &Path,
    paritone_root: &Path,
    seen_prefixes: &mut Vec<String>,
) -> Result<ValidatedPackage> {
    let (_, paritone_schema) =
        read_strict_json(&paritone_root.join("schemas/paritone.schema.json"))?;
    let (_, manifest_schema) =
        read_strict_json(&paritone_root.join("schemas/migrations.manifest.v1.schema.json"))?;
    let paritone_validator = jsonschema::validator_for(&paritone_schema)?;
    let manifest_validator = jsonschema::validator_for(&manifest_schema)?;

    let paritone_path = pkg_dir.join("paritone.json");
    let paritone_json = if paritone_path.is_file() {
        let (_, pj) = read_strict_json(&paritone_path)?;
        validate_with_errors(&paritone_validator, &pj, &paritone_path)?;
        Some(pj)
    } else {
        None
    };

    let manifest_path = if let Some(rel) = paritone_json
        .as_ref()
        .and_then(|pj| pj.get("migrations"))
        .and_then(Json::as_str)
    {
        safe_relative_path(pkg_dir, rel)?
    } else {
        pkg_dir.join("migrations/manifest.json")
    };
    ensure!(
        manifest_path.is_file(),
        "missing manifest for '{pkg}': {}",
        manifest_path.display()
    );

    let (manifest_raw, manifest_json) = read_strict_json(&manifest_path)?;
    validate_with_errors(&manifest_validator, &manifest_json, &manifest_path)?;

    let package_name = manifest_json["package_name"]
        .as_str()
        .context("package_name")?
        .to_string();
    if let Some(pj_pkg) = paritone_json.as_ref().and_then(|pj| pj["package"].as_str()) {
        ensure!(
            pj_pkg == package_name,
            "package mismatch: paritone.json has '{pj_pkg}' vs manifest '{package_name}'"
        );
    }

    let dialect = manifest_json["dialect"].as_str().context("dialect")?;
    ensure!(
        dialect == "pg19",
        "package '{pkg}' dialect is '{dialect}', expected 'pg19' for --pg19"
    );

    let schema_namespace = manifest_json["schema_namespace"]
        .as_str()
        .context("schema_namespace")?
        .to_string();
    let owned_prefixes: Vec<String> = manifest_json["owned_prefixes"]
        .as_array()
        .context("owned_prefixes")?
        .iter()
        .map(|v| v.as_str().context("prefix string").map(str::to_string))
        .collect::<Result<_>>()?;
    validate_prefixes(&owned_prefixes, seen_prefixes)?;

    let migrations = manifest_json["migrations"]
        .as_array()
        .context("migrations")?;
    let has_baseline = migrations.iter().any(|m| m.get("baseline").is_some());

    let dialect_dir = pkg_dir.join("migrations").join(dialect);
    let sql_dir = if dialect_dir.is_dir() {
        dialect_dir
    } else {
        pkg_dir.join("migrations")
    };
    let plan = Plan::load(&manifest_raw, &sql_dir)
        .with_context(|| format!("loading Paritone migration plan for '{pkg}'"))?;

    let mut sql_sources = Vec::with_capacity(migrations.len());
    for step in migrations {
        let file = step["file"].as_str().context("migration file")?;
        let text = std::fs::read_to_string(sql_dir.join(file))
            .with_context(|| format!("reading SQL {}", sql_dir.join(file).display()))?;
        sql_sources.push(text);
    }
    let restricted_roles = extract_restricted_roles(&sql_sources)?;
    let behavior_count = validate_behavior_specs(pkg_dir, paritone_json.as_ref(), paritone_root)?;

    seen_prefixes.extend(owned_prefixes.iter().cloned());

    Ok(ValidatedPackage {
        name: pkg.to_string(),
        manifest_path,
        sql_dir,
        plan,
        package_name,
        schema_namespace,
        owned_prefixes,
        step_count: migrations.len(),
        has_baseline,
        restricted_roles,
        behavior_count,
    })
}

fn validate_with_errors(
    validator: &jsonschema::Validator,
    instance: &Json,
    path: &Path,
) -> Result<()> {
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .take(5)
        .map(|e| format!("{e}"))
        .collect();
    ensure!(
        errors.is_empty(),
        "schema validation failed for {}: {}",
        path.display(),
        errors.join("; ")
    );
    Ok(())
}

pub fn validate_behavior_specs(
    pkg_dir: &Path,
    paritone_json: Option<&Json>,
    paritone_root: &Path,
) -> Result<usize> {
    let behavior_dir = pkg_dir.join("spec/v1/behavior");
    if !behavior_dir.is_dir() {
        return Ok(0);
    }

    let (_, envelope_schema) =
        read_strict_json(&paritone_root.join("schemas/behavior.schema.json"))?;
    let envelope_validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&envelope_schema)?;
    let datetime_validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&json!({"type": "string", "format": "date-time"}))?;

    let mut files = Vec::new();
    for entry in std::fs::read_dir(&behavior_dir)
        .with_context(|| format!("reading {}", behavior_dir.display()))?
    {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    ensure!(
        !files.is_empty(),
        "{} exists but contains no .json scenarios",
        behavior_dir.display()
    );

    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut total_scenarios = 0usize;
    for path in &files {
        let (_, doc) = read_strict_json(path)?;
        let _ = canonicalize_jcs_value(&doc)
            .with_context(|| format!("JCS canonicalization failed for {}", path.display()))?;
        let scenarios: Vec<&Json> = match &doc {
            Json::Array(arr) => {
                ensure!(
                    !arr.is_empty(),
                    "empty scenario array in {}",
                    path.display()
                );
                arr.iter().collect()
            }
            Json::Object(_) => vec![&doc],
            _ => bail!(
                "behavior spec {} must be JSON object or array",
                path.display()
            ),
        };

        for scenario in &scenarios {
            validate_behavior_scenario(scenario, path, &datetime_validator, &envelope_validator)?;
        }

        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            counts.insert(stem.to_string(), scenarios.len());
        }
        total_scenarios += scenarios.len();
    }

    if let Some(fixtures) = paritone_json
        .and_then(|pj| pj.get("fixtures"))
        .and_then(Json::as_object)
    {
        for (name, expected_count) in fixtures {
            let expected = expected_count
                .as_u64()
                .with_context(|| format!("invalid fixture count for '{name}'"))?
                as usize;
            if let Some(actual) = counts.get(name) {
                ensure!(
                    *actual == expected,
                    "paritone.json fixture '{name}' count mismatch: expected {expected}, found {actual}"
                );
            } else {
                let wire_path = pkg_dir.join(format!("fixtures/v1/wire/{name}.json"));
                let beh_path = pkg_dir.join(format!("fixtures/v1/behavior/{name}.json"));
                ensure!(
                    wire_path.is_file() || beh_path.is_file(),
                    "paritone.json declares fixture '{name}' but neither {} nor fixtures/v1/*/{name}.json exists",
                    behavior_dir.join(format!("{name}.json")).display()
                );
            }
        }
    }

    Ok(total_scenarios)
}

fn validate_behavior_scenario(
    sc: &Json,
    path: &Path,
    datetime_validator: &jsonschema::Validator,
    envelope_validator: &jsonschema::Validator,
) -> Result<()> {
    const REQUIRED: &[&str] = &[
        "clock",
        "id_seed",
        "initialState",
        "commands",
        "expectedResults",
        "expectedNormalizedState",
        "expectedEvents",
        "expectedErrorCodes",
    ];
    let obj = sc
        .as_object()
        .with_context(|| format!("scenario in {} must be an object", path.display()))?;
    for key in REQUIRED {
        ensure!(
            obj.contains_key(*key),
            "scenario {} missing required field '{key}'",
            path.display()
        );
    }
    for key in obj.keys() {
        ensure!(
            REQUIRED.contains(&key.as_str()),
            "scenario {} has unexpected field '{key}'",
            path.display()
        );
    }
    ensure!(
        datetime_validator.is_valid(&obj["clock"]),
        "scenario {} has invalid RFC 3339 clock",
        path.display()
    );
    ensure!(
        obj["id_seed"].as_str().is_some_and(|s| !s.is_empty()),
        "scenario {} id_seed must be a non-empty string",
        path.display()
    );
    ensure!(
        obj["initialState"].is_object() && obj["expectedNormalizedState"].is_object(),
        "scenario {} initialState and expectedNormalizedState must be objects",
        path.display()
    );
    let commands = obj["commands"]
        .as_array()
        .with_context(|| format!("scenario {} commands must be an array", path.display()))?;
    ensure!(
        !commands.is_empty() && commands.iter().all(Json::is_object),
        "scenario {} commands must be a non-empty array of objects",
        path.display()
    );
    let results = obj["expectedResults"].as_array().with_context(|| {
        format!(
            "scenario {} expectedResults must be an array",
            path.display()
        )
    })?;
    ensure!(
        results.len() == commands.len()
            && results
                .iter()
                .all(|r| r.as_str().is_some_and(|s| !s.is_empty())),
        "scenario {} expectedResults length ({}) must match commands ({})",
        path.display(),
        results.len(),
        commands.len()
    );
    let events = obj["expectedEvents"].as_array().with_context(|| {
        format!(
            "scenario {} expectedEvents must be an array",
            path.display()
        )
    })?;
    ensure!(
        events.iter().all(Json::is_object),
        "scenario {} expectedEvents entries must be objects",
        path.display()
    );
    let errors = obj["expectedErrorCodes"].as_array().with_context(|| {
        format!(
            "scenario {} expectedErrorCodes must be an array",
            path.display()
        )
    })?;
    ensure!(
        errors
            .iter()
            .all(|e| e.as_str().is_some_and(|s| !s.is_empty())),
        "scenario {} expectedErrorCodes must contain non-empty strings",
        path.display()
    );
    let reject_count = results
        .iter()
        .filter(|r| r.as_str() == Some("reject"))
        .count();
    ensure!(
        errors.len() == reject_count,
        "scenario {} has {reject_count} reject results but {} expectedErrorCodes",
        path.display(),
        errors.len()
    );

    // If this scenario uses the EnvelopeSequence state shape, also enforce the strict EnvelopeSequence schema and parity.
    let init = obj["initialState"].as_object().context("initialState")?;
    if init.len() == 2 && init.contains_key("seq") && init.contains_key("sha256") {
        validate_with_errors(envelope_validator, sc, path)?;
        let input = json!({
            "initialState": sc["initialState"],
            "commands": sc["commands"],
            "id_seed": sc["id_seed"],
            "clock": sc["clock"],
        });
        let golden = json!({
            "state": sc["expectedNormalizedState"],
            "results": sc["expectedResults"],
            "events": sc["expectedEvents"],
            "errors": sc["expectedErrorCodes"],
        });
        let actual = crate::sequence(&input)?;
        ensure!(
            actual == golden,
            "EnvelopeSequence behavior mismatch in {}",
            path.display()
        );
    }
    Ok(())
}

pub fn extract_restricted_roles(sql_sources: &[String]) -> Result<Vec<String>> {
    let patterns = [
        Regex::new(r"(?i)\brolname\s*=\s*'([a-z][a-z0-9_]{0,62})'")?,
        Regex::new(r"(?i)\bGRANT\b[^;]*\bTO\s+([a-z][a-z0-9_]{0,62})\b")?,
    ];
    let mut roles = BTreeSet::new();
    for sql in sql_sources {
        for pat in &patterns {
            for cap in pat.captures_iter(sql) {
                let role = &cap[1];
                if !matches!(
                    role.to_ascii_lowercase().as_str(),
                    "public"
                        | "current_user"
                        | "session_user"
                        | "current_role"
                        | "ax_migrator"
                        | "postgres"
                ) {
                    roles.insert(role.to_string());
                }
            }
        }
    }
    Ok(roles.into_iter().collect())
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn resolve_external_pg() -> Result<Option<ExternalPg>> {
    let mut admin_url = env_non_empty("DATABASE_URL");
    if admin_url.is_none()
        && let Some(pg19) = env_non_empty("PG19")
        && (pg19.starts_with("postgres://") || pg19.starts_with("postgresql://"))
    {
        admin_url = Some(pg19);
    }
    if admin_url.is_none() {
        admin_url = env_non_empty("PG19_URL").or_else(|| env_non_empty("PARITONE_PG19_URL"));
    }
    if admin_url.is_none() && env_non_empty("DB_CONNECTION").as_deref() == Some("pgsql") {
        let (Some(host), Some(port), Some(db), Some(user), Ok(pass)) = (
            env_non_empty("DB_HOST"),
            env_non_empty("DB_PORT"),
            env_non_empty("DB_DATABASE"),
            env_non_empty("DB_USERNAME"),
            std::env::var("DB_PASSWORD"),
        ) else {
            bail!(
                "DB_CONNECTION=pgsql requires DB_HOST, DB_PORT, DB_DATABASE, DB_USERNAME, DB_PASSWORD"
            );
        };
        let mut url = Url::parse("postgres://localhost/postgres")?;
        url.set_host(Some(&host))?;
        url.set_port(Some(port.parse::<u16>().context("DB_PORT")?))
            .map_err(|()| anyhow::anyhow!("invalid DB_PORT"))?;
        url.set_username(&user)
            .map_err(|()| anyhow::anyhow!("invalid DB_USERNAME"))?;
        url.set_password(Some(&pass))
            .map_err(|()| anyhow::anyhow!("invalid DB_PASSWORD"))?;
        url.set_path(&format!("/{db}"));
        admin_url = Some(url.to_string());
    }

    Ok(admin_url.map(|url| ExternalPg {
        admin_url: url,
        migrator_user: env_non_empty("PARITONE_MIGRATOR_USER"),
        migrator_password: std::env::var("PARITONE_MIGRATOR_PASSWORD").ok(),
    }))
}

fn detect_docker_host() -> Option<String> {
    if std::env::var_os("DOCKER_HOST").is_some()
        || std::env::var_os("DOCKER_CONTEXT").is_some()
        || Path::new("/var/run/docker.sock").exists()
    {
        return None;
    }
    let runtime_dir = env_non_empty("XDG_RUNTIME_DIR")?;
    let sock = PathBuf::from(&runtime_dir).join("docker.sock");
    if !sock.exists() {
        return None;
    }
    let ctx = Command::new("docker")
        .args(["context", "show"])
        .output()
        .ok()?;
    if ctx.status.success() && String::from_utf8_lossy(&ctx.stdout).trim() == "default" {
        return Some(format!("unix://{}", sock.display()));
    }
    None
}

impl DockerPg {
    async fn start() -> Result<Self> {
        let image = env_non_empty("PG_IMAGE").unwrap_or_else(|| "postgres:19-alpine".to_string());
        let docker_host = detect_docker_host();
        let password = format!("paritone_{}", std::process::id());
        let mut run = Command::new("docker");
        if let Some(host) = &docker_host {
            run.env("DOCKER_HOST", host);
        }
        let out = run
            .args([
                "run",
                "--detach",
                "--rm",
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_DB=postgres",
                "--env",
                "POSTGRES_USER=postgres",
                "--env",
                &format!("POSTGRES_PASSWORD={password}"),
                &image,
                "-c",
                "max_connections=300",
            ])
            .output()
            .context("failed to execute docker run for PG19")?;
        ensure!(
            out.status.success(),
            "docker run {image} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        let container_id = String::from_utf8(out.stdout)?.trim().to_string();
        ensure!(
            !container_id.is_empty(),
            "docker run returned empty container id"
        );

        let mut guard = Self {
            container_id,
            docker_host,
            port: 0,
            password,
        };
        guard.port = guard.query_port()?;
        guard.wait_ready().await?;
        Ok(guard)
    }

    fn docker_cmd(&self) -> Command {
        let mut cmd = Command::new("docker");
        if let Some(host) = &self.docker_host {
            cmd.env("DOCKER_HOST", host);
        }
        cmd
    }

    fn query_port(&self) -> Result<u16> {
        let out = self
            .docker_cmd()
            .args(["port", &self.container_id, "5432/tcp"])
            .output()?;
        ensure!(
            out.status.success(),
            "docker port failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        let text = String::from_utf8(out.stdout)?;
        let line = text.lines().next().context("missing docker port output")?;
        let port_str = line
            .rsplit(':')
            .next()
            .context("missing port in docker port output")?
            .trim();
        Ok(port_str.parse()?)
    }

    async fn wait_ready(&self) -> Result<()> {
        for _ in 0..120 {
            let ready = self
                .docker_cmd()
                .args([
                    "exec",
                    &self.container_id,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "postgres",
                    "-d",
                    "postgres",
                ])
                .output();
            if let Ok(out) = ready
                && out.status.success()
                && PgConnection::connect(&self.admin_url()).await.is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let logs = self
            .docker_cmd()
            .args(["logs", &self.container_id])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            .unwrap_or_default();
        bail!(
            "PG19 container {} did not become ready in time: {logs}",
            self.container_id
        );
    }

    fn admin_url(&self) -> String {
        format!(
            "postgres://postgres:{}@127.0.0.1:{}/postgres",
            self.password, self.port
        )
    }
}

async fn check_pg19_direct(dsn: &str) -> Result<i32> {
    let mut db = PgConnection::connect(dsn)
        .await
        .with_context(|| "connecting to PG19")?;
    let probe = query("SHOW pool_mode").execute(&mut db).await;
    ensure!(
        matches!(probe, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42704")),
        "DIRECT_DSN_REQUIRED"
    );
    let ver: i32 = query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&mut db)
        .await?;
    ensure!(
        ver >= 190000 && ver / 10000 == 19,
        "PG19 required (server_version_num={ver})"
    );
    Ok(ver)
}

async fn ensure_role(admin: &mut PgConnection, role: &str, sql_suffix: &str) -> Result<()> {
    ensure!(
        role.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "invalid role identifier: {role}"
    );
    let exists: bool = query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
        .bind(role)
        .fetch_one(&mut *admin)
        .await?;
    if !exists {
        let ddl = format!("CREATE ROLE \"{role}\" {sql_suffix}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
            .execute(&mut *admin)
            .await?;
    }
    Ok(())
}

fn replace_url_auth_and_db(base: &str, user: &str, pass: &str, db: &str) -> Result<String> {
    let mut u = Url::parse(base)?;
    u.set_username(user)
        .map_err(|()| anyhow::anyhow!("invalid PG username"))?;
    u.set_password(Some(pass))
        .map_err(|()| anyhow::anyhow!("invalid PG password"))?;
    u.set_path(&format!("/{db}"));
    Ok(u.to_string())
}

fn pg_url_to_pdo_dsn(pg_url: &str) -> Result<String> {
    let u = Url::parse(pg_url)?;
    let host = u.host_str().context("PG URL missing host")?;
    let port = u.port().unwrap_or(5432);
    let db = u.path().trim_start_matches('/');
    ensure!(!db.is_empty(), "PG URL missing database name");
    let user = percent_decode(u.username());
    let pass = percent_decode(u.password().unwrap_or(""));
    Ok(format!(
        "pgsql:host={host};port={port};dbname={db};user={};password={}",
        escape_pdo_param(&user),
        escape_pdo_param(&pass)
    ))
}

fn escape_pdo_param(v: &str) -> String {
    if v.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return v.to_string();
    }
    format!("'{}'", v.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn php_has_pdo_pgsql() -> bool {
    Command::new("php")
        .args(["-r", "exit(extension_loaded('pdo_pgsql') ? 0 : 1);"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_php_pg_migration(
    paritone_root: &Path,
    pkg: &ValidatedPackage,
    php_pdo_dsn: &str,
    expect_first: usize,
) -> Result<String> {
    const SCRIPT: &str = r#"
declare(strict_types=1);
require $argv[1] . '/migrate-php/src/Plan.php';
$plan = Paritone\Migration\Plan::load((string) file_get_contents($argv[2]), $argv[3]);
$first = $plan->apply($argv[4], $argv[1] . '/sql');
$second = $plan->apply($argv[4], $argv[1] . '/sql');
$expected = (int) $argv[7];
if ($first !== $expected || $second !== 0) {
    fwrite(STDERR, "php applied mismatch: first=$first second=$second expected=$expected\n");
    exit(1);
}
$pdo = Pdo\Pgsql::connect($argv[4], null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$st = $pdo->prepare('SELECT ax_schema_fingerprint(?, ?::text[])');
$st->execute([$argv[5], $argv[6]]);
echo (string) $st->fetchColumn();
"#;
    let pg_array = format!("{{{}}}", pkg.owned_prefixes.join(","));
    let out = Command::new("php")
        .arg("-r")
        .arg(SCRIPT)
        .arg("--")
        .arg(paritone_root)
        .arg(&pkg.manifest_path)
        .arg(&pkg.sql_dir)
        .arg(php_pdo_dsn)
        .arg(&pkg.schema_namespace)
        .arg(&pg_array)
        .arg(expect_first.to_string())
        .output()
        .context("executing PHP migration parity check")?;
    ensure!(
        out.status.success(),
        "PHP migration check failed for '{}': {}",
        pkg.name,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let fp = String::from_utf8(out.stdout)?.trim().to_string();
    ensure!(
        fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid PHP fingerprint output: '{fp}'"
    );
    Ok(fp)
}

async fn ensure_schema_for_migrator(db_url: &str, schema_namespace: &str) -> Result<()> {
    if schema_namespace == "public" {
        return Ok(());
    }
    let mut conn = PgConnection::connect(db_url).await?;
    let ddl =
        format!("CREATE SCHEMA IF NOT EXISTS \"{schema_namespace}\" AUTHORIZATION ax_migrator");
    sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
        .execute(&mut conn)
        .await?;
    Ok(())
}

async fn verify_rust_migration(
    pkg: &ValidatedPackage,
    db_url: &str,
    expect_first: Option<usize>,
) -> Result<String> {
    ensure_schema_for_migrator(db_url, &pkg.schema_namespace).await?;
    let first = pkg
        .plan
        .apply_pg(db_url)
        .await
        .with_context(|| format!("Rust Plan::apply_pg failed for '{}'", pkg.name))?;
    if let Some(expected) = expect_first {
        ensure!(
            first == expected,
            "expected {expected} applied migrations for '{}', got {first}",
            pkg.name
        );
    }
    let second = pkg
        .plan
        .apply_pg(db_url)
        .await
        .with_context(|| format!("Rust idempotent Plan::apply_pg failed for '{}'", pkg.name))?;
    ensure!(
        second == 0,
        "idempotent re-run for '{}' applied {second} migrations (expected 0)",
        pkg.name
    );

    let mut conn = PgConnection::connect(db_url).await?;
    let count: i64 = query_scalar(
        "SELECT count(*)::bigint FROM ax_schema_migrations WHERE schema_namespace=$1 AND package_name=$2 AND dialect='pg19'",
    )
    .bind(&pkg.schema_namespace)
    .bind(&pkg.package_name)
    .fetch_one(&mut conn)
    .await?;
    ensure!(
        count == pkg.step_count as i64,
        "expected {} rows in ax_schema_migrations for '{}', got {count}",
        pkg.step_count,
        pkg.name
    );
    let fp: String = query_scalar("SELECT ax_schema_fingerprint($1, $2::text[])")
        .bind(&pkg.schema_namespace)
        .bind(&pkg.owned_prefixes)
        .fetch_one(&mut conn)
        .await?;
    ensure!(
        fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid Rust fingerprint for '{}': '{fp}'",
        pkg.name
    );
    Ok(fp)
}

async fn create_db(admin: &mut PgConnection, db_name: &str) -> Result<()> {
    let ddl = format!("CREATE DATABASE \"{db_name}\" OWNER ax_migrator");
    sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
        .execute(admin)
        .await?;
    Ok(())
}

async fn drop_db_ignore(admin: &mut PgConnection, db_name: &str) {
    let ddl = format!("DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)");
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(ddl)).execute(admin).await;
}

async fn verify_pg19_packages(paritone_root: &Path, packages: &[ValidatedPackage]) -> Result<()> {
    let external = resolve_external_pg()?;
    let _docker_guard: Option<DockerPg>;
    let (admin_url, migrator_user_hint, migrator_pass_hint, is_ephemeral_server) =
        if let Some(ext) = external {
            _docker_guard = None;
            (
                ext.admin_url,
                ext.migrator_user,
                ext.migrator_password,
                false,
            )
        } else {
            let docker = DockerPg::start().await?;
            let url = docker.admin_url();
            let pw = docker.password.clone();
            _docker_guard = Some(docker);
            (url, Some("ax_migrator".to_string()), Some(pw), true)
        };

    let server_version = check_pg19_direct(&admin_url).await?;
    let mut admin = PgConnection::connect(&admin_url).await?;
    let (current_user, is_super, can_create): (String, bool, bool) = sqlx::query_as(
        "SELECT current_user::text, usesuper, usecreatedb FROM pg_user WHERE usename = current_user",
    )
    .fetch_one(&mut admin)
    .await?;

    let admin_parsed = Url::parse(&admin_url)?;
    let (migrator_user, migrator_pass) = if current_user == "ax_migrator" {
        (
            "ax_migrator".to_string(),
            percent_decode(admin_parsed.password().unwrap_or("")),
        )
    } else if let (Some(u), Some(p)) =
        (migrator_user_hint.as_deref(), migrator_pass_hint.as_deref())
    {
        ensure!(
            u == "ax_migrator",
            "PARITONE_MIGRATOR_USER must be 'ax_migrator'"
        );
        if is_super {
            let safe = escape_sql_literal(p);
            ensure_role(
                &mut admin,
                "ax_migrator",
                &format!("LOGIN SUPERUSER PASSWORD '{safe}'"),
            )
            .await?;
        }
        (u.to_string(), p.to_string())
    } else if is_super {
        let exists: bool =
            query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ax_migrator')")
                .fetch_one(&mut admin)
                .await?;
        ensure!(
            !exists,
            "ax_migrator role exists on external PG19; set PARITONE_MIGRATOR_PASSWORD or use ax_migrator in DATABASE_URL"
        );
        let generated = format!("paritone_{}", std::process::id());
        ensure_role(
            &mut admin,
            "ax_migrator",
            &format!("LOGIN SUPERUSER PASSWORD '{generated}'"),
        )
        .await?;
        ("ax_migrator".to_string(), generated)
    } else {
        bail!("PG19_MIGRATOR_REQUIRED");
    };

    if is_super {
        for pkg in packages {
            for role in &pkg.restricted_roles {
                ensure_role(
                    &mut admin,
                    role,
                    "LOGIN PASSWORD 'paritone_restricted' NOSUPERUSER NOBYPASSRLS",
                )
                .await?;
            }
        }
    }

    let can_create_db = is_super || can_create;
    let has_php_pg = php_has_pdo_pgsql();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        % 1_000_000;

    for (idx, pkg) in packages.iter().enumerate() {
        let fp = if can_create_db {
            ensure!(
                !pkg.has_baseline,
                "manifest '{}' uses baseline adoption which requires a pre-seeded DATABASE_URL/PG19 without creating an empty database",
                pkg.name
            );
            let db_rust = format!("paritone_rust_{}_{}_{}", std::process::id(), nonce, idx);
            let db_php = format!("paritone_php_{}_{}_{}", std::process::id(), nonce, idx);
            create_db(&mut admin, &db_rust).await?;
            let rust_url =
                replace_url_auth_and_db(&admin_url, &migrator_user, &migrator_pass, &db_rust)?;
            let rust_res = verify_rust_migration(pkg, &rust_url, Some(pkg.step_count)).await;
            drop_db_ignore(&mut admin, &db_rust).await;
            let fp_rust = rust_res?;

            if has_php_pg {
                create_db(&mut admin, &db_php).await?;
                let php_url =
                    replace_url_auth_and_db(&admin_url, &migrator_user, &migrator_pass, &db_php)?;
                let php_dsn = pg_url_to_pdo_dsn(&php_url)?;
                let php_res = run_php_pg_migration(paritone_root, pkg, &php_dsn, pkg.step_count);
                drop_db_ignore(&mut admin, &db_php).await;
                let fp_php = php_res?;
                ensure!(
                    fp_rust == fp_php,
                    "PG19 fingerprint mismatch for '{}': Rust={fp_rust} PHP={fp_php}",
                    pkg.name
                );
            }
            fp_rust
        } else {
            ensure!(
                !is_ephemeral_server,
                "ephemeral Docker PG19 unexpectedly lacked CREATEDB"
            );
            let direct_db = admin_parsed.path().trim_start_matches('/');
            let direct_url =
                replace_url_auth_and_db(&admin_url, &migrator_user, &migrator_pass, direct_db)?;
            let fp_rust = verify_rust_migration(pkg, &direct_url, None).await?;
            if has_php_pg {
                let php_dsn = pg_url_to_pdo_dsn(&direct_url)?;
                let fp_php = run_php_pg_migration(paritone_root, pkg, &php_dsn, 0)?;
                ensure!(
                    fp_rust == fp_php,
                    "PG19 fingerprint mismatch for '{}': Rust={fp_rust} PHP={fp_php}",
                    pkg.name
                );
            }
            fp_rust
        };

        let parity_label = if has_php_pg { "Rust === PHP" } else { "Rust" };
        println!(
            "paritone-conformance --pg19: {} ({} migrations, {} behavior specs, pg19={}, {} fingerprint {}) OK",
            pkg.name, pkg.step_count, pkg.behavior_count, server_version, parity_label, fp
        );
    }

    Ok(())
}

fn escape_sql_literal(v: &str) -> String {
    v.replace('\'', "''")
}
