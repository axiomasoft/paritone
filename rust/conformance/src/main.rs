#![forbid(unsafe_code)]

mod adapter_client;
mod cli;
mod fuzz;
mod package;
mod paths;
mod pg19;
mod scaffold;
mod validators;
mod wire;

use anyhow::Result;
use cli::{CommandMode, parse_args};

fn main() -> Result<()> {
    let mode = match parse_args(std::env::args()) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    let root = paths::resolve_paritone_root()?;
    match mode {
        CommandMode::Offline { corpus } => {
            validators::validate_all_contracts(&root)?;
            wire::run_offline(&root, corpus)
        }
        CommandMode::CheckContracts => {
            validators::validate_all_contracts(&root)?;
            println!("All Paritone contracts, schemas, registries, and Y3/C01/C02 fixtures OK");
            Ok(())
        }
        CommandMode::Pg19 { packages } => pg19::run_pg19(&root, &packages),
        CommandMode::VerifyPackage { path, pg19 } => {
            let resolved = if path.is_absolute() {
                path
            } else {
                paths::resolve_caller_pwd()?.join(path)
            };
            package::verify_package(&root, &resolved, pg19)
        }
        CommandMode::Fuzz { count, seed } => fuzz::run_fuzz(&root, count, seed),
        CommandMode::Init {
            dir,
            package,
            prefix,
        } => {
            let resolved = if dir.is_absolute() {
                dir
            } else {
                paths::resolve_caller_pwd()?.join(dir)
            };
            scaffold::init_package(&resolved, &package, &prefix, &root)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli::Corpus;
    use paritone_core::read_strict_json;
    use serde_json::{Value as Json, json};
    use sha2::{Digest, Sha256};
    use std::path::Path;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn sha256_hex(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    fn write_sample_pkg(root: &Path, prefix: &str, pkg_name: &str, with_behavior: bool) {
        let sql_dir = root.join("migrations/pg19");
        std::fs::create_dir_all(&sql_dir).unwrap();
        let sql = format!("CREATE TABLE {prefix}items (id integer PRIMARY KEY);");
        std::fs::write(sql_dir.join("001_init.sql"), &sql).unwrap();
        let manifest = json!({
            "format": "paritone-migrations.v1",
            "package_name": pkg_name,
            "schema_namespace": "public",
            "dialect": "pg19",
            "owned_prefixes": [prefix],
            "owner_runtime": "php",
            "min_reader_version": "0.1.0",
            "min_writer_version": "0.1.0",
            "migrations": [{
                "version": 1,
                "file": "001_init.sql",
                "sha256": sha256_hex(&sql)
            }]
        });
        std::fs::write(
            root.join("migrations/manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        if with_behavior {
            let beh = root.join("spec/v1/behavior");
            std::fs::create_dir_all(&beh).unwrap();
            let scenario = json!({
                "clock": "2026-12-01T00:00:00Z",
                "id_seed": "res",
                "initialState": {"held": "0"},
                "commands": [{"op": "reserve"}, {"op": "fail"}],
                "expectedResults": ["succeeded", "reject"],
                "expectedNormalizedState": {"held": "10"},
                "expectedEvents": [{"type": "reservation.held"}],
                "expectedErrorCodes": ["INSUFFICIENT_QUOTA"]
            });
            std::fs::write(
                beh.join("reserve.json"),
                serde_json::to_string(&scenario).unwrap(),
            )
            .unwrap();
            let pj = json!({
                "package": pkg_name,
                "version": "v1",
                "migrations": "migrations/manifest.json",
                "fixtures": {"reserve": 1}
            });
            std::fs::write(
                root.join("paritone.json"),
                serde_json::to_string(&pj).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn cli_parses_all_modes() {
        assert_eq!(
            parse_args(args(&["bin"])).unwrap(),
            CommandMode::Offline { corpus: Corpus::V1 }
        );
        assert_eq!(
            parse_args(args(&["bin", "run", "--offline", "--v2"])).unwrap(),
            CommandMode::Offline { corpus: Corpus::V2 }
        );
        assert_eq!(
            parse_args(args(&["bin", "run", "--offline", "--all"])).unwrap(),
            CommandMode::Offline {
                corpus: Corpus::All
            }
        );
        assert_eq!(
            parse_args(args(&["bin", "run", "--pg19"])).unwrap(),
            CommandMode::Pg19 {
                packages: vec!["tariffler".into(), "billium-rust".into()]
            }
        );
        assert_eq!(
            parse_args(args(&["bin", "check-contracts"])).unwrap(),
            CommandMode::CheckContracts
        );
        assert_eq!(
            parse_args(args(&["bin", "fuzz", "--count", "500", "--seed=42"])).unwrap(),
            CommandMode::Fuzz {
                count: 500,
                seed: 42
            }
        );
        assert_eq!(
            parse_args(args(&[
                "bin",
                "verify-package",
                "examples/azguard-blueprint",
                "--pg19"
            ]))
            .unwrap(),
            CommandMode::VerifyPackage {
                path: "examples/azguard-blueprint".into(),
                pg19: true
            }
        );
        assert_eq!(
            parse_args(args(&[
                "bin",
                "init",
                "/tmp/p",
                "--package",
                "axiomasoft/p",
                "--prefix=pkg_"
            ]))
            .unwrap(),
            CommandMode::Init {
                dir: "/tmp/p".into(),
                package: "axiomasoft/p".into(),
                prefix: "pkg_".into()
            }
        );
        for bad in [
            vec!["bin", "bad"],
            vec!["bin", "run", "--packages", "tariffler"],
            vec!["bin", "run", "--v1", "--v2"],
            vec!["bin", "run", "--pg19", "--all"],
            vec!["bin", "fuzz", "--count", "0"],
        ] {
            assert!(parse_args(bad.into_iter().map(String::from)).is_err());
        }
    }

    #[test]
    fn validates_all_root_contracts() {
        let root = paths::resolve_paritone_root().unwrap();
        validators::validate_all_contracts(&root).unwrap();
    }

    #[test]
    fn locates_packages_by_override_pwd_worktree_and_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path();
        let paritone = workspace.join("paritone");
        let sibling = workspace.join("tariffler");
        let worktree = workspace.join("W1-M1c-tariffler");
        let override_dir = workspace.join("custom");
        for d in [&paritone, &sibling, &worktree, &override_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            worktree.join("paritone.json"),
            r#"{"package":"axiomasoft/tariffler","version":"v1","fixtures":{"reserve":1}}"#,
        )
        .unwrap();

        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &worktree, &paritone, Some(&override_dir))
                .unwrap(),
            override_dir
        );
        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &worktree, &paritone, None).unwrap(),
            worktree
        );
        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &paritone, &paritone, None).unwrap(),
            sibling
        );
        assert!(pg19::locate_package_dir("missing-pkg", 1, &paritone, &paritone, None).is_err());
    }

    #[test]
    fn validates_package_manifest_prefixes_and_behavior_specs() {
        let paritone_root = paths::resolve_paritone_root().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let pkg_a = tmp.path().join("pkg-a");
        let pkg_b = tmp.path().join("pkg-b");
        write_sample_pkg(&pkg_a, "trf_", "axiomasoft/pkg-a", true);
        write_sample_pkg(&pkg_b, "trf_sub_", "axiomasoft/pkg-b", false);

        let mut prefixes = Vec::new();
        let validated =
            pg19::validate_package("pkg-a", &pkg_a, &paritone_root, &mut prefixes).unwrap();
        assert_eq!(validated.step_count, 1);
        assert_eq!(validated.behavior_count, 1);
        assert_eq!(prefixes, vec!["trf_"]);

        let err = pg19::validate_package("pkg-b", &pkg_b, &paritone_root, &mut prefixes)
            .err()
            .unwrap();
        assert!(err.to_string().contains("PREFIX_COLLISION"), "{err}");

        // Reject fixture count mismatch in paritone.json.
        let bad_pj = json!({
            "package": "axiomasoft/pkg-a",
            "version": "v1",
            "migrations": "migrations/manifest.json",
            "fixtures": {"reserve": 2}
        });
        std::fs::write(
            pkg_a.join("paritone.json"),
            serde_json::to_string(&bad_pj).unwrap(),
        )
        .unwrap();
        let mut p_count = Vec::new();
        assert!(pg19::validate_package("pkg-a", &pkg_a, &paritone_root, &mut p_count).is_err());

        // Restore fixture count and reject malformed behavior spec (error code count mismatch).
        let ok_pj = json!({
            "package": "axiomasoft/pkg-a",
            "version": "v1",
            "migrations": "migrations/manifest.json",
            "fixtures": {"reserve": 1}
        });
        std::fs::write(
            pkg_a.join("paritone.json"),
            serde_json::to_string(&ok_pj).unwrap(),
        )
        .unwrap();
        let bad_beh = json!({
            "clock": "2026-12-01T00:00:00Z",
            "id_seed": "res",
            "initialState": {"held": "0"},
            "commands": [{"op": "reserve"}],
            "expectedResults": ["succeeded"],
            "expectedNormalizedState": {"held": "10"},
            "expectedEvents": [],
            "expectedErrorCodes": ["UNEXPECTED"]
        });
        std::fs::write(
            pkg_a.join("spec/v1/behavior/reserve.json"),
            serde_json::to_string(&bad_beh).unwrap(),
        )
        .unwrap();
        let mut p2 = Vec::new();
        assert!(pg19::validate_package("pkg-a", &pkg_a, &paritone_root, &mut p2).is_err());
    }

    #[test]
    fn extracts_restricted_roles_from_sql() {
        let sql = vec![
            "SELECT 1 FROM pg_roles WHERE rolname = 'billium_app';".to_owned(),
            "GRANT SELECT ON foo TO billium_app; GRANT ALL ON bar TO PUBLIC; GRANT USAGE ON SCHEMA s TO current_user, session_user, current_role, ax_migrator, postgres;".to_owned(),
            "GRANT EXECUTE ON FUNCTION f() TO azg_reader;".to_owned(),
        ];
        assert_eq!(
            pg19::extract_restricted_roles(&sql).unwrap(),
            vec!["azg_reader".to_owned(), "billium_app".to_owned()]
        );
    }

    #[test]
    fn validates_identifier_registry_and_rejects_collisions() {
        let root = paths::resolve_paritone_root().unwrap();
        let registry = read_strict_json(&root.join("spec/v1/identifier-registry.v1.json")).unwrap();
        validators::registry::validate_identifier_registry(&registry).unwrap();

        for required in [
            "ses_", "brd_", "ven_", "slr_", "mnu_", "rcp_", "rord_", "rln_", "rsv_", "tbl_",
            "vst_", "bkg_", "ktk_", "lot_", "pat_", "fjb_", "dev_", "win_", "hld_", "dsp_", "mem_",
            "cpn_", "pts_",
        ] {
            assert!(
                registry[required].is_string(),
                "missing registered prefix {required}"
            );
        }

        let expected = json!({
            "gac_": "aiResto Guest Account", "ggr_": "aiResto GuestAccessGrant",
            "wrk_": "aiResto Worker", "wpr_": "aiResto WorkplaceProfile",
            "acg_": "aiResto Access Group", "abr_": "aiResto AccountingBridgeRecord",
            "req_": "aiResto OrderRequest", "prtn_": "aiResto OrderPortion", "bsh_": "aiResto BillShare",
            "bday_": "aiResto BusinessDay", "fshf_": "aiResto FiscalShift", "drws_": "aiResto DrawerSession",
            "shf_": "aiResto ShiftCloseSnapshot", "dis_": "aiResto Bank Dispute",
            "pyo_": "aiResto PaymentObligation", "pyp_": "aiResto PaymentOperation",
            "pob_": "aiResto Payout Batch", "pop_": "aiResto Payout",
        });
        for (prefix, domain) in expected.as_object().unwrap() {
            assert_eq!(&registry[prefix], domain, "{prefix}");
        }

        // Prefix collision (reserved prefix / duplicate prefix / duplicate domain / invalid length)
        let reserved = json!({"pg_x_": "Bad"});
        assert!(validators::registry::validate_identifier_registry(&reserved).is_err());

        let dup_prefix = json!({"ses_": "Session A", "SES_": "Session B"});
        assert!(
            validators::registry::validate_identifier_registry(&dup_prefix).is_err(),
            "duplicate case-insensitive prefix must be rejected"
        );

        let dup_domain = json!({"ses_": "Session", "ven_": "Session"});
        assert!(
            validators::registry::validate_identifier_registry(&dup_domain)
                .unwrap_err()
                .to_string()
                .contains("PREFIX_COLLISION")
        );

        let too_short = json!({"ab_": "Short"});
        assert!(
            validators::registry::validate_identifier_registry(&too_short)
                .unwrap_err()
                .to_string()
                .contains("INVALID_PREFIX")
        );

        let guc = read_strict_json(&root.join("spec/v1/tenant-guc.v1.json")).unwrap();
        validators::registry::validate_tenant_guc_spec(&guc).unwrap();
        assert_eq!(
            guc["airesto"],
            json!(["airesto.venue_id", "airesto.seller_id"])
        );

        let sibling = read_strict_json(&root.join("spec/v1/sibling-auth.v1.json")).unwrap();
        validators::registry::validate_sibling_auth_spec(&sibling).unwrap();
    }

    #[test]
    fn binding_c01_regressions_fail_closed() {
        let root = paths::resolve_paritone_root().unwrap();
        let registry = read_strict_json(&root.join("spec/v1/identifier-registry.v1.json")).unwrap();
        let bindings = read_strict_json(&root.join("spec/v1/identifier-bindings.v1.json")).unwrap();
        let schema =
            read_strict_json(&root.join("schemas/identifier-bindings.v1.schema.json")).unwrap();
        let fixtures =
            read_strict_json(&root.join("fixtures/v1/identifier-bindings.v1.json")).unwrap();

        validators::bindings::validate_identifier_bindings(
            &bindings, &schema, &registry, &fixtures,
        )
        .unwrap();

        // Reject legacy registry domain drift.
        let mut bad_domain = bindings.clone();
        bad_domain["link_types"]["ten_"]["registry_domain"] = json!("Wrong Domain");
        assert!(
            validators::bindings::validate_identifier_bindings(
                &bad_domain,
                &schema,
                &registry,
                &fixtures
            )
            .is_err()
        );

        // Reject auto-select on ambiguous binding.
        let mut bad_rule = bindings.clone();
        bad_rule["resolution_rules"]["multiple_active"]["auto_select"] = json!(true);
        assert!(
            validators::bindings::validate_identifier_bindings(
                &bad_rule, &schema, &registry, &fixtures
            )
            .is_err()
        );

        // Reject missing owner field.
        let mut missing_owner = bindings.clone();
        missing_owner["link_types"]["org_"]
            .as_object_mut()
            .unwrap()
            .remove("owner");
        assert!(
            validators::bindings::validate_identifier_bindings(
                &missing_owner,
                &schema,
                &registry,
                &fixtures
            )
            .is_err()
        );

        // Reject prefix substitution fixture mutated to allow.
        let mut bad_fixture = fixtures.clone();
        let case = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "negative_prefix_substitution_ten_to_acc")
            .unwrap();
        case["expected"]["decision"] = json!("allow");
        assert!(
            validators::bindings::validate_identifier_bindings(
                &bindings,
                &schema,
                &registry,
                &bad_fixture
            )
            .is_err()
        );

        // Reject ambiguous binding mutated to auto-select first org.
        let mut bad_ambig = fixtures.clone();
        let ambig_case = bad_ambig["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "external_uuid_two_active")
            .unwrap();
        ambig_case["expected"]["selected_target"] = json!("org_01ARZ3NDEKTSV4RRFFQ69G5FA1");
        assert!(
            validators::bindings::validate_identifier_bindings(
                &bindings, &schema, &registry, &bad_ambig
            )
            .is_err()
        );

        let eval_at = fixtures["evaluation_at"].as_str().unwrap();

        // C01-01 regression: replacing target_id org_->acc_ on external_uuid_one_active MUST deny.
        let mut swapped = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_one_active")
            .unwrap()
            .clone();
        swapped["assignments"][0]["target_id"] = json!("acc_01ARZ3NDEKTSV4RRFFQ69G5FA1");
        let out = validators::bindings::evaluate_identifier_binding(&bindings, eval_at, &swapped)
            .unwrap();
        assert_eq!(out["decision"], json!("deny"));
        assert_eq!(out["error_code"], json!("PREFIX_SUBSTITUTION_FORBIDDEN"));
        assert_eq!(out["selected_target"], Json::Null);

        // C01-01 regression: dropping target_id from second active record MUST NOT collapse to 1 allowed.
        let mut partial_second = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_two_active")
            .unwrap()
            .clone();
        partial_second["assignments"][1]
            .as_object_mut()
            .unwrap()
            .remove("target_id");
        let partial_out =
            validators::bindings::evaluate_identifier_binding(&bindings, eval_at, &partial_second)
                .unwrap();
        assert_eq!(partial_out["decision"], json!("deny"));
        assert_eq!(partial_out["error_code"], json!("BINDING_INVALID"));
        assert_eq!(partial_out["selected_target"], Json::Null);

        // C01-01 regression: mismatched external_id MUST deny.
        let mut bad_ext = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_one_active")
            .unwrap()
            .clone();
        bad_ext["assignments"][0]["external_id"] = json!("01944b50-0000-7000-8000-000000009999");
        let ext_out =
            validators::bindings::evaluate_identifier_binding(&bindings, eval_at, &bad_ext)
                .unwrap();
        assert_eq!(ext_out["decision"], json!("deny"));
        assert_eq!(ext_out["error_code"], json!("BINDING_INVALID"));
    }

    #[test]
    fn resource_binding_c02_regressions_fail_closed() {
        let root = paths::resolve_paritone_root().unwrap();
        let spec = read_strict_json(&root.join("spec/v1/resource-binding.v1.json")).unwrap();
        let schema =
            read_strict_json(&root.join("schemas/resource-binding.v1.schema.json")).unwrap();
        let guc = read_strict_json(&root.join("spec/v1/tenant-guc.v1.json")).unwrap();
        let sibling = read_strict_json(&root.join("spec/v1/sibling-auth.v1.json")).unwrap();
        let fixtures =
            read_strict_json(&root.join("fixtures/v1/resource-binding.v1.json")).unwrap();

        validators::resource_binding::validate_resource_binding(
            &spec, &schema, &guc, &sibling, &fixtures,
        )
        .unwrap();

        // Reject allowing writes on route change.
        let mut bad_route = spec.clone();
        bad_route["change_reactions"]["route_changed"]["write_allowed"] = json!(true);
        assert!(
            validators::resource_binding::validate_resource_binding(
                &bad_route, &schema, &guc, &sibling, &fixtures
            )
            .is_err()
        );

        // Reject conflating route change with policy reaction.
        let mut bad_fixture = fixtures.clone();
        let route_case = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "i2_route_only_12_to_13")
            .unwrap();
        route_case["expected"]["action"] = json!("reevaluate_authority");
        assert!(
            validators::resource_binding::validate_resource_binding(
                &spec,
                &schema,
                &guc,
                &sibling,
                &bad_fixture
            )
            .is_err()
        );

        // Reject numeric equality across fields mutated to allow.
        let mut bad_num = fixtures.clone();
        let num_case = bad_num["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "negative_numeric_equality_cross_field_policy_eq_route")
            .unwrap();
        num_case["expected"]["decision"] = json!("allow");
        assert!(
            validators::resource_binding::validate_resource_binding(
                &spec, &schema, &guc, &sibling, &bad_num
            )
            .is_err()
        );

        // Reject incomplete legacy format mutated to allow.
        let mut bad_legacy = fixtures.clone();
        let leg_case = bad_legacy["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "legacy_format_incomplete_missing_policy_and_staff")
            .unwrap();
        leg_case["expected"]["decision"] = json!("allow");
        assert!(
            validators::resource_binding::validate_resource_binding(
                &spec,
                &schema,
                &guc,
                &sibling,
                &bad_legacy
            )
            .is_err()
        );

        let baseline = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "i2_baseline_all_versions_match")
            .unwrap();
        for field in [
            "binding_version",
            "placement_epoch",
            "policy_epoch",
            "staff_epoch",
        ] {
            let mut missing = baseline.clone();
            missing["current_versions"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            let out =
                validators::resource_binding::evaluate_resource_binding(&spec, &missing).unwrap();
            assert_eq!(out["decision"], json!("deny"), "missing current {field}");
            assert_eq!(
                out["write_allowed"],
                json!(false),
                "missing current {field}"
            );
            assert_eq!(
                out["error_code"],
                json!("UNKNOWN_CONTEXT_VERSION"),
                "missing current {field}"
            );
        }

        // C02-01 regression: legacy with filled request fields but missing current policy_epoch MUST deny.
        let mut legacy_no_cur = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "legacy_format_complete_meaning_recovered")
            .unwrap()
            .clone();
        legacy_no_cur["current_versions"]
            .as_object_mut()
            .unwrap()
            .remove("policy_epoch");
        let legacy_out =
            validators::resource_binding::evaluate_resource_binding(&spec, &legacy_no_cur).unwrap();
        assert_eq!(legacy_out["decision"], json!("deny"));
        assert_eq!(legacy_out["error_code"], json!("LEGACY_MEANING_INCOMPLETE"));
        assert_eq!(legacy_out["write_allowed"], json!(false));
    }

    #[test]
    fn snapshot_profiles_y3_closed_schema_sha_matches() {
        let root = paths::resolve_paritone_root().unwrap();
        let closed_bytes =
            std::fs::read(root.join("spec/v1/entitlement-snapshot.v1.json")).unwrap();
        let closed_schema: Json = serde_json::from_slice(&closed_bytes).unwrap();
        let profiles_spec =
            read_strict_json(&root.join("spec/v1/entitlement-snapshot-profiles.v1.json")).unwrap();
        let profiles_schema =
            read_strict_json(&root.join("schemas/entitlement-snapshot-profiles.v1.schema.json"))
                .unwrap();
        let php_ext_schema = read_strict_json(
            &root.join("schemas/entitlement-snapshot-php-extended.v1.schema.json"),
        )
        .unwrap();
        let fixtures =
            read_strict_json(&root.join("fixtures/v1/entitlement-snapshot-y3.v1.json")).unwrap();

        assert_eq!(
            sha256_hex(&String::from_utf8(closed_bytes.clone()).unwrap()),
            profiles_spec["compatibility"]["closed_schema_sha256"]
                .as_str()
                .unwrap()
        );
        validators::snapshot_profiles::validate_entitlement_snapshot_profiles(
            &profiles_spec,
            &profiles_schema,
            &closed_schema,
            &closed_bytes,
            &php_ext_schema,
            &fixtures,
        )
        .unwrap();

        // Exact raw byte SHA-256 verification for every fixture sample.
        for case in fixtures["cases"].as_array().unwrap() {
            let raw_json = case["raw_json"].as_str().unwrap();
            let raw_sha = case["raw_sha256"].as_str().unwrap();
            assert_eq!(sha256_hex(raw_json), raw_sha, "case {}", case["id"]);
        }

        // Negative: declaring compatibility before S04 must be rejected.
        let mut bad_spec = profiles_spec.clone();
        bad_spec["compatibility"]["compatibility_declared_before_s04"] = json!(true);
        assert!(
            validators::snapshot_profiles::validate_entitlement_snapshot_profiles(
                &bad_spec,
                &profiles_schema,
                &closed_schema,
                &closed_bytes,
                &php_ext_schema,
                &fixtures,
            )
            .is_err()
        );

        // Negative: opening closed v1 schema (additionalProperties: true) must be rejected.
        let mut opened_closed = closed_schema;
        opened_closed["properties"]["payload"]["additionalProperties"] = json!(true);
        assert!(
            validators::snapshot_profiles::validate_entitlement_snapshot_profiles(
                &profiles_spec,
                &profiles_schema,
                &opened_closed,
                &closed_bytes,
                &php_ext_schema,
                &fixtures,
            )
            .is_err()
        );

        // Negative: accepting extra field in closed v1 fixture must fail validation.
        let mut bad_fixture = fixtures;
        let extra = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "y3_closed_paritone_v1_negative_extra_field")
            .unwrap();
        extra["closed_schema_valid"] = json!(true);
        let closed_schema: Json = serde_json::from_slice(&closed_bytes).unwrap();
        assert!(
            validators::snapshot_profiles::validate_entitlement_snapshot_profiles(
                &profiles_spec,
                &profiles_schema,
                &closed_schema,
                &closed_bytes,
                &php_ext_schema,
                &bad_fixture,
            )
            .is_err()
        );
    }
}
