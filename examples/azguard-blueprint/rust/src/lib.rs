//! Pure-Rust reference implementation of the AzGuard dual-language decision pipeline & grant lifecycle.

#![forbid(unsafe_code)]

use serde_json::{Value, json};

/// Evaluates `decision_pipeline` behavioral scenarios identically to PHP `DecisionEngine`.
pub fn run_decision_pipeline(input: &Value) -> Value {
    let clock = input["clock"].as_str().unwrap_or("");
    let state = &input["initialState"];
    let panel_epoch = state["panel_epoch"].as_i64().unwrap_or(1);
    let panels = state["panels"].as_object();
    let grants = state["grants"].as_array();
    let commands = input["commands"].as_array();

    let mut results = Vec::new();
    let mut events = Vec::new();
    let mut errors = Vec::new();

    if let Some(cmds) = commands {
        for cmd in cmds {
            let panel_name = cmd["panel"].as_str().unwrap_or("");
            let permission = cmd["permission"].as_str().unwrap_or("");
            let subject = cmd["subject"].as_str().unwrap_or("");
            let scope = cmd["scope"].as_str().unwrap_or("");
            let policy = cmd["policy"].as_str().unwrap_or("deny");

            let Some(panel) = panels.and_then(|p| p.get(panel_name)) else {
                results.push("reject");
                errors.push("UNKNOWN_PANEL");
                events.push(decision_event(
                    false,
                    "unknown_panel",
                    panel_name,
                    permission,
                    "unknown",
                    None,
                ));
                continue;
            };

            let Some(authority) = panel["permissions"].get(permission).and_then(Value::as_str)
            else {
                results.push("reject");
                errors.push("UNKNOWN_PERMISSION");
                events.push(decision_event(
                    false,
                    "unknown_permission",
                    panel_name,
                    permission,
                    "unknown",
                    None,
                ));
                continue;
            };

            if authority == "policy_only" {
                let allowed = policy == "allow";
                results.push(if allowed { "allow" } else { "deny" });
                events.push(decision_event(
                    allowed,
                    if allowed {
                        "policy_allowed"
                    } else {
                        "policy_veto"
                    },
                    panel_name,
                    permission,
                    authority,
                    None,
                ));
                continue;
            }

            if authority == "granted_to_all" {
                let allowed = policy == "allow";
                results.push(if allowed { "allow" } else { "deny" });
                events.push(decision_event(
                    allowed,
                    if allowed {
                        "granted_to_all"
                    } else {
                        "policy_veto"
                    },
                    panel_name,
                    permission,
                    authority,
                    None,
                ));
                continue;
            }

            let mut matched_grant: Option<&str> = None;
            let mut saw_bare_wildcard = false;

            if let Some(grant_list) = grants {
                'outer: for grant in grant_list {
                    if grant["revoked"].as_bool() == Some(true)
                        || grant["panel"].as_str() != Some(panel_name)
                        || grant["subject"].as_str() != Some(subject)
                    {
                        continue;
                    }
                    if grant["expires_at"].as_str().is_some_and(|exp| exp <= clock) {
                        continue;
                    }
                    let role = grant["role"].as_str().unwrap_or("");
                    let grant_scope = grant["scope"].as_str().unwrap_or("");
                    if let Some(patterns) = panel["roles"].get(role).and_then(Value::as_array) {
                        for pat_val in patterns {
                            let pattern = pat_val.as_str().unwrap_or("");
                            if pattern == "*" {
                                saw_bare_wildcard = true;
                                continue;
                            }
                            if scope_matches(grant_scope, scope)
                                && permission_matches(pattern, permission)
                            {
                                matched_grant = grant["id"].as_str();
                                break 'outer;
                            }
                        }
                    }
                }
            }

            match matched_grant {
                None => {
                    let reason = if saw_bare_wildcard {
                        "invalid_wildcard"
                    } else {
                        "missing_grant"
                    };
                    results.push("deny");
                    events.push(decision_event(
                        false, reason, panel_name, permission, authority, None,
                    ));
                }
                Some(gid) if policy != "allow" => {
                    results.push("deny");
                    events.push(decision_event(
                        false,
                        "policy_veto",
                        panel_name,
                        permission,
                        authority,
                        Some(gid),
                    ));
                }
                Some(gid) => {
                    results.push("allow");
                    events.push(decision_event(
                        true,
                        "grant_matched",
                        panel_name,
                        permission,
                        authority,
                        Some(gid),
                    ));
                }
            }
        }
    }

    json!({
        "state": {
            "panel_epoch": panel_epoch,
            "grant_count": grants.map_or(0, Vec::len),
        },
        "results": results,
        "events": events,
        "errors": errors,
    })
}

/// Evaluates `grant_lifecycle` behavioral scenarios identically to PHP `DecisionEngine`.
pub fn run_grant_lifecycle(input: &Value) -> Value {
    let clock = input["clock"].as_str().unwrap_or("");
    let seed = input["id_seed"].as_str().unwrap_or("azg");
    let state = &input["initialState"];
    let mut epoch = state["panel_epoch"].as_i64().unwrap_or(1);
    let mut grants: Vec<(String, bool)> = state["grants"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|g| {
                    Some((
                        g["id"].as_str()?.to_owned(),
                        g["revoked"].as_bool().unwrap_or(false),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut seen_ops = std::collections::BTreeSet::new();
    let mut seq = 0u64;
    let mut results = Vec::new();
    let mut events = Vec::new();
    let mut errors = Vec::new();

    if let Some(cmds) = input["commands"].as_array() {
        for cmd in cmds {
            let op_key = cmd["op_key"].as_str().unwrap_or("");
            if !op_key.is_empty() && seen_ops.contains(op_key) {
                results.push("noop");
                continue;
            }
            if cmd["expected_epoch"].as_i64() != Some(epoch) {
                results.push("reject");
                errors.push("STALE_PANEL_EPOCH");
                continue;
            }
            match cmd["op"].as_str().unwrap_or("") {
                "grant" => {
                    seq += 1;
                    let grant_id = format!("{seed}-{seq}");
                    epoch += 1;
                    grants.push((grant_id.clone(), false));
                    if !op_key.is_empty() {
                        seen_ops.insert(op_key.to_owned());
                    }
                    results.push("succeeded");
                    events.push(json!({
                        "type": "grant.created",
                        "grant_id": grant_id,
                        "panel_epoch": epoch,
                        "at": clock,
                    }));
                }
                "revoke" => {
                    let target = cmd["grant_id"].as_str().unwrap_or("");
                    if let Some((_, revoked)) =
                        grants.iter_mut().find(|(id, rev)| id == target && !*rev)
                    {
                        *revoked = true;
                        epoch += 1;
                        if !op_key.is_empty() {
                            seen_ops.insert(op_key.to_owned());
                        }
                        results.push("succeeded");
                        events.push(json!({
                            "type": "grant.revoked",
                            "grant_id": target,
                            "panel_epoch": epoch,
                            "at": clock,
                        }));
                    } else {
                        results.push("reject");
                        errors.push("GRANT_NOT_FOUND");
                    }
                }
                _ => {
                    results.push("reject");
                    errors.push("UNKNOWN_OP");
                }
            }
        }
    }

    let active_ids: Vec<&str> = grants
        .iter()
        .filter(|(_, rev)| !*rev)
        .map(|(id, _)| id.as_str())
        .collect();

    json!({
        "state": {
            "panel_epoch": epoch,
            "active_grant_ids": active_ids,
        },
        "results": results,
        "events": events,
        "errors": errors,
    })
}

/// Checks permission pattern matching (`exact`, `prefix.*`, `prefix.**`; rejects bare `*`).
#[must_use]
pub fn permission_matches(pattern: &str, permission: &str) -> bool {
    if pattern == "*" {
        return false;
    }
    if pattern == permission {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".**") {
        let dot_prefix = format!("{prefix}.");
        return permission.starts_with(&dot_prefix) && permission.len() > dot_prefix.len();
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        let dot_prefix = format!("{prefix}.");
        if let Some(rest) = permission.strip_prefix(&dot_prefix) {
            return !rest.is_empty() && !rest.contains('.');
        }
        return false;
    }
    false
}

/// Checks hierarchical scope containment (`org:1` matches `org:1` and `org:1/team:10`).
#[must_use]
pub fn scope_matches(grant_scope: &str, target_scope: &str) -> bool {
    grant_scope == target_scope
        || target_scope
            .strip_prefix(grant_scope)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn decision_event(
    allowed: bool,
    reason: &str,
    panel: &str,
    permission: &str,
    authority: &str,
    matched_grant: Option<&str>,
) -> Value {
    json!({
        "allowed": allowed,
        "reason": reason,
        "panel": panel,
        "permission": permission,
        "authority": authority,
        "matchedGrant": matched_grant,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_scope_matching() {
        assert!(permission_matches("posts.*", "posts.edit"));
        assert!(!permission_matches("posts.*", "posts.comments.delete"));
        assert!(permission_matches("posts.**", "posts.comments.delete"));
        assert!(!permission_matches("*", "posts.edit"));
        assert!(scope_matches("org:1", "org:1/team:10"));
        assert!(!scope_matches("org:1", "org:10"));
    }
}
