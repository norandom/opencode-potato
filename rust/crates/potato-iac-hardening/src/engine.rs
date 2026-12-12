//! `iac_check` orchestration engine, coverage builder, and output size capping.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::inventory::{MAX_OUTPUT_CHARS, WorkspaceScan, prefix_output_paths};
use crate::rules::aws::{register_aws_coverage, run_aws_rules};
use crate::rules::aws_iam::{register_aws_iam_coverage, run_aws_iam_rules};
use crate::rules::gcp::{
    GCP_IAM_CHECKS, register_gcp_coverage, run_gcp_iam_rules, run_gcp_non_iam_rules,
};
use crate::rules::k8s::{
    COVERED_K8S_KINDS, k8s_check_applies, register_tf_k8s_coverage, run_k8s_rules,
};
use crate::rules::{
    ALL_CHECKS, CheckFilter, Finding, FindingStatus, RuleContext, Severity, check_meta,
    resource_type_of_finding,
};
use crate::scanner::UserFacingError;

const MAX_SIDE_LIST: usize = 40;

const HOW_TO_USE: &str = "These are candidates from static rules. For each: open the file at the line, apply the check's 'Not a finding when' (the verify field says what to decide), trace exposure, and set the final status (confirmed, unresolved or by-design). Then look for what the tool cannot check (unread_policies, remote modules, Helm, the checks in not_implemented). The coverage table is the report's coverage table.";

/// Options configuring an `iac_check` run.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    /// Optional list of check IDs or prefixes to run (`None` / empty runs all 74).
    pub checks: Option<Vec<String>>,
    /// Minimum severity included in returned `findings` (defaults to [`Severity::Low`]).
    pub severity_min: Option<Severity>,
}

/// Runs all selected hardening rules over `scan` and returns the structured `iac_check` payload.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates check execution, counts, coverage, and output assembly"
)]
pub fn run_iac_check(scan: &WorkspaceScan, opts: &CheckOptions) -> Result<Value, UserFacingError> {
    let filter = match &opts.checks {
        Some(list) => CheckFilter::from_patterns(list).map_err(UserFacingError::new)?,
        None => CheckFilter::all(),
    };

    let mut ctx = RuleContext::new(&scan.tf, &scan.k8s, filter.clone());
    run_aws_rules(&mut ctx);
    run_gcp_non_iam_rules(&mut ctx);
    run_aws_iam_rules(&mut ctx);
    if filter.any(GCP_IAM_CHECKS) {
        run_gcp_iam_rules(&mut ctx);
    }
    run_k8s_rules(&mut ctx);

    let all_findings = ctx.out.into_sorted();
    let min_rank = opts.severity_min.unwrap_or(Severity::Low).rank();
    let filtered: Vec<Finding> = all_findings
        .iter()
        .filter(|f| f.severity.rank() >= min_rank)
        .cloned()
        .collect();

    let coverage = build_coverage(scan, &all_findings, &filter);

    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut unresolved = 0usize;
    for f in &filtered {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }
        if f.status == FindingStatus::Unresolved {
            unresolved += 1;
        }
    }

    let implemented_checks: Vec<&'static str> = ALL_CHECKS
        .iter()
        .map(|c| c.id)
        .filter(|id| filter.contains(id))
        .collect();

    let mut notes = scan.notes.clone();
    if !scan.tf_json_files.is_empty() {
        notes.push(format!(
            "{} Terraform JSON file(s) not parsed.",
            scan.tf_json_files.len()
        ));
    }
    if ctx.set_aside.len() > MAX_SIDE_LIST {
        notes.push(format!(
            "{} statements set aside by a 'Not a finding when' rule, {MAX_SIDE_LIST} listed.",
            ctx.set_aside.len()
        ));
    }
    if ctx.unread_policies.len() > MAX_SIDE_LIST {
        notes.push(format!(
            "{} policies the tool could not read, {MAX_SIDE_LIST} listed.",
            ctx.unread_policies.len()
        ));
    }

    let summary = format!(
        "{} candidate findings (critical {critical}, high {high}, medium {medium}, low {low}; {unresolved} unresolved) on {} Terraform resource instances and {} Kubernetes objects",
        filtered.len(),
        scan.tf.res_instances.len(),
        scan.k8s.objects.len()
    );

    let set_aside_json: Vec<Value> = ctx
        .set_aside
        .iter()
        .take(MAX_SIDE_LIST)
        .filter_map(|s| serde_json::to_value(s).ok())
        .collect();
    let unread_json: Vec<Value> = ctx
        .unread_policies
        .iter()
        .take(MAX_SIDE_LIST)
        .filter_map(|u| serde_json::to_value(u).ok())
        .collect();
    let findings_json: Vec<Value> = filtered.iter().map(Finding::to_json).collect();

    let mut root = Map::new();
    root.insert("scope".to_owned(), json!(scan.target.rel));
    root.insert("summary".to_owned(), json!(summary));
    root.insert(
        "counts".to_owned(),
        json!({
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "unresolved": unresolved,
        }),
    );
    root.insert("how_to_use".to_owned(), json!(HOW_TO_USE));
    root.insert("implemented_checks".to_owned(), json!(implemented_checks));
    root.insert("not_implemented".to_owned(), json!(Vec::<&str>::new()));
    root.insert("coverage".to_owned(), Value::Array(coverage));
    root.insert("findings".to_owned(), Value::Array(findings_json));
    root.insert("set_aside".to_owned(), Value::Array(set_aside_json));
    root.insert("unread_policies".to_owned(), Value::Array(unread_json));
    root.insert("notes".to_owned(), json!(notes));

    let capped = cap_check_size(Value::Object(root));
    Ok(prefix_output_paths(capped, &scan.target.rel))
}

fn build_coverage(
    scan: &WorkspaceScan,
    all_findings: &[Finding],
    filter: &CheckFilter,
) -> Vec<Value> {
    let declared = scan.tf.declared();
    let declared_types: Vec<String> = declared.keys().cloned().collect();

    let mut tf_checks: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    register_aws_coverage(&mut tf_checks, filter);
    register_aws_iam_coverage(&mut tf_checks, filter);
    register_gcp_coverage(&mut tf_checks, &declared_types, filter);
    register_tf_k8s_coverage(&mut tf_checks, filter);

    let mut findings_by_type: BTreeMap<String, usize> = BTreeMap::new();
    for f in all_findings {
        *findings_by_type
            .entry(resource_type_of_finding(&f.resource))
            .or_insert(0) += 1;
    }

    let mut coverage = Vec::new();
    for (res_type, res_list) in &declared {
        let Some(checks) = tf_checks.get(res_type) else {
            continue;
        };
        if checks.is_empty() {
            continue;
        }
        let check_list: Vec<&str> = checks.iter().copied().collect();
        coverage.push(json!({
            "type": res_type,
            "resources": res_list.len(),
            "instances_checked": scan.tf.instances_of(res_type).len(),
            "checks": check_list,
            "findings": findings_by_type.get(res_type).copied().unwrap_or(0),
        }));
    }

    let k8s_checks: Vec<&'static str> = ALL_CHECKS
        .iter()
        .map(|c| c.id)
        .filter(|id| id.starts_with("K8S-") && filter.contains(id))
        .collect();
    if !k8s_checks.is_empty() {
        let mut kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        for obj in &scan.k8s.objects {
            if COVERED_K8S_KINDS.contains(&obj.kind.as_str()) {
                *kind_counts.entry(obj.kind.clone()).or_insert(0) += 1;
            }
        }
        for (kind, count) in kind_counts {
            let applicable: Vec<&str> = k8s_checks
                .iter()
                .copied()
                .filter(|id| k8s_check_applies(&kind, id))
                .collect();
            coverage.push(json!({
                "type": kind,
                "resources": count,
                "instances_checked": count,
                "checks": applicable,
                "findings": findings_by_type.get(&kind).copied().unwrap_or(0),
            }));
        }
    }

    coverage
}

fn cap_check_size(mut value: Value) -> Value {
    let mut size = value.to_string().len();
    if size <= MAX_OUTPUT_CHARS {
        return value;
    }
    let Some(obj) = value.as_object_mut() else {
        return value;
    };
    let mut omitted: BTreeMap<String, usize> = BTreeMap::new();
    for sev_str in ["low", "medium", "high", "critical"] {
        while size > MAX_OUTPUT_CHARS {
            let Some(findings) = obj.get_mut("findings").and_then(Value::as_array_mut) else {
                break;
            };
            let matching: Vec<usize> = findings
                .iter()
                .enumerate()
                .filter(|(_, f)| f.get("severity").and_then(Value::as_str) == Some(sev_str))
                .map(|(idx, _)| idx)
                .collect();
            if matching.is_empty() {
                break;
            }
            let drop_n = matching.len().div_ceil(10).max(1);
            let remove_indices = &matching[matching.len() - drop_n..];
            for &idx in remove_indices.iter().rev() {
                let removed = findings.remove(idx);
                if let Some(check_id) = removed.get("check").and_then(Value::as_str) {
                    *omitted.entry(check_id.to_owned()).or_insert(0) += 1;
                }
            }
            size = Value::Object(obj.clone()).to_string().len() + 2_000;
        }
        if size <= MAX_OUTPUT_CHARS {
            break;
        }
    }

    let total_omitted: usize = omitted.values().sum();
    let omitted_json: Vec<Value> = omitted
        .into_iter()
        .map(|(check, count)| {
            let sev = check_meta(&check).map(|m| m.severity.as_str());
            json!({
                "check": check,
                "count": count,
                "severity": sev,
            })
        })
        .collect();
    if let Some(notes) = obj.get_mut("notes").and_then(Value::as_array_mut) {
        notes.push(Value::String(format!(
            "Output capped at {MAX_OUTPUT_CHARS} characters: {total_omitted} lower-severity findings are only counted in omitted_findings. Call again with checks=[...] or a narrower path to list them."
        )));
    }
    obj.insert("omitted_findings".to_owned(), Value::Array(omitted_json));
    obj.insert("truncated".to_owned(), Value::Bool(true));
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use crate::inventory::scan_workspace;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[test]
    fn iac_check_all_matches_golden_byte_for_byte() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let got = run_iac_check(&scan, &CheckOptions::default()).expect("check");

        let golden_raw =
            fs::read_to_string(golden_dir().join("check_all.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want = &golden["structuredContent"];
        assert_eq!(got, *want);
        assert_eq!(got.to_string(), want.to_string());
    }

    #[test]
    fn iac_check_aws_iam_subset_matches_golden_byte_for_byte() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("aws"), Some(ws.to_str().expect("utf8"))).expect("scan");
        let opts = CheckOptions {
            checks: Some(vec!["AWS-IAM".to_owned()]),
            severity_min: None,
        };
        let got = run_iac_check(&scan, &opts).expect("check");

        let golden_raw =
            fs::read_to_string(golden_dir().join("check_aws_iam.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want = &golden["structuredContent"];
        assert_eq!(got, *want);
        assert_eq!(got.to_string(), want.to_string());
    }

    #[test]
    fn iac_check_severity_min_high_matches_golden_byte_for_byte() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let opts = CheckOptions {
            checks: None,
            severity_min: Some(Severity::High),
        };
        let got = run_iac_check(&scan, &opts).expect("check");

        let golden_raw =
            fs::read_to_string(golden_dir().join("check_high.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want = &golden["structuredContent"];
        assert_eq!(got, *want);
        assert_eq!(got.to_string(), want.to_string());
    }
}
