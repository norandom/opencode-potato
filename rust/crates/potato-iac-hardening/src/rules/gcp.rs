//! GCP infrastructure and IAM hardening checks (all 26 `GCP-*` rules).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::eval::{EvalValue, TriState, flatten_value, replace_placeholders, unresolved_reason};
use crate::rules::{
    CheckFilter, FindingDraft, FindingStatus, RuleContext, SetAsideEntry, Severity,
    extract_public_cidrs, find_linked, is_false, is_not_true, is_one_of, is_public_cidr, is_true,
    register_coverage,
};
use crate::tf_model::{BodyView, EvalState, TfModel};

const IAP_CIDR: &str = "35.235.240.0/20";
const GCP_DATA_PORTS: &[i64] = &[
    3306, 5432, 1433, 6379, 11211, 9200, 27017, 2375, 2376, 2379, 2380, 10250, 21,
];

/// All 6 IAM-backed GCP checks.
pub const GCP_IAM_CHECKS: &[&str] = &[
    "GCP-PUB-01",
    "GCP-PUB-02",
    "GCP-IAM-01",
    "GCP-IAM-02",
    "GCP-IAM-03",
    "GCP-GCE-01",
];

const PUBLIC_DATA_TARGETS: &[&str] = &[
    "storage_bucket",
    "bigquery_dataset",
    "bigquery_table",
    "pubsub_topic",
    "pubsub_subscription",
    "kms_crypto_key",
    "kms_key_ring",
    "artifact_registry_repository",
    "dataproc_cluster",
    "secret_manager_secret",
    "project",
    "folder",
    "organization",
    "container_registry",
    "service_account",
    "storage_managed_folder",
    "bigquery_analytics_hub_listing",
    "spanner_database",
    "sourcerepo_repository",
];

const SERVERLESS_TARGETS: &[&str] = &[
    "cloud_run_service",
    "cloud_run_v2_service",
    "cloudfunctions_function",
    "cloudfunctions2_function",
    "cloud_run_v2_job",
];

const IMPERSONATION_ROLES: &[&str] = &[
    "roles/iam.serviceaccountuser",
    "roles/iam.serviceaccounttokencreator",
    "roles/iam.serviceaccountkeyadmin",
    "roles/iam.workloadidentityuser",
];

const BASIC_ROLES: &[&str] = &["roles/owner", "roles/editor", "roles/viewer"];

static RE_PORT_RANGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+)(?:-(\d+))?$").expect("valid regex"));
static RE_GCP_IAM_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^google_(.+)_iam_(member|binding|policy)$").expect("valid regex")
});
static RE_DEFAULT_COMPUTE_SA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)-compute@developer\.gserviceaccount\.com$").expect("regex"));
static RE_DEFAULT_COMPUTE_SA_CS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-compute@developer\.gserviceaccount\.com$").expect("regex"));
static RE_ROLE_ENTITY_PUBLIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i):(allUsers|allAuthenticatedUsers)$").expect("valid regex"));
static RE_PUBLIC_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^public").expect("valid regex"));
static RE_STORAGE_PAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"storage\.publicAccessPrevention").expect("valid regex"));
static RE_KNOWN_OIDC_ISSUER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"token\.actions\.githubusercontent\.com|gitlab\.com|app\.terraform\.io")
        .expect("valid regex")
});
static RE_OIDC_KNOWN_COND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(assertion\.(repository_owner|repository_owner_id|repository|repository_id|sub|namespace_path|namespace_id|project_path|project_id|terraform_organization_id|terraform_organization_name|terraform_workspace_id)|attribute\.(repository|repository_owner))\b[^&|]*(==|\bin\b|startsWith|matches)")
        .expect("valid regex")
});
static RE_OIDC_GENERIC_COND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(assertion|attribute)[.\[][^&|]*(==|\bin\b|startsWith|matches)")
        .expect("valid regex")
});
static RE_META_TRUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(true|1|yes)$").expect("valid regex"));
static RE_META_FALSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(false|0|no)$").expect("valid regex"));
static RE_SA_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^serviceaccount:").expect("valid regex"));
static RE_LEADING_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^__IAC_U\d+__").expect("valid regex"));

struct GcpRuleGroup {
    checks: &'static [&'static str],
    types: &'static [&'static str],
    run: fn(&mut RuleContext<'_>, usize),
}

const GCP_RULES: &[GcpRuleGroup] = &[
    GcpRuleGroup {
        checks: &["GCP-NET-01", "GCP-NET-02"],
        types: &["google_compute_firewall"],
        run: check_firewall,
    },
    GcpRuleGroup {
        checks: &["GCP-NET-03"],
        types: &["google_compute_network", "google_project"],
        run: check_default_network,
    },
    GcpRuleGroup {
        checks: &["GCP-NET-04"],
        types: &["google_compute_subnetwork"],
        run: check_subnetwork_flow_logs,
    },
    GcpRuleGroup {
        checks: &["GCP-PUB-01"],
        types: &[
            "google_storage_bucket_acl",
            "google_storage_default_object_acl",
            "google_storage_object_acl",
            "google_bigquery_dataset",
            "google_bigquery_dataset_access",
        ],
        run: check_public_acls_and_bq,
    },
    GcpRuleGroup {
        checks: &["GCP-PUB-02"],
        types: &[
            "google_cloudfunctions_function",
            "google_cloudfunctions2_function",
            "google_cloud_run_v2_service",
        ],
        run: check_serverless_ingress,
    },
    GcpRuleGroup {
        checks: &["GCP-GCS-01", "GCP-GCS-02"],
        types: &["google_storage_bucket"],
        run: check_gcs_bucket,
    },
    GcpRuleGroup {
        checks: &["GCP-SQL-01", "GCP-SQL-02"],
        types: &["google_sql_database_instance"],
        run: check_cloud_sql,
    },
    GcpRuleGroup {
        checks: &["GCP-REDIS-01"],
        types: &["google_redis_instance"],
        run: check_redis,
    },
    GcpRuleGroup {
        checks: &["GCP-IAM-04"],
        types: &["google_iam_workload_identity_pool_provider"],
        run: check_workload_identity_provider,
    },
    GcpRuleGroup {
        checks: &["GCP-IAM-05"],
        types: &["google_service_account_key"],
        run: check_sa_key,
    },
    GcpRuleGroup {
        checks: &["GCP-GCE-01", "GCP-GCE-02", "GCP-GCE-03", "GCP-GCE-04"],
        types: &[
            "google_compute_instance",
            "google_compute_instance_template",
            "google_compute_project_metadata",
        ],
        run: check_gce,
    },
    GcpRuleGroup {
        checks: &[
            "GCP-GKE-01",
            "GCP-GKE-02",
            "GCP-GKE-03",
            "GCP-GKE-04",
            "GCP-GCE-01",
        ],
        types: &["google_container_cluster"],
        run: check_gke_cluster,
    },
    GcpRuleGroup {
        checks: &["GCP-GKE-02", "GCP-GKE-03", "GCP-GKE-04", "GCP-GCE-01"],
        types: &["google_container_node_pool"],
        run: check_gke_node_pool,
    },
    GcpRuleGroup {
        checks: &["GCP-LOG-01"],
        types: &[
            "google_project",
            "google_project_iam_audit_config",
            "google_organization_iam_audit_config",
            "google_folder_iam_audit_config",
        ],
        run: check_audit_logs,
    },
    GcpRuleGroup {
        checks: &["GCP-KMS-01"],
        types: &["google_kms_crypto_key"],
        run: check_kms_key,
    },
];

/// Runs all enabled non-IAM GCP rules.
pub fn run_gcp_non_iam_rules(ctx: &mut RuleContext<'_>) {
    for group in GCP_RULES {
        if !ctx.out.filter().any(group.checks) {
            continue;
        }
        for &res_type in group.types {
            let ids: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
            for ri_idx in ids {
                (group.run)(ctx, ri_idx);
            }
        }
    }
}

/// Runs all enabled GCP rules (non-IAM + IAM).
pub fn run_gcp_rules(ctx: &mut RuleContext<'_>) {
    run_gcp_non_iam_rules(ctx);
    if ctx.out.filter().any(GCP_IAM_CHECKS) {
        run_gcp_iam_rules(ctx);
    }
}

/// Registers coverage mappings for all GCP resource types (including dynamic `google_*_iam_*`).
pub fn register_gcp_coverage(
    coverage: &mut BTreeMap<String, BTreeSet<&'static str>>,
    declared_types: &[String],
    filter: &CheckFilter,
) {
    for group in GCP_RULES {
        for &res_type in group.types {
            register_coverage(coverage, res_type, group.checks, filter);
        }
    }
    for ty in declared_types {
        if RE_GCP_IAM_TYPE.is_match(ty) || ty == "data.google_iam_policy" {
            register_coverage(coverage, ty, GCP_IAM_CHECKS, filter);
        }
    }
}

#[derive(Debug, Clone)]
struct IamTargetInfo {
    level: &'static str,
    target: String,
}

fn classify_gcp_iam_type(res_type: &str) -> Option<IamTargetInfo> {
    let caps = RE_GCP_IAM_TYPE.captures(res_type)?;
    let target = caps[1].to_owned();
    let level = match target.as_str() {
        "project" => "project",
        "folder" => "folder",
        "organization" => "organization",
        "service_account" => "service-account",
        _ => "resource",
    };
    Some(IamTargetInfo { level, target })
}

fn is_public_gcp_member(s: &str) -> bool {
    s.eq_ignore_ascii_case("allusers") || s.eq_ignore_ascii_case("allauthenticatedusers")
}

fn is_admin_gcp_role(role_lower: &str) -> bool {
    role_lower == "roles/owner" || role_lower == "roles/editor" || role_lower.ends_with("admin")
}

fn resolve_gcp_member(val: &EvalValue) -> Option<String> {
    if let Some(s) = val.as_str_or_partial() {
        return Some(s.to_owned());
    }
    if let Some(r) = val.as_ref_val()
        && r.addr.starts_with("google_service_account.")
        && matches!(r.path.first().map(String::as_str), Some("member" | "email"))
    {
        return Some(format!("serviceAccount:{}", r.text()));
    }
    None
}

struct GcpBinding {
    role: EvalValue,
    members: Vec<EvalValue>,
    line: usize,
    ev: String,
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates all 6 GCP IAM binding checks per binding"
)]
fn eval_gcp_bindings(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    bindings: &[GcpBinding],
    target_info: Option<&IamTargetInfo>,
    usage_note: &str,
) {
    let suffix = if usage_note.is_empty() {
        String::new()
    } else {
        format!("; {usage_note}")
    };
    for b in bindings {
        let role_str = b.role.as_str_or_partial();
        let role_lower = role_str.map(str::to_lowercase);
        let members: Vec<(&EvalValue, Option<String>)> = b
            .members
            .iter()
            .map(|m| (m, resolve_gcp_member(m)))
            .collect();
        let public_members: Vec<&str> = members
            .iter()
            .filter_map(|(_, s)| s.as_deref().filter(|ms| is_public_gcp_member(ms)))
            .collect();

        let target = target_info.map(|t| t.target.as_str());
        let level = target_info.map(|t| t.level);

        if !public_members.is_empty() {
            let role_disp = role_str.unwrap_or("a role");
            if target.is_some_and(|t| SERVERLESS_TARGETS.contains(&t)) {
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new(
                        "GCP-PUB-02",
                        format!(
                            "{} grants {role_disp} to {}{suffix}",
                            b.ev,
                            public_members.join(", ")
                        ),
                    )
                    .line(b.line)
                    .verify("Public website or API that authenticates its users itself? Then status by-design, and say why."),
                );
            } else if target.is_none_or(|t| PUBLIC_DATA_TARGETS.contains(&t)) {
                let mut draft = FindingDraft::new(
                    "GCP-PUB-01",
                    format!(
                        "{} grants {role_disp} to {}{suffix}",
                        b.ev,
                        public_members.join(", ")
                    ),
                )
                .line(b.line);
                if target == Some("storage_bucket")
                    && role_lower.as_deref() == Some("roles/storage.objectviewer")
                {
                    draft = draft.verify("Deliberate public website, asset or public-key (JWKS) bucket? Then status by-design, with the bucket name and why.");
                }
                ctx.out.tf(ctx.tf, ri_idx, draft);
            }
        }

        let Some(ref rl) = role_lower else {
            continue;
        };
        let role_orig = role_str.unwrap_or("");
        let is_high_level = matches!(level, Some("project" | "folder" | "organization"));

        if is_high_level && BASIC_ROLES.contains(&rl.as_str()) {
            let mem_preview: Vec<String> = members
                .iter()
                .take(4)
                .map(|(raw, s)| {
                    s.clone()
                        .or_else(|| raw.as_ref_val().map(crate::eval::ResourceRef::text))
                        .or_else(|| raw.as_unknown().map(|u| u.text.clone()))
                        .unwrap_or_else(|| "?".to_owned())
                })
                .collect();
            let mut draft = FindingDraft::new(
                "GCP-IAM-01",
                format!(
                    "{}: {role_orig} to {}{suffix}",
                    b.ev,
                    mem_preview.join(", ")
                ),
            )
            .line(b.line);
            if rl == "roles/owner" {
                draft = draft.verify(
                    "roles/owner to a break-glass group only? Then lower to medium and say so.",
                );
            }
            ctx.out.tf(ctx.tf, ri_idx, draft);
        }

        if is_high_level && IMPERSONATION_ROLES.contains(&rl.as_str()) {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-IAM-02",
                    format!(
                        "{}: {role_orig} at {} level{suffix}",
                        b.ev,
                        level.unwrap_or("")
                    ),
                )
                .line(b.line),
            );
        }

        if is_admin_gcp_role(rl) {
            let sa_members: Vec<String> = members
                .iter()
                .filter_map(|(_, s)| {
                    s.as_deref()
                        .filter(|ms| RE_SA_PREFIX.is_match(ms))
                        .map(replace_placeholders)
                })
                .take(3)
                .collect();
            let unresolved_members: Vec<&EvalValue> = members
                .iter()
                .filter(|(_, s)| {
                    s.as_deref()
                        .is_none_or(|ms| RE_LEADING_PLACEHOLDER.is_match(ms))
                })
                .map(|(raw, _)| *raw)
                .collect();
            if !sa_members.is_empty() {
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new(
                        "GCP-IAM-03",
                        format!("{}: {role_orig} to {}{suffix}", b.ev, sa_members.join(", ")),
                    )
                    .line(b.line),
                );
            } else if !unresolved_members.is_empty() && is_high_level {
                let why = unresolved_reason(Some(unresolved_members[0])).unwrap_or_else(|| {
                    "member not resolvable: is it a service account?".to_owned()
                });
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new(
                        "GCP-IAM-03",
                        format!(
                            "{}: {role_orig} to a member the tool could not resolve{suffix}",
                            b.ev
                        ),
                    )
                    .line(b.line)
                    .unresolved(why),
                );
            }
        }

        if let Some(default_sa) = members
            .iter()
            .filter_map(|(_, s)| s.as_deref())
            .find(|ms| RE_DEFAULT_COMPUTE_SA.is_match(ms))
        {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-GCE-01",
                    format!(
                        "{}: {role_orig} to the default compute service account ({default_sa}){suffix}",
                        b.ev
                    ),
                )
                .line(b.line),
            );
        }
    }
}

struct PolicyDataUsage {
    levels: Vec<IamTargetInfo>,
    consumers: Vec<String>,
}

/// Runs all enabled GCP IAM binding/member/policy rules.
#[expect(
    clippy::too_many_lines,
    reason = "scans google_*_iam_* resources and data.google_iam_policy"
)]
pub fn run_gcp_iam_rules(ctx: &mut RuleContext<'_>) {
    let mut policy_usages: BTreeMap<usize, PolicyDataUsage> = BTreeMap::new();
    let types: Vec<(String, Vec<usize>)> = ctx
        .tf
        .by_type
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    for (res_type, instances) in types {
        if res_type.starts_with("data.") {
            continue;
        }
        let Some(target_info) = classify_gcp_iam_type(&res_type) else {
            continue;
        };
        for ri_idx in instances {
            if res_type.ends_with("_iam_policy") {
                let pd = ctx
                    .tf
                    .view_of(ri_idx)
                    .get("policy_data", ctx.tf, &mut ctx.eval);
                if let Some(r) = pd.as_ref().and_then(EvalValue::as_ref_val)
                    && r.addr.starts_with("data.google_iam_policy.")
                {
                    let addr = ctx
                        .tf
                        .resource_of(&ctx.tf.res_instances[ri_idx])
                        .addr
                        .clone();
                    for target_idx in ctx.tf.resolve_ref(r) {
                        let entry =
                            policy_usages
                                .entry(target_idx)
                                .or_insert_with(|| PolicyDataUsage {
                                    levels: Vec::new(),
                                    consumers: Vec::new(),
                                });
                        entry.levels.push(target_info.clone());
                        if entry.consumers.len() < 3 {
                            entry.consumers.push(addr.clone());
                        }
                    }
                }
                continue;
            }
            let view = ctx.tf.view_of(ri_idx);
            let role = view
                .get("role", ctx.tf, &mut ctx.eval)
                .unwrap_or(EvalValue::Null);
            let role_disp = role
                .as_scalar_string()
                .or_else(|| view.attr("role").map(|a| a.expr.text.clone()))
                .unwrap_or_else(|| "?".to_owned());
            let bindings = if res_type.ends_with("_iam_member") {
                let member = view.get("member", ctx.tf, &mut ctx.eval);
                let mem_ev = view.ev("member", member.as_ref(), ctx.tf, &mut ctx.eval);
                vec![GcpBinding {
                    role,
                    members: vec![member.unwrap_or(EvalValue::Null)],
                    line: view.line_of("member"),
                    ev: format!("role = {role_disp}, {mem_ev}"),
                }]
            } else if res_type.ends_with("_iam_binding") {
                let members_val = view.get("members", ctx.tf, &mut ctx.eval);
                let mem_ev = view.ev("members", members_val.as_ref(), ctx.tf, &mut ctx.eval);
                let members = members_val.as_ref().map_or_else(Vec::new, |v| {
                    flatten_value(v).into_iter().cloned().collect()
                });
                vec![GcpBinding {
                    role,
                    members,
                    line: view.line_of("members"),
                    ev: format!("role = {role_disp}, {mem_ev}"),
                }]
            } else {
                Vec::new()
            };
            eval_gcp_bindings(ctx, ri_idx, &bindings, Some(&target_info), "");
        }
    }

    let data_ids: Vec<usize> = ctx.tf.instances_of("data.google_iam_policy").to_vec();
    for ri_idx in data_ids {
        let view = ctx.tf.view_of(ri_idx);
        let bindings: Vec<GcpBinding> = view
            .blocks("binding", ctx.tf, &mut ctx.eval)
            .into_iter()
            .map(|b| {
                let role = b
                    .get("role", ctx.tf, &mut ctx.eval)
                    .unwrap_or(EvalValue::Null);
                let role_disp = role.as_scalar_string().unwrap_or_else(|| "?".to_owned());
                let mem_val = b.get("members", ctx.tf, &mut ctx.eval);
                let mem_ev = b.ev("members", mem_val.as_ref(), ctx.tf, &mut ctx.eval);
                let members = mem_val.as_ref().map_or_else(Vec::new, |v| {
                    flatten_value(v).into_iter().cloned().collect()
                });
                GcpBinding {
                    role,
                    members,
                    line: b.line,
                    ev: format!("binding {{ role = {role_disp}, {mem_ev} }}"),
                }
            })
            .collect();
        if let Some(usage) = policy_usages.get(&ri_idx) {
            let note = format!("used by {}", usage.consumers.join(", "));
            for level_info in &usage.levels {
                eval_gcp_bindings(ctx, ri_idx, &bindings, Some(level_info), &note);
            }
        } else {
            eval_gcp_bindings(ctx, ri_idx, &bindings, None, "");
        }
    }
}

enum GcpPorts {
    All,
    Unknown,
    Ranges(Vec<(i64, i64)>),
}

fn parse_gcp_ports(val: Option<&EvalValue>) -> GcpPorts {
    let Some(v) = val else {
        return GcpPorts::All;
    };
    let items = flatten_value(v);
    if items.is_empty() {
        return GcpPorts::All;
    }
    let mut ranges = Vec::new();
    for item in items {
        let s = match item {
            EvalValue::Number(n) => crate::eval::format_number(*n),
            EvalValue::String(s) => s.clone(),
            _ => return GcpPorts::Unknown,
        };
        let Some(caps) = RE_PORT_RANGE.captures(s.trim()) else {
            return GcpPorts::Unknown;
        };
        let Ok(lo) = caps[1].parse::<i64>() else {
            return GcpPorts::Unknown;
        };
        let hi = caps
            .get(2)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(lo);
        ranges.push((lo, hi));
    }
    GcpPorts::Ranges(ranges)
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates GCP firewall source ranges, protocols, and ports"
)]
fn check_firewall(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res = ctx.tf.resource_of(&ctx.tf.res_instances[ri_idx]);
    let disabled = view.get("disabled", ctx.tf, &mut ctx.eval);
    if is_true(disabled.as_ref()) == TriState::True {
        ctx.set_aside.push(SetAsideEntry {
            check: "GCP-NET-01/02".to_owned(),
            file: res.file.clone(),
            line: view.line_of("disabled"),
            resource: res.addr.clone(),
            reason: "disabled = true".to_owned(),
        });
        return;
    }
    if let Some(dir) = view
        .get("direction", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string())
        && !dir.eq_ignore_ascii_case("INGRESS")
    {
        return;
    }
    let raw_src = view.get("source_ranges", ctx.tf, &mut ctx.eval);
    let (src_ranges, src_ev) = if let Some(sr) = raw_src {
        let ev = view.ev("source_ranges", Some(&sr), ctx.tf, &mut ctx.eval);
        (sr, ev)
    } else {
        if view.has("source_tags") || view.has("source_service_accounts") {
            return;
        }
        (
            EvalValue::List(vec![EvalValue::String("0.0.0.0/0".to_owned())]),
            "no source_ranges, source_tags or source_service_accounts (defaults to 0.0.0.0/0)"
                .to_owned(),
        )
    };

    let flat = flatten_value(&src_ranges);
    if !flat.is_empty() && flat.iter().all(|v| v.as_str() == Some(IAP_CIDR)) {
        return;
    }
    let cidr_state = is_public_cidr(Some(&src_ranges));
    if cidr_state == TriState::False {
        return;
    }
    let pub_cidrs = extract_public_cidrs(&[Some(&src_ranges)]);
    let range_label = if pub_cidrs.is_empty() {
        "an unresolved range".to_owned()
    } else {
        pub_cidrs.join(", ")
    };
    let unres_src = if cidr_state == TriState::Maybe {
        Some(
            unresolved_reason(Some(&src_ranges))
                .unwrap_or_else(|| "source_ranges not resolvable".to_owned()),
        )
    } else {
        None
    };

    for allow in view.blocks("allow", ctx.tf, &mut ctx.eval) {
        let Some(proto) = allow
            .get("protocol", ctx.tf, &mut ctx.eval)
            .and_then(|v| v.as_scalar_string())
            .map(|s| s.to_lowercase())
        else {
            continue;
        };
        if !matches!(proto.as_str(), "tcp" | "udp" | "all" | "sctp" | "6" | "17") {
            continue;
        }
        let ports_val = allow.get("ports", ctx.tf, &mut ctx.eval);
        let parsed_ports = parse_gcp_ports(ports_val.as_ref());
        let ports_ev = if allow.has("ports") {
            format!(
                ", {}",
                allow.ev("ports", ports_val.as_ref(), ctx.tf, &mut ctx.eval)
            )
        } else {
            ", no ports (all)".to_owned()
        };
        let ev_prefix = format!("{src_ev}; allow {{ protocol = {proto}{ports_ev} }}");

        let make_draft = |check: &'static str, ev: String| {
            let mut d = FindingDraft::new(check, ev).line(allow.line);
            if cidr_state == TriState::Maybe {
                d.status = FindingStatus::Unresolved;
                d.unresolved.clone_from(&unres_src);
            }
            d
        };

        match parsed_ports {
            GcpPorts::Unknown => {
                let why = unresolved_reason(ports_val.as_ref())
                    .unwrap_or_else(|| "ports not resolvable".to_owned());
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("GCP-NET-01", format!("{ev_prefix}: ports not resolvable"))
                        .line(allow.line)
                        .unresolved(why),
                );
            }
            GcpPorts::All => {
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    make_draft(
                        "GCP-NET-02",
                        format!(
                            "{ev_prefix} (all ports from {range_label}; also covers 22 and 3389)"
                        ),
                    ),
                );
            }
            GcpPorts::Ranges(ranges) => {
                if proto == "all" || ranges.iter().any(|&(lo, hi)| lo <= 1 && hi >= 65535) {
                    ctx.out.tf(
                        ctx.tf,
                        ri_idx,
                        make_draft(
                            "GCP-NET-02",
                            format!("{ev_prefix} (all ports from {range_label}; also covers 22 and 3389)"),
                        ),
                    );
                    continue;
                }
                let covers = |port: i64| ranges.iter().any(|&(lo, hi)| lo <= port && port <= hi);
                if proto != "udp" && proto != "17" {
                    let admin: Vec<String> = [22, 3389]
                        .into_iter()
                        .filter(|&p| covers(p))
                        .map(|p| p.to_string())
                        .collect();
                    if !admin.is_empty() {
                        ctx.out.tf(
                            ctx.tf,
                            ri_idx,
                            make_draft(
                                "GCP-NET-01",
                                format!(
                                    "{ev_prefix} (port {} from {range_label})",
                                    admin.join(", ")
                                ),
                            ),
                        );
                    }
                }
                let data: Vec<String> = GCP_DATA_PORTS
                    .iter()
                    .copied()
                    .filter(|&p| covers(p))
                    .take(5)
                    .map(|p| p.to_string())
                    .collect();
                if !data.is_empty() {
                    ctx.out.tf(
                        ctx.tf,
                        ri_idx,
                        make_draft(
                            "GCP-NET-02",
                            format!(
                                "{ev_prefix} (data/control port {} from {range_label})",
                                data.join(", ")
                            ),
                        ),
                    );
                }
            }
        }
    }
}

fn check_default_network(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "google_compute_network" {
        let auto_val = view.get("auto_create_subnetworks", ctx.tf, &mut ctx.eval);
        let auto_state = if view.has("auto_create_subnetworks") {
            is_true(auto_val.as_ref())
        } else {
            TriState::True
        };
        let is_default_name = view
            .get("name", ctx.tf, &mut ctx.eval)
            .and_then(|v| v.as_scalar_string())
            .as_deref()
            == Some("default");
        let combined = TriState::any(&[
            auto_state,
            if is_default_name {
                TriState::True
            } else {
                TriState::False
            },
        ]);
        let ev = if is_default_name {
            "network named \"default\"".to_owned()
        } else if view.has("auto_create_subnetworks") {
            view.ev(
                "auto_create_subnetworks",
                auto_val.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "auto_create_subnetworks absent (defaults to true: auto mode)".to_owned()
        };
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            combined,
            FindingDraft::new("GCP-NET-03", ev).line(view.line_of("auto_create_subnetworks")),
            unresolved_reason(auto_val.as_ref()),
        );
    } else {
        let auto_val = view.get("auto_create_network", ctx.tf, &mut ctx.eval);
        let state = if view.has("auto_create_network") {
            is_true(auto_val.as_ref())
        } else {
            TriState::True
        };
        let ev = if view.has("auto_create_network") {
            view.ev(
                "auto_create_network",
                auto_val.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "auto_create_network absent (defaults to true: the default network is created)"
                .to_owned()
        };
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            state,
            FindingDraft::new("GCP-NET-03", ev).line(view.line_of("auto_create_network")),
            unresolved_reason(auto_val.as_ref()),
        );
    }
}

fn check_subnetwork_flow_logs(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let purpose = view
        .get("purpose", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string());
    if let Some(ref p) = purpose
        && p != "PRIVATE"
        && p != "PRIVATE_RFC_1918"
    {
        return;
    }
    if view.block("log_config", ctx.tf, &mut ctx.eval).is_none() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-NET-04", "no log_config (VPC flow logs off)"),
        );
    }
}

fn check_public_acls_and_bq(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "google_bigquery_dataset" || res_type == "google_bigquery_dataset_access" {
        let blocks = if res_type == "google_bigquery_dataset" {
            view.blocks("access", ctx.tf, &mut ctx.eval)
        } else {
            vec![view]
        };
        for blk in blocks {
            let sg = blk
                .get("special_group", ctx.tf, &mut ctx.eval)
                .and_then(|v| v.as_scalar_string());
            if matches!(sg.as_deref(), Some("allAuthenticatedUsers" | "allUsers")) {
                let ev = blk.ev("special_group", None, ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("GCP-PUB-01", format!("access {{ {ev} }}"))
                        .line(blk.line_of("special_group")),
                );
            }
            let iam = blk
                .get("iam_member", ctx.tf, &mut ctx.eval)
                .and_then(|v| v.as_scalar_string());
            if iam.as_deref().is_some_and(is_public_gcp_member) {
                let ev = blk.ev("iam_member", None, ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("GCP-PUB-01", format!("access {{ {ev} }}"))
                        .line(blk.line_of("iam_member")),
                );
            }
        }
        return;
    }

    let role_entity = view.get("role_entity", ctx.tf, &mut ctx.eval);
    let public_entities: Vec<&str> = role_entity.as_ref().map_or_else(Vec::new, |v| {
        flatten_value(v)
            .into_iter()
            .filter_map(EvalValue::as_str_or_partial)
            .filter(|s| RE_ROLE_ENTITY_PUBLIC.is_match(s))
            .collect()
    });
    if !public_entities.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-PUB-01",
                format!("role_entity includes {}", public_entities.join(", ")),
            )
            .line(view.line_of("role_entity")),
        );
    }
    let predefined = view
        .get("predefined_acl", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string());
    if predefined
        .as_deref()
        .is_some_and(|p| RE_PUBLIC_PREFIX.is_match(p))
    {
        let ev = view.ev("predefined_acl", None, ctx.tf, &mut ctx.eval);
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-PUB-01", ev).line(view.line_of("predefined_acl")),
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "checks Cloud Run and Cloud Functions v1/v2 ingress and public invokers"
)]
fn check_serverless_ingress(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    let res_line = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .range
        .start;

    let (state, evidence, line, why_val) = match res_type {
        "google_cloudfunctions_function" => {
            if is_true(view.get("trigger_http", ctx.tf, &mut ctx.eval).as_ref()) != TriState::True {
                return;
            }
            let ing = view.get("ingress_settings", ctx.tf, &mut ctx.eval);
            let st = if view.has("ingress_settings") {
                is_one_of(ing.as_ref(), &["ALLOW_ALL"])
            } else {
                TriState::True
            };
            let ev = if view.has("ingress_settings") {
                view.ev("ingress_settings", ing.as_ref(), ctx.tf, &mut ctx.eval)
            } else {
                "HTTP function, ingress_settings absent (defaults to ALLOW_ALL)".to_owned()
            };
            (st, ev, view.line_of("ingress_settings"), ing)
        }
        "google_cloudfunctions2_function" => {
            let sc = view.block("service_config", ctx.tf, &mut ctx.eval);
            let ing = sc
                .as_ref()
                .and_then(|b| b.get("ingress_settings", ctx.tf, &mut ctx.eval));
            let st = match ing.as_ref() {
                None => TriState::True,
                Some(v) => is_one_of(Some(v), &["ALLOW_ALL"]),
            };
            let ev = match (&sc, &ing) {
                (Some(b), Some(v)) => {
                    format!(
                        "service_config {{ {} }}",
                        b.ev("ingress_settings", Some(v), ctx.tf, &mut ctx.eval)
                    )
                }
                _ => "service_config.ingress_settings absent (defaults to ALLOW_ALL)".to_owned(),
            };
            let ln = sc
                .as_ref()
                .map_or(res_line, |b| b.line_of("ingress_settings"));
            (
                st,
                ev,
                ln,
                view.get("ingress_settings", ctx.tf, &mut ctx.eval),
            )
        }
        _ => {
            let ing = view.get("ingress", ctx.tf, &mut ctx.eval);
            let st = if view.has("ingress") {
                is_one_of(ing.as_ref(), &["INGRESS_TRAFFIC_ALL"])
            } else {
                TriState::True
            };
            let ev = if view.has("ingress") {
                view.ev("ingress", ing.as_ref(), ctx.tf, &mut ctx.eval)
            } else {
                "ingress absent (defaults to INGRESS_TRAFFIC_ALL)".to_owned()
            };
            (st, ev, view.line_of("ingress"), ing)
        }
    };

    if state == TriState::False {
        return;
    }

    let iam_types: &[&str] = match res_type {
        "google_cloud_run_v2_service" => &[
            "google_cloud_run_v2_service_iam_member",
            "google_cloud_run_v2_service_iam_binding",
        ],
        "google_cloudfunctions2_function" => &[
            "google_cloudfunctions2_function_iam_member",
            "google_cloudfunctions2_function_iam_binding",
            "google_cloud_run_service_iam_member",
            "google_cloud_run_v2_service_iam_member",
        ],
        _ => &[
            "google_cloudfunctions_function_iam_member",
            "google_cloudfunctions_function_iam_binding",
        ],
    };
    let link_attr = if res_type == "google_cloud_run_v2_service" {
        "name"
    } else {
        "cloud_function"
    };
    let mut has_public_invoker = false;
    for &iam_ty in iam_types {
        let mut hits =
            find_linked(iam_ty, ri_idx, link_attr, &["name"], ctx.tf, &mut ctx.eval).hits;
        hits.extend(find_linked(iam_ty, ri_idx, "service", &["name"], ctx.tf, &mut ctx.eval).hits);
        for hit_idx in hits {
            let hv = ctx.tf.view_of(hit_idx);
            let mem = hv
                .get("member", ctx.tf, &mut ctx.eval)
                .or_else(|| hv.get("members", ctx.tf, &mut ctx.eval));
            if mem.as_ref().is_some_and(|v| {
                flatten_value(v)
                    .iter()
                    .any(|m| m.as_str_or_partial().is_some_and(is_public_gcp_member))
            }) {
                has_public_invoker = true;
                break;
            }
        }
        if has_public_invoker {
            break;
        }
    }

    let mut draft = FindingDraft::new(
        "GCP-PUB-02",
        format!(
            "{evidence}{}",
            if has_public_invoker {
                "; a public invoker is granted in the folder"
            } else {
                ""
            }
        ),
    )
    .line(line)
    .severity(if has_public_invoker {
        Severity::High
    } else {
        Severity::Medium
    })
    .verify("Public website or API that authenticates its users itself? Then status by-design.");

    if !has_public_invoker {
        draft = draft.severity_note(
            "ingress open to all traffic without a public invoker in the folder: medium (callers still need IAM)",
        );
    }

    ctx.out.tri(
        ctx.tf,
        ri_idx,
        state,
        draft,
        unresolved_reason(why_val.as_ref()),
    );
}

fn check_gcs_bucket(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let mut org_enforced = false;
    for org_ty in [
        "google_org_policy_policy",
        "google_project_organization_policy",
        "google_folder_organization_policy",
        "google_organization_policy",
    ] {
        let ids: Vec<usize> = ctx.tf.instances_of(org_ty).to_vec();
        for id in ids {
            let ov = ctx.tf.view_of(id);
            let v = ov
                .get("name", ctx.tf, &mut ctx.eval)
                .or_else(|| ov.get("constraint", ctx.tf, &mut ctx.eval));
            if v.as_ref()
                .and_then(EvalValue::as_str_or_partial)
                .is_some_and(|s| RE_STORAGE_PAP.is_match(s))
            {
                org_enforced = true;
                break;
            }
        }
        if org_enforced {
            break;
        }
    }

    let mut gcs1 = Vec::new();
    let pap = view.get("public_access_prevention", ctx.tf, &mut ctx.eval);
    if !org_enforced && is_one_of(pap.as_ref(), &["enforced"]) != TriState::True {
        gcs1.push(if view.has("public_access_prevention") {
            view.ev(
                "public_access_prevention",
                pap.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "public_access_prevention absent (inherited)".to_owned()
        });
    }
    let ubla = view.get("uniform_bucket_level_access", ctx.tf, &mut ctx.eval);
    if is_not_true(ubla.as_ref()) == TriState::True {
        gcs1.push(if view.has("uniform_bucket_level_access") {
            view.ev(
                "uniform_bucket_level_access",
                ubla.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "uniform_bucket_level_access absent (false)".to_owned()
        });
    }
    if !gcs1.is_empty() {
        let line_attr = if view.has("public_access_prevention") {
            "public_access_prevention"
        } else {
            "uniform_bucket_level_access"
        };
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GCS-01", gcs1.join("; "))
                .line(view.line_of(line_attr))
                .verify("Meant to be public? Then GCP-PUB-01's by-design note applies."),
        );
    }

    let mut gcs2 = Vec::new();
    let has_ver = view
        .blocks("versioning", ctx.tf, &mut ctx.eval)
        .into_iter()
        .any(|b| is_true(b.get("enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True);
    if !has_ver {
        gcs2.push("versioning off");
    }
    if view.block("logging", ctx.tf, &mut ctx.eval).is_none() {
        gcs2.push("no access logging");
    }
    if !gcs2.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GCS-02", gcs2.join("; ")),
        );
    }
}

fn check_cloud_sql(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let ip_cfgs = view.path(&["settings", "ip_configuration"], ctx.tf, &mut ctx.eval);
    for cfg in &ip_cfgs {
        for net in cfg.blocks("authorized_networks", ctx.tf, &mut ctx.eval) {
            let val = net.get("value", ctx.tf, &mut ctx.eval);
            let ev = format!(
                "authorized_networks {{ {} }}",
                net.ev("value", val.as_ref(), ctx.tf, &mut ctx.eval)
            );
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                is_public_cidr(val.as_ref()),
                FindingDraft::new("GCP-SQL-01", ev).line(net.line_of("value")),
                unresolved_reason(val.as_ref()),
            );
        }
    }

    let first = ip_cfgs.first();
    let mut issues = Vec::new();
    let ipv4_open = first.is_none_or(|cfg| {
        if cfg.has("ipv4_enabled") {
            is_true(cfg.get("ipv4_enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
        } else {
            true
        }
    });
    if ipv4_open {
        let ev = match first {
            Some(cfg) if cfg.has("ipv4_enabled") => {
                cfg.ev("ipv4_enabled", None, ctx.tf, &mut ctx.eval)
            }
            _ => "ipv4_enabled absent (public IP on by default)".to_owned(),
        };
        issues.push(ev);
    }

    let ssl_mode = first
        .and_then(|cfg| cfg.get("ssl_mode", ctx.tf, &mut ctx.eval))
        .and_then(|v| v.as_scalar_string());
    let req_ssl = first.map_or(TriState::False, |cfg| {
        is_true(cfg.get("require_ssl", ctx.tf, &mut ctx.eval).as_ref())
    });
    if ssl_mode.as_deref() != Some("ENCRYPTED_ONLY")
        && ssl_mode.as_deref() != Some("TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
        && req_ssl != TriState::True
    {
        issues.push(match ssl_mode {
            Some(m) => format!("ssl_mode = {m}"),
            None => "no ssl_mode or require_ssl (TLS not enforced)".to_owned(),
        });
    }

    if !issues.is_empty() {
        let line = first.map_or(
            ctx.tf
                .resource_of(&ctx.tf.res_instances[ri_idx])
                .range
                .start,
            |b| b.line,
        );
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-SQL-02", issues.join("; "))
                .line(line)
                .verify("A public IP may be needed: say whether private IP is possible."),
        );
    }
}

fn check_redis(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let mut issues = Vec::new();
    let auth = view.get("auth_enabled", ctx.tf, &mut ctx.eval);
    if is_not_true(auth.as_ref()) == TriState::True {
        issues.push(if view.has("auth_enabled") {
            view.ev("auth_enabled", auth.as_ref(), ctx.tf, &mut ctx.eval)
        } else {
            "auth_enabled absent (false)".to_owned()
        });
    }
    let enc = view.get("transit_encryption_mode", ctx.tf, &mut ctx.eval);
    if is_one_of(enc.as_ref(), &["SERVER_AUTHENTICATION"]) != TriState::True {
        issues.push(if view.has("transit_encryption_mode") {
            view.ev(
                "transit_encryption_mode",
                enc.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "transit_encryption_mode absent (DISABLED)".to_owned()
        });
    }
    if !issues.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-REDIS-01", issues.join("; ")),
        );
    }
}

fn check_workload_identity_provider(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let Some(oidc) = view.block("oidc", ctx.tf, &mut ctx.eval) else {
        return;
    };
    let issuer = oidc
        .get("issuer_uri", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string());
    let cond = view.get("attribute_condition", ctx.tf, &mut ctx.eval);
    let Some(cond_val) = cond else {
        let issuer_disp = issuer.as_deref().unwrap_or("issuer unresolved");
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-IAM-04",
                format!("OIDC provider ({issuer_disp}) without attribute_condition"),
            ),
        );
        return;
    };
    let Some(cond_str) = cond_val.as_str_or_partial() else {
        let ev = view.ev(
            "attribute_condition",
            Some(&cond_val),
            ctx.tf,
            &mut ctx.eval,
        );
        let why = unresolved_reason(Some(&cond_val))
            .unwrap_or_else(|| "condition not resolvable".to_owned());
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-IAM-04", ev)
                .line(view.line_of("attribute_condition"))
                .unresolved(why),
        );
        return;
    };
    let issuer_s = issuer.as_deref().unwrap_or("");
    let pinned = if issuer_s.is_empty() || RE_KNOWN_OIDC_ISSUER.is_match(issuer_s) {
        RE_OIDC_KNOWN_COND.is_match(cond_str)
    } else {
        RE_OIDC_GENERIC_COND.is_match(cond_str)
    };
    if !pinned {
        let ev = view.ev(
            "attribute_condition",
            Some(&cond_val),
            ctx.tf,
            &mut ctx.eval,
        );
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-IAM-04",
                format!("{ev} doesn't pin the repository, organisation or project"),
            )
            .line(view.line_of("attribute_condition"))
            .verify(
                "Read the condition: does it restrict tokens to your own organisation or repositories?",
            ),
        );
    }
}

fn check_sa_key(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    if !view.has("public_key_data") {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-IAM-05",
                "user-managed service account key created in Terraform (the private key lands in state)",
            ),
        );
    }
}

fn meta_is_true(val: Option<&EvalValue>) -> bool {
    match val {
        Some(EvalValue::Bool(true)) => true,
        Some(EvalValue::String(s)) => RE_META_TRUE.is_match(s),
        _ => false,
    }
}

fn meta_is_false(val: Option<&EvalValue>) -> bool {
    match val {
        Some(EvalValue::Bool(false)) => true,
        Some(EvalValue::String(s)) => RE_META_FALSE.is_match(s),
        _ => false,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "checks GCE-01..04 on instance, template, and project metadata"
)]
fn check_gce(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    let metadata = view.get("metadata", ctx.tf, &mut ctx.eval);
    let meta_get = |key: &str| -> Option<&EvalValue> {
        metadata
            .as_ref()
            .and_then(EvalValue::as_map)
            .and_then(|m| m.get(key))
    };

    if res_type == "google_compute_project_metadata" {
        let mut issues = Vec::new();
        if meta_is_true(meta_get("serial-port-enable")) {
            issues.push("serial-port-enable = true");
        }
        if meta_is_false(meta_get("enable-oslogin")) {
            issues.push("enable-oslogin = false");
        }
        if !issues.is_empty() {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("GCP-GCE-03", issues.join("; ")).line(view.line_of("metadata")),
            );
        }
        return;
    }

    for sa in view.blocks("service_account", ctx.tf, &mut ctx.eval) {
        let email = sa.get("email", ctx.tf, &mut ctx.eval);
        let email_str = match &email {
            None => Some(""),
            Some(v) => v.as_str_or_partial(),
        };
        if let Some(es) = email_str
            && (es.is_empty() || es == "default" || RE_DEFAULT_COMPUTE_SA_CS.is_match(es))
        {
            let scopes = sa.get("scopes", ctx.tf, &mut ctx.eval);
            let full_scope = scopes.as_ref().is_some_and(|v| {
                flatten_value(v).iter().any(|s| {
                    s.as_str_or_partial()
                        .is_some_and(|st| st.contains("cloud-platform"))
                })
            });
            let email_ev = if email.is_none() {
                "email absent (default compute service account)".to_owned()
            } else {
                sa.ev("email", email.as_ref(), ctx.tf, &mut ctx.eval)
            };
            let scope_note = if full_scope {
                ", scopes include cloud-platform"
            } else {
                ""
            };
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-GCE-01",
                    format!("service_account {{ {email_ev}{scope_note} }}"),
                )
                .line(sa.line),
            );
        }
    }

    let ext_nics: Vec<BodyView<'_>> = view
        .blocks("network_interface", ctx.tf, &mut ctx.eval)
        .into_iter()
        .filter(|nic| {
            !nic.blocks("access_config", ctx.tf, &mut ctx.eval)
                .is_empty()
        })
        .collect();
    if let Some(first_nic) = ext_nics.first()
        && let Some(first_ac) = first_nic
            .blocks("access_config", ctx.tf, &mut ctx.eval)
            .first()
    {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-GCE-02",
                "network_interface has an access_config block (external IP)",
            )
            .line(first_ac.line)
            .verify("Deliberate public endpoint? Say so."),
        );
    }

    let proj_oslogin = ctx
        .tf
        .instances_of("google_compute_project_metadata")
        .to_vec()
        .into_iter()
        .any(|id| {
            let pm = ctx.tf.view_of(id).get("metadata", ctx.tf, &mut ctx.eval);
            meta_is_true(
                pm.as_ref()
                    .and_then(EvalValue::as_map)
                    .and_then(|m| m.get("enable-oslogin")),
            )
        });
    let mut gce3 = Vec::new();
    if meta_is_true(meta_get("serial-port-enable")) {
        gce3.push("serial-port-enable = true");
    }
    if meta_is_false(meta_get("enable-oslogin")) {
        gce3.push("enable-oslogin = false");
    }
    if !meta_is_true(meta_get("block-project-ssh-keys"))
        && !meta_is_true(meta_get("enable-oslogin"))
        && !proj_oslogin
        && !metadata.as_ref().is_some_and(EvalValue::is_unknown)
    {
        gce3.push("block-project-ssh-keys not true (and no OS Login)");
    }
    if !gce3.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GCE-03", gce3.join("; ")).line(view.line_of("metadata")),
        );
    }

    if res_type == "google_compute_instance" {
        let mut gce4 = Vec::new();
        let shielded = view.block("shielded_instance_config", ctx.tf, &mut ctx.eval);
        let secure_boot_on = shielded.as_ref().is_some_and(|b| {
            is_true(b.get("enable_secure_boot", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
        });
        if !secure_boot_on {
            gce4.push("secure boot off");
        }
        if is_true(view.get("can_ip_forward", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True {
            gce4.push("can_ip_forward = true");
        }
        if !gce4.is_empty() {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("GCP-GCE-04", gce4.join("; ")),
            );
        }
    }
}

fn check_gke_node_sa(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    node_cfg: Option<&BodyView<'_>>,
    label: &str,
) {
    let sa = node_cfg.and_then(|nc| nc.get("service_account", ctx.tf, &mut ctx.eval));
    let Some(nc) = node_cfg else {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-GCE-01",
                format!("{label}: no service_account (GKE nodes use the default compute service account)"),
            ),
        );
        return;
    };
    let Some(sa_val) = sa else {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "GCP-GCE-01",
                format!("{label}: no service_account (GKE nodes use the default compute service account)"),
            )
            .line(nc.line),
        );
        return;
    };
    if let Some(s) = sa_val.as_str_or_partial()
        && (s.is_empty() || s == "default" || RE_DEFAULT_COMPUTE_SA_CS.is_match(s))
    {
        let ev = nc.ev("service_account", Some(&sa_val), ctx.tf, &mut ctx.eval);
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GCE-01", format!("{label}: {ev}"))
                .line(nc.line_of("service_account")),
        );
    }
}

fn has_gke_metadata(
    node_cfg: Option<&BodyView<'_>>,
    model: &TfModel,
    eval: &mut EvalState,
) -> bool {
    let Some(nc) = node_cfg else {
        return false;
    };
    let Some(wmc) = nc.block("workload_metadata_config", model, eval) else {
        return false;
    };
    let mode = wmc
        .get("mode", model, eval)
        .or_else(|| wmc.get("node_metadata", model, eval))
        .and_then(|v| v.as_scalar_string());
    matches!(
        mode.as_deref(),
        Some("GKE_METADATA" | "GKE_METADATA_SERVER")
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "checks GKE-01..04 and GCE-01 on google_container_cluster"
)]
fn check_gke_cluster(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let priv_cfg = view.block("private_cluster_config", ctx.tf, &mut ctx.eval);
    let priv_ep = priv_cfg.as_ref().map_or(TriState::False, |b| {
        is_true(
            b.get("enable_private_endpoint", ctx.tf, &mut ctx.eval)
                .as_ref(),
        )
    });
    let man_cfgs = view.blocks("master_authorized_networks_config", ctx.tf, &mut ctx.eval);
    if priv_ep != TriState::True {
        if man_cfgs.is_empty() {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-GKE-01",
                    "no master_authorized_networks_config and the endpoint is public",
                ),
            );
        }
        for man in &man_cfgs {
            for cidr_blk in man.blocks("cidr_blocks", ctx.tf, &mut ctx.eval) {
                let cidr = cidr_blk.get("cidr_block", ctx.tf, &mut ctx.eval);
                let ev = format!(
                    "master_authorized_networks_config: {}",
                    cidr_blk.ev("cidr_block", cidr.as_ref(), ctx.tf, &mut ctx.eval)
                );
                ctx.out.tri(
                    ctx.tf,
                    ri_idx,
                    is_public_cidr(cidr.as_ref()),
                    FindingDraft::new("GCP-GKE-01", ev).line(cidr_blk.line_of("cidr_block")),
                    unresolved_reason(cidr.as_ref()),
                );
            }
        }
    }

    let mut gke2 = Vec::new();
    let abac = view.get("enable_legacy_abac", ctx.tf, &mut ctx.eval);
    if is_true(abac.as_ref()) == TriState::True {
        gke2.push(view.ev("enable_legacy_abac", abac.as_ref(), ctx.tf, &mut ctx.eval));
    }
    for ma in view.blocks("master_auth", ctx.tf, &mut ctx.eval) {
        let issues_cert = ma
            .blocks("client_certificate_config", ctx.tf, &mut ctx.eval)
            .into_iter()
            .any(|cc| {
                is_true(
                    cc.get("issue_client_certificate", ctx.tf, &mut ctx.eval)
                        .as_ref(),
                ) == TriState::True
            });
        if issues_cert {
            gke2.push("master_auth issues client certificates".to_owned());
        }
        if ma.has("username") || ma.has("password") {
            gke2.push("master_auth with a username/password".to_owned());
        }
    }
    let has_wi = !view
        .blocks("workload_identity_config", ctx.tf, &mut ctx.eval)
        .is_empty();
    let removed_default = is_true(
        view.get("remove_default_node_pool", ctx.tf, &mut ctx.eval)
            .as_ref(),
    ) == TriState::True;
    let autopilot =
        is_true(view.get("enable_autopilot", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True;
    let node_cfg = view.block("node_config", ctx.tf, &mut ctx.eval);
    if !has_wi
        && !autopilot
        && !removed_default
        && !has_gke_metadata(node_cfg.as_ref(), ctx.tf, &mut ctx.eval)
    {
        gke2.push("no workload_identity_config and the default pool's node_config lacks workload_metadata_config GKE_METADATA (pods can read the node's credentials)".to_owned());
    }
    if !gke2.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GKE-02", gke2.join("; ")),
        );
    }

    if !autopilot && !removed_default {
        check_gke_node_sa(
            ctx,
            ri_idx,
            node_cfg.as_ref(),
            "default node pool node_config",
        );
    }

    let priv_nodes_val = priv_cfg
        .as_ref()
        .and_then(|b| b.get("enable_private_nodes", ctx.tf, &mut ctx.eval));
    if priv_cfg.is_none() || is_true(priv_nodes_val.as_ref()) != TriState::True {
        let state = priv_cfg
            .as_ref()
            .map_or(TriState::True, |_| is_not_true(priv_nodes_val.as_ref()));
        let line = priv_cfg.as_ref().map_or(
            ctx.tf
                .resource_of(&ctx.tf.res_instances[ri_idx])
                .range
                .start,
            |b| b.line,
        );
        let ev = match &priv_cfg {
            Some(b) => format!(
                "private_cluster_config {{ {} }}",
                b.ev(
                    "enable_private_nodes",
                    priv_nodes_val.as_ref(),
                    ctx.tf,
                    &mut ctx.eval
                )
            ),
            None => "no private_cluster_config (nodes get public IPs)".to_owned(),
        };
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            state,
            FindingDraft::new("GCP-GKE-03", ev).line(line),
            unresolved_reason(priv_nodes_val.as_ref()),
        );
    }

    let mut gke4 = Vec::new();
    if view
        .block("release_channel", ctx.tf, &mut ctx.eval)
        .is_none()
    {
        gke4.push("no release_channel");
    }
    let np = view.block("network_policy", ctx.tf, &mut ctx.eval);
    let np_on = np.as_ref().is_some_and(|b| {
        is_true(b.get("enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
    });
    let dp_v2 = view
        .get("datapath_provider", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string())
        .as_deref()
        == Some("ADVANCED_DATAPATH");
    if !np_on && !dp_v2 && !autopilot {
        gke4.push("network policy / Dataplane V2 off");
    }
    if is_false(
        view.get("enable_shielded_nodes", ctx.tf, &mut ctx.eval)
            .as_ref(),
    ) == TriState::True
    {
        gke4.push("enable_shielded_nodes = false");
    }
    if view
        .get("logging_service", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string())
        .as_deref()
        == Some("none")
    {
        gke4.push("logging_service = none");
    }
    if view
        .get("monitoring_service", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string())
        .as_deref()
        == Some("none")
    {
        gke4.push("monitoring_service = none");
    }
    if is_true(
        view.get("enable_kubernetes_alpha", ctx.tf, &mut ctx.eval)
            .as_ref(),
    ) == TriState::True
    {
        gke4.push("enable_kubernetes_alpha = true");
    }
    if !gke4.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GKE-04", gke4.join("; ")),
        );
    }
}

fn check_gke_node_pool(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let node_cfg = view.block("node_config", ctx.tf, &mut ctx.eval);
    let cluster = view.get("cluster", ctx.tf, &mut ctx.eval);
    let resolved_clusters = cluster
        .as_ref()
        .and_then(EvalValue::as_ref_val)
        .map_or_else(Vec::new, |r| ctx.tf.resolve_ref(r));
    let cluster_has_wi = resolved_clusters.iter().any(|&cid| {
        !ctx.tf
            .view_of(cid)
            .blocks("workload_identity_config", ctx.tf, &mut ctx.eval)
            .is_empty()
    });
    let cluster_missing = resolved_clusters.is_empty();
    if !cluster_has_wi && !has_gke_metadata(node_cfg.as_ref(), ctx.tf, &mut ctx.eval) {
        let line = node_cfg.as_ref().map_or(
            ctx.tf
                .resource_of(&ctx.tf.res_instances[ri_idx])
                .range
                .start,
            |b| b.line,
        );
        let mut draft = FindingDraft::new(
            "GCP-GKE-02",
            format!(
                "node_config without workload_metadata_config {{ mode = \"GKE_METADATA\" }}{}",
                if cluster_missing {
                    ""
                } else {
                    " and the cluster has no workload_identity_config"
                }
            ),
        )
        .line(line);
        if cluster_missing {
            let label = cluster
                .as_ref()
                .and_then(EvalValue::as_unknown)
                .map_or("?", |u| u.text.as_str());
            draft = draft.unresolved(format!(
                "cluster {label} is not in the folder: Workload Identity may be on"
            ));
        }
        ctx.out.tf(ctx.tf, ri_idx, draft);
    }

    check_gke_node_sa(ctx, ri_idx, node_cfg.as_ref(), "node_config");

    if let Some(net_cfg) = view.block("network_config", ctx.tf, &mut ctx.eval)
        && is_false(
            net_cfg
                .get("enable_private_nodes", ctx.tf, &mut ctx.eval)
                .as_ref(),
        ) == TriState::True
    {
        let ev = net_cfg.ev("enable_private_nodes", None, ctx.tf, &mut ctx.eval);
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GKE-03", format!("network_config {{ {ev} }}"))
                .line(net_cfg.line_of("enable_private_nodes")),
        );
    }

    let mut gke4 = Vec::new();
    if let Some(mgmt) = view.block("management", ctx.tf, &mut ctx.eval) {
        if is_false(mgmt.get("auto_upgrade", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True {
            gke4.push("auto_upgrade = false");
        }
        if is_false(mgmt.get("auto_repair", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True {
            gke4.push("auto_repair = false");
        }
    }
    if let Some(ref nc) = node_cfg
        && let Some(sh) = nc.block("shielded_instance_config", ctx.tf, &mut ctx.eval)
        && is_false(sh.get("enable_secure_boot", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
    {
        gke4.push("secure boot off");
    }
    if !gke4.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("GCP-GKE-04", gke4.join("; ")),
        );
    }
}

fn check_audit_logs(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "google_project" {
        let mut has_all_services = false;
        for audit_ty in [
            "google_project_iam_audit_config",
            "google_organization_iam_audit_config",
            "google_folder_iam_audit_config",
        ] {
            let ids: Vec<usize> = ctx.tf.instances_of(audit_ty).to_vec();
            for id in ids {
                if ctx
                    .tf
                    .view_of(id)
                    .get("service", ctx.tf, &mut ctx.eval)
                    .and_then(|v| v.as_scalar_string())
                    .as_deref()
                    == Some("allServices")
                {
                    has_all_services = true;
                    break;
                }
            }
            if has_all_services {
                break;
            }
        }
        if !has_all_services {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-LOG-01",
                    "project created here with no audit config for allServices in the folder",
                ),
            );
        }
        return;
    }

    for cfg in view.blocks("audit_log_config", ctx.tf, &mut ctx.eval) {
        let exempt = cfg.get("exempted_members", ctx.tf, &mut ctx.eval);
        let users: Vec<&str> = exempt.as_ref().map_or_else(Vec::new, |v| {
            flatten_value(v)
                .into_iter()
                .filter_map(EvalValue::as_str_or_partial)
                .filter(|s| s.starts_with("user:"))
                .take(3)
                .collect()
        });
        if !users.is_empty() {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "GCP-LOG-01",
                    format!("exempted_members lists users: {}", users.join(", ")),
                )
                .line(cfg.line),
            );
        }
    }
}

fn check_kms_key(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let purpose = view
        .get("purpose", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string());
    if let Some(ref p) = purpose
        && p != "ENCRYPT_DECRYPT"
    {
        return;
    }
    let rot = view
        .get("rotation_period", ctx.tf, &mut ctx.eval)
        .and_then(|v| v.as_scalar_string());
    match rot {
        None => {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("GCP-KMS-01", "no rotation_period"),
            );
        }
        Some(s) => {
            if let Ok(secs) = s.trim_end_matches('s').parse::<f64>()
                && secs > 7_776_000.0
            {
                let ev = view.ev("rotation_period", None, ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("GCP-KMS-01", format!("{ev} (over 90 days)"))
                        .line(view.line_of("rotation_period")),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use serde_json::Value;

    use crate::inventory::scan_workspace;
    use crate::rules::gcp::run_gcp_rules;
    use crate::rules::{CheckFilter, RuleContext};

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[test]
    fn all_26_gcp_rules_match_golden_findings_and_negative_cases() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let filter = CheckFilter::from_patterns(&["GCP".to_owned()]).expect("filter");
        let mut ctx = RuleContext::new(&scan.tf, &scan.k8s, filter);
        run_gcp_rules(&mut ctx);

        let got_findings: Vec<Value> = ctx
            .out
            .into_sorted()
            .into_iter()
            .map(|f| f.to_json())
            .collect();

        let golden_raw =
            fs::read_to_string(golden_dir().join("check_all.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want_findings: Vec<Value> = golden["structuredContent"]["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .filter(|f| f["check"].as_str().is_some_and(|c| c.starts_with("GCP-")))
            .cloned()
            .collect();

        let distinct_checks: BTreeSet<&str> = got_findings
            .iter()
            .filter_map(|f| f["check"].as_str())
            .collect();
        assert_eq!(distinct_checks.len(), 26, "all 26 GCP checks must fire");
        assert_eq!(got_findings, want_findings);

        let want_set_aside: Vec<Value> = golden["structuredContent"]["set_aside"]
            .as_array()
            .expect("set_aside")
            .iter()
            .filter(|s| s["check"].as_str().is_some_and(|c| c.starts_with("GCP-")))
            .cloned()
            .collect();
        let got_set_aside: Vec<Value> = ctx
            .set_aside
            .iter()
            .map(|s| serde_json::to_value(s).expect("serialize"))
            .collect();
        assert_eq!(got_set_aside, want_set_aside);

        for safe_res in [
            "google_compute_firewall.iap_safe",
            "google_compute_firewall.disabled_fw",
            "google_compute_network.custom_safe",
            "google_iam_workload_identity_pool_provider.github_pinned",
            "google_kms_crypto_key.good_rotate",
        ] {
            assert!(
                !got_findings.iter().any(|f| f["resource"] == safe_res),
                "unexpected finding on safe GCP resource {safe_res}"
            );
        }
    }
}
