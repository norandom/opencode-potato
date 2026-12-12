//! Kubernetes manifest and Terraform `kubernetes_*` hardening checks (all 20 `K8S-*` rules).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::eval::{EvalValue, TriState};
use crate::k8s_parser::{K8sObject, YamlEntry, YamlMap, YamlSeq, YamlSeqItem, YamlValue};
use crate::rules::{
    ALL_CHECKS, CheckFilter, Finding, FindingDraft, RuleContext, Severity, check_meta,
    register_coverage,
};
use crate::tf_model::{BodyView, EvalState, TfModel};

const WORKLOAD_KINDS: &[&str] = &[
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
];

/// All Kubernetes kinds reported in `iac_check` coverage.
pub const COVERED_K8S_KINDS: &[&str] = &[
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
    "Service",
    "Ingress",
    "Role",
    "ClusterRole",
    "RoleBinding",
    "ClusterRoleBinding",
    "NetworkPolicy",
];

const TF_K8S_BASE_KINDS: &[(&str, &str)] = &[
    ("kubernetes_pod", "Pod"),
    ("kubernetes_deployment", "Deployment"),
    ("kubernetes_daemonset", "DaemonSet"),
    ("kubernetes_daemon_set", "DaemonSet"),
    ("kubernetes_stateful_set", "StatefulSet"),
    ("kubernetes_replication_controller", "ReplicationController"),
    ("kubernetes_job", "Job"),
    ("kubernetes_cron_job", "CronJob"),
    ("kubernetes_cluster_role", "ClusterRole"),
    ("kubernetes_role", "Role"),
    ("kubernetes_cluster_role_binding", "ClusterRoleBinding"),
    ("kubernetes_role_binding", "RoleBinding"),
    ("kubernetes_service", "Service"),
    ("kubernetes_ingress", "Ingress"),
    ("kubernetes_network_policy", "NetworkPolicy"),
];

const RUNTIME_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd/containerd.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/run/crio/crio.sock",
    "/var/run",
    "/run",
    "/var/run/containerd",
    "/run/containerd",
    "/var/run/crio",
    "/run/crio",
    "/var/run/docker",
    "/run/docker",
];

const SENSITIVE_HOST_PATHS: &[&str] = &[
    "/",
    "/etc",
    "/root",
    "/home",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/proc",
    "/sys",
];

const DANGEROUS_CAPS: &[&str] = &[
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "BPF",
    "PERFMON",
    "ALL",
    "CAP_SYS_ADMIN",
    "CAP_NET_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_SYS_MODULE",
];

static RE_NODE_AGENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(cni|calico|cilium|flannel|weave|csi|node-exporter|nvidia|gpu|falco|datadog|fluent|kube-proxy|nodelocaldns|ebs|efs|aws-node|bench|sysdig|crowdstrike|newrelic|dynatrace)")
        .expect("valid regex")
});
static RE_BROAD_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(system:authenticated|system:unauthenticated|system:serviceaccounts(:.*)?|system:anonymous)$")
        .expect("valid regex")
});
static RE_TILLER_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"helm/tiller|kubernetes-helm/tiller").expect("valid regex"));
static RE_DASHBOARD_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"kubernetesui/dashboard|kubernetes-dashboard").expect("regex"));
static RE_NGINX_SNIPPET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"nginx\.ingress\.kubernetes\.io/(configuration|server|auth)-snippet")
        .expect("valid regex")
});
static RE_TF_V_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"_v\d+$").expect("valid regex"));

/// Maps a Terraform `kubernetes_*` resource type to its Kubernetes `Kind`.
#[must_use]
pub fn tf_k8s_kind(res_type: &str) -> Option<&'static str> {
    let base = RE_TF_V_SUFFIX.replace(res_type, "");
    TF_K8S_BASE_KINDS
        .iter()
        .find(|&&(tf_ty, _)| tf_ty == base.as_ref())
        .map(|&(_, kind)| kind)
}

/// Returns whether a `K8S-*` check applies to a Kubernetes `Kind` (matching JS `Sj`).
#[must_use]
pub fn k8s_check_applies(kind: &str, check_id: &str) -> bool {
    let is_workload = WORKLOAD_KINDS.contains(&kind);
    if check_id.starts_with("K8S-POD-") || check_id == "K8S-NET-02" || check_id == "K8S-CTRL-01" {
        is_workload
    } else if check_id == "K8S-NET-01" {
        kind == "Service"
    } else if check_id == "K8S-ING-01" {
        kind == "Ingress"
    } else if check_id == "K8S-RBAC-01" {
        matches!(kind, "Role" | "ClusterRole")
    } else if check_id == "K8S-RBAC-02" {
        matches!(kind, "RoleBinding" | "ClusterRoleBinding")
    } else if check_id == "K8S-RBAC-03" {
        matches!(
            kind,
            "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding"
        )
    } else {
        false
    }
}

/// Registers coverage mappings for all Terraform `kubernetes_*` resource types.
pub fn register_tf_k8s_coverage(
    coverage: &mut BTreeMap<String, BTreeSet<&'static str>>,
    filter: &CheckFilter,
) {
    let k8s_checks: Vec<&'static str> = ALL_CHECKS
        .iter()
        .map(|c| c.id)
        .filter(|id| id.starts_with("K8S-"))
        .collect();
    for &(base, kind) in TF_K8S_BASE_KINDS {
        let applicable: Vec<&'static str> = k8s_checks
            .iter()
            .copied()
            .filter(|id| k8s_check_applies(kind, id))
            .collect();
        register_coverage(coverage, base, &applicable, filter);
        register_coverage(coverage, &format!("{base}_v1"), &applicable, filter);
    }
}

struct K8sSubject {
    kind: String,
    name: String,
    namespace: String,
    resource: String,
    file: String,
    line: usize,
    data: YamlMap,
    tf_ri_idx: Option<usize>,
}

/// Runs all enabled `K8S-*` checks across plain YAML objects and Terraform `kubernetes_*` resources.
pub fn run_k8s_rules(ctx: &mut RuleContext<'_>) {
    let any_k8s = ALL_CHECKS
        .iter()
        .any(|c| c.id.starts_with("K8S-") && ctx.out.filter().contains(c.id));
    if !any_k8s {
        return;
    }

    let mut subjects: Vec<K8sSubject> = ctx.k8s.objects.iter().map(from_yaml_object).collect();
    for &(base, _) in TF_K8S_BASE_KINDS {
        for ty in [base.to_owned(), format!("{base}_v1")] {
            let ids: Vec<usize> = ctx.tf.instances_of(&ty).to_vec();
            for ri_idx in ids {
                if let Some(sub) = from_tf_k8s(ctx.tf, &mut ctx.eval, ri_idx) {
                    subjects.push(sub);
                }
            }
        }
    }

    let netpol_namespaces: BTreeSet<String> = subjects
        .iter()
        .filter(|s| s.kind == "NetworkPolicy")
        .map(|s| s.namespace.clone())
        .collect();

    let mut roles_by_key: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, sub) in subjects.iter().enumerate() {
        if sub.kind == "ClusterRole" {
            roles_by_key.insert(format!("ClusterRole/{}", sub.name), idx);
        } else if sub.kind == "Role" {
            roles_by_key.insert(format!("Role/{}/{}", sub.namespace, sub.name), idx);
        }
    }

    for idx in 0..subjects.len() {
        let kind = subjects[idx].kind.as_str();
        if WORKLOAD_KINDS.contains(&kind) {
            check_workload(ctx, &subjects[idx], &netpol_namespaces);
        } else if kind == "Service" {
            check_service(ctx, &subjects[idx]);
        } else if kind == "Ingress" {
            check_ingress(ctx, &subjects[idx]);
        } else if kind == "Role" || kind == "ClusterRole" {
            check_role(ctx, &subjects[idx]);
        } else if kind == "RoleBinding" || kind == "ClusterRoleBinding" {
            check_role_binding(ctx, &subjects[idx], &subjects, &roles_by_key);
        }
    }
}

fn from_yaml_object(obj: &K8sObject) -> K8sSubject {
    K8sSubject {
        kind: obj.kind.clone(),
        name: obj.name.clone(),
        namespace: obj.namespace.clone(),
        resource: obj.id.clone(),
        file: obj.file.clone(),
        line: obj.range.start,
        data: obj.data.clone(),
        tf_ri_idx: None,
    }
}

fn tf_block_plural_name(block_type: &str) -> Option<&'static str> {
    match block_type {
        "container" => Some("containers"),
        "init_container" => Some("initContainers"),
        "ephemeral_container" => Some("ephemeralContainers"),
        "volume" => Some("volumes"),
        "port" => Some("ports"),
        "volume_mount" => Some("volumeMounts"),
        "env_from" => Some("envFrom"),
        "rule" => Some("rules"),
        "subject" => Some("subjects"),
        "toleration" => Some("tolerations"),
        "image_pull_secrets" => Some("imagePullSecrets"),
        "ingress" => Some("ingress"),
        "egress" => Some("egress"),
        "env" => Some("env"),
        _ => None,
    }
}

fn snake_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut cap_next = false;
    for ch in s.chars() {
        if ch == '_' {
            cap_next = true;
        } else if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn eval_to_yaml(val: &EvalValue, line: usize) -> YamlValue {
    match val {
        EvalValue::Null => YamlValue::Null,
        EvalValue::Bool(b) => YamlValue::Bool(*b),
        EvalValue::Number(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                #[expect(clippy::cast_possible_truncation, reason = "bounded integral float")]
                YamlValue::Int(*n as i64)
            } else {
                YamlValue::Float(*n)
            }
        }
        EvalValue::String(s) => YamlValue::String(s.clone()),
        EvalValue::List(items) => YamlValue::Seq(YamlSeq {
            line,
            items: items
                .iter()
                .map(|item| YamlSeqItem {
                    line,
                    value: eval_to_yaml(item, line),
                })
                .collect(),
        }),
        EvalValue::Map(map) => {
            let mut entries = IndexMap::new();
            for (k, v) in map {
                entries.insert(
                    k.clone(),
                    YamlEntry {
                        key_line: line,
                        value: eval_to_yaml(v, line),
                    },
                );
            }
            YamlValue::Map(YamlMap { line, entries })
        }
        EvalValue::Ref(r) => YamlValue::String(r.text()),
        EvalValue::Unknown(u) => YamlValue::Unknown { why: u.why.clone() },
    }
}

fn body_view_to_yaml_map(view: &BodyView<'_>, model: &TfModel, eval: &mut EvalState) -> YamlMap {
    let mut entries = IndexMap::new();
    for attr_name in view.attr_names() {
        let Some(val) = view.get(&attr_name, model, eval) else {
            continue;
        };
        let key_line = view.line_of(&attr_name);
        let camel = snake_to_camel(&attr_name);
        entries.insert(
            camel,
            YamlEntry {
                key_line,
                value: eval_to_yaml(&val, key_line),
            },
        );
    }
    for blk_type in view.block_types() {
        let maps: Vec<YamlMap> = view
            .blocks(&blk_type, model, eval)
            .into_iter()
            .map(|b| body_view_to_yaml_map(&b, model, eval))
            .collect();
        let key_line = maps.first().map_or(view.line, |m| m.line);
        if let Some(plural) = tf_block_plural_name(&blk_type) {
            let items = maps
                .into_iter()
                .map(|m| YamlSeqItem {
                    line: m.line,
                    value: YamlValue::Map(m),
                })
                .collect();
            entries.insert(
                plural.to_owned(),
                YamlEntry {
                    key_line,
                    value: YamlValue::Seq(YamlSeq {
                        line: key_line,
                        items,
                    }),
                },
            );
        } else if let Some(first) = maps.into_iter().next() {
            entries.insert(
                snake_to_camel(&blk_type),
                YamlEntry {
                    key_line,
                    value: YamlValue::Map(first),
                },
            );
        }
    }
    YamlMap {
        line: view.line,
        entries,
    }
}

fn from_tf_k8s(model: &TfModel, eval: &mut EvalState, ri_idx: usize) -> Option<K8sSubject> {
    let ri = &model.res_instances[ri_idx];
    let res = model.resource_of(ri);
    let kind = tf_k8s_kind(&res.res_type)?;
    let view = model.view_of(ri_idx);
    let data = body_view_to_yaml_map(&view, model, eval);
    let meta = data.get("metadata").and_then(YamlValue::as_map);
    let name = meta
        .and_then(|m| m.get("name"))
        .and_then(YamlValue::as_str)
        .unwrap_or(&res.name)
        .to_owned();
    let namespace = meta
        .and_then(|m| m.get("namespace"))
        .and_then(YamlValue::as_str)
        .unwrap_or("default")
        .to_owned();
    Some(K8sSubject {
        kind: kind.to_owned(),
        name,
        namespace,
        resource: res.addr.clone(),
        file: res.file.clone(),
        line: res.range.start,
        data,
        tf_ri_idx: Some(ri_idx),
    })
}

fn emit_k8s(ctx: &mut RuleContext<'_>, sub: &K8sSubject, mut draft: FindingDraft) {
    if let Some(ri_idx) = sub.tf_ri_idx {
        draft.evidence = format!(
            "{} {}/{}: {}",
            sub.kind, sub.namespace, sub.name, draft.evidence
        );
        ctx.out.tf(ctx.tf, ri_idx, draft);
        return;
    }
    let Some(meta) = check_meta(draft.check) else {
        return;
    };
    ctx.out.add(
        Finding {
            check: draft.check,
            file: sub.file.clone(),
            line: draft.line.unwrap_or(sub.line),
            resource: sub.resource.clone(),
            status: draft.status,
            evidence: draft.evidence,
            severity: draft.severity.unwrap_or(meta.severity),
            severity_override: draft.severity.is_some(),
            severity_note: draft.severity_note,
            verify: draft.verify,
            unresolved: draft.unresolved,
            module: None,
            title: meta.title,
            instances: Vec::new(),
            more_instances: 0,
        },
        None,
    );
}

fn yaml_is_true_tri(val: Option<&YamlValue>) -> TriState {
    match val {
        Some(YamlValue::Bool(true)) => TriState::True,
        Some(YamlValue::String(s)) if s == "true" => TriState::True,
        Some(YamlValue::Unknown { .. }) => TriState::Maybe,
        _ => TriState::False,
    }
}

fn yaml_str_list(val: Option<&YamlValue>) -> Vec<&str> {
    val.and_then(YamlValue::as_seq)
        .map_or_else(Vec::new, |seq| {
            seq.items
                .iter()
                .filter_map(|item| item.value.as_str())
                .collect()
        })
}

fn pod_spec_of(sub: &K8sSubject) -> Option<&YamlMap> {
    let spec = sub.data.get("spec").and_then(YamlValue::as_map)?;
    match sub.kind.as_str() {
        "Pod" => Some(spec),
        "CronJob" => spec
            .get("jobTemplate")
            .and_then(YamlValue::as_map)
            .and_then(|jt| jt.get("spec"))
            .and_then(YamlValue::as_map)
            .and_then(|s| s.get("template"))
            .and_then(YamlValue::as_map)
            .and_then(|t| t.get("spec"))
            .and_then(YamlValue::as_map),
        _ => spec
            .get("template")
            .and_then(YamlValue::as_map)
            .and_then(|t| t.get("spec"))
            .and_then(YamlValue::as_map),
    }
}

struct ContainerInfo<'a> {
    name: &'a str,
    map: &'a YamlMap,
    sc: Option<&'a YamlMap>,
}

fn containers_of(pod_spec: &YamlMap) -> Vec<ContainerInfo<'_>> {
    let mut out = Vec::new();
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(seq) = pod_spec.get(field).and_then(YamlValue::as_seq) {
            for item in &seq.items {
                if let Some(c) = item.value.as_map() {
                    let name = c.get("name").and_then(YamlValue::as_str).unwrap_or("?");
                    let sc = c.get("securityContext").and_then(YamlValue::as_map);
                    out.push(ContainerInfo { name, map: c, sc });
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NonRootState {
    Root,
    NonRoot,
    Unset,
}

fn check_non_root_ctx(sc: Option<&YamlMap>) -> NonRootState {
    let Some(m) = sc else {
        return NonRootState::Unset;
    };
    if matches!(m.get("runAsUser"), Some(YamlValue::Int(0)))
        || matches!(m.get("runAsUser"), Some(YamlValue::Float(f)) if *f == 0.0)
    {
        return NonRootState::Root;
    }
    if matches!(m.get("runAsNonRoot"), Some(YamlValue::Bool(true)))
        || matches!(m.get("runAsUser"), Some(YamlValue::Int(n)) if *n > 0)
        || matches!(m.get("runAsUser"), Some(YamlValue::Float(f)) if *f > 0.0)
    {
        return NonRootState::NonRoot;
    }
    NonRootState::Unset
}

#[expect(
    clippy::too_many_lines,
    reason = "checks K8S-POD-01..13, K8S-NET-02, and K8S-CTRL-01 on one workload"
)]
fn check_workload(
    ctx: &mut RuleContext<'_>,
    sub: &K8sSubject,
    netpol_namespaces: &BTreeSet<String>,
) {
    let Some(pod_spec) = pod_spec_of(sub) else {
        return;
    };
    let containers = containers_of(pod_spec);
    let pod_sc = pod_spec.get("securityContext").and_then(YamlValue::as_map);
    let agent_hint = if RE_NODE_AGENT.is_match(&sub.name) || sub.namespace == "kube-system" {
        " The name or namespace suggests one."
    } else {
        ""
    };
    let node_agent_verify = format!(
        "Known node agent (CNI, CSI driver, monitoring agent)?{agent_hint} Then keep it, lower the severity as the check says, and name the reason."
    );

    // K8S-POD-01: privileged container
    for c in &containers {
        let priv_state = yaml_is_true_tri(c.sc.and_then(|sc| sc.get("privileged")));
        if priv_state != TriState::False {
            let line =
                c.sc.map_or(c.map.line, |sc| sc.line_of(Some("privileged"), c.map.line));
            let mut draft = FindingDraft::new(
                "K8S-POD-01",
                format!("container {}: securityContext.privileged: true", c.name),
            )
            .line(line)
            .verify(node_agent_verify.clone());
            if priv_state == TriState::Maybe {
                draft = draft.unresolved(
                    "the value depends on a Terraform value the tool could not resolve",
                );
            }
            emit_k8s(ctx, sub, draft);
        }
    }

    // K8S-POD-02 & K8S-POD-04: hostPath mounts
    let mut host_paths: Vec<(Severity, String, usize)> = Vec::new();
    if let Some(vols) = pod_spec.get("volumes").and_then(YamlValue::as_seq) {
        for vol_item in &vols.items {
            let Some(vol) = vol_item.value.as_map() else {
                continue;
            };
            let Some(hp) = vol.get("hostPath").and_then(YamlValue::as_map) else {
                continue;
            };
            let vol_name = vol.get("name").and_then(YamlValue::as_str).unwrap_or("?");
            let line = hp.line_of(Some("path"), vol.line);
            let Some(raw_path) = hp.get("path").and_then(YamlValue::as_str) else {
                host_paths.push((
                    Severity::High,
                    format!("hostPath volume {vol_name} (path not resolvable)"),
                    line,
                ));
                continue;
            };
            let trimmed = raw_path.trim_end_matches('/');
            let norm = if trimmed.is_empty() { "/" } else { trimmed };
            if RUNTIME_SOCKETS.contains(&norm) {
                emit_k8s(
                    ctx,
                    sub,
                    FindingDraft::new(
                        "K8S-POD-02",
                        format!("hostPath volume {vol_name}: path {norm}"),
                    )
                    .line(line),
                );
                continue;
            }
            let mounts: Vec<&YamlMap> = containers
                .iter()
                .filter_map(|c| c.map.get("volumeMounts").and_then(YamlValue::as_seq))
                .flat_map(|seq| seq.items.iter().filter_map(|i| i.value.as_map()))
                .filter(|vm| vm.get("name").and_then(YamlValue::as_str) == Some(vol_name))
                .collect();
            let all_ro = !mounts.is_empty()
                && mounts
                    .iter()
                    .all(|vm| matches!(vm.get("readOnly"), Some(YamlValue::Bool(true))));
            let is_sensitive = SENSITIVE_HOST_PATHS
                .iter()
                .any(|&sp| norm == sp || (sp != "/" && norm.starts_with(&format!("{sp}/"))));
            let sev = if is_sensitive || !all_ro {
                Severity::High
            } else {
                Severity::Medium
            };
            let ro_note = if all_ro { " (read-only)" } else { "" };
            host_paths.push((
                sev,
                format!("hostPath volume {vol_name}: {norm}{ro_note}"),
                line,
            ));
        }
    }
    if !host_paths.is_empty() {
        let sev = if host_paths.iter().any(|(s, _, _)| *s == Severity::High) {
            Severity::High
        } else {
            Severity::Medium
        };
        let preview: Vec<&str> = host_paths
            .iter()
            .take(4)
            .map(|(_, t, _)| t.as_str())
            .collect();
        let mut draft = FindingDraft::new("K8S-POD-04", preview.join("; ")).line(host_paths[0].2);
        if sev == Severity::Medium {
            draft = draft
                .severity(Severity::Medium)
                .severity_note("read-only mounts of non-sensitive paths only");
        }
        emit_k8s(ctx, sub, draft);
    }

    // K8S-POD-03: hostNetwork / hostPID / hostIPC
    let host_ns_true: Vec<&str> = ["hostNetwork", "hostPID", "hostIPC"]
        .into_iter()
        .filter(|&k| yaml_is_true_tri(pod_spec.get(k)) == TriState::True)
        .collect();
    let host_ns_maybe: Vec<&str> = ["hostNetwork", "hostPID", "hostIPC"]
        .into_iter()
        .filter(|&k| yaml_is_true_tri(pod_spec.get(k)) == TriState::Maybe)
        .collect();
    if !host_ns_true.is_empty() {
        let ev: Vec<String> = host_ns_true.iter().map(|k| format!("{k}: true")).collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-POD-03", ev.join(", "))
                .line(pod_spec.line_of(Some(host_ns_true[0]), sub.line))
                .verify(node_agent_verify),
        );
    } else if !host_ns_maybe.is_empty() {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-03",
                format!("{} not resolvable", host_ns_maybe.join(", ")),
            )
            .line(pod_spec.line_of(Some(host_ns_maybe[0]), sub.line))
            .unresolved("value not resolvable"),
        );
    }

    // K8S-POD-05: dangerous capabilities added
    for c in &containers {
        let caps_map =
            c.sc.and_then(|sc| sc.get("capabilities"))
                .and_then(YamlValue::as_map);
        let added: Vec<&str> = yaml_str_list(caps_map.and_then(|m| m.get("add")))
            .into_iter()
            .filter(|cap| DANGEROUS_CAPS.contains(&cap.to_uppercase().as_str()))
            .collect();
        if !added.is_empty() {
            let line = caps_map.map_or(c.map.line, |m| m.line_of(Some("add"), c.map.line));
            emit_k8s(
                ctx,
                sub,
                FindingDraft::new(
                    "K8S-POD-05",
                    format!(
                        "container {}: capabilities.add {}",
                        c.name,
                        added.join(", ")
                    ),
                )
                .line(line),
            );
        }
    }

    // K8S-POD-06: allowPrivilegeEscalation not false
    let ape_bad: Vec<&ContainerInfo<'_>> = containers
        .iter()
        .filter(|c| {
            let v = c.sc.and_then(|sc| sc.get("allowPrivilegeEscalation"));
            !matches!(v, Some(YamlValue::Bool(false) | YamlValue::Unknown { .. }))
        })
        .collect();
    let ape_maybe: Vec<&ContainerInfo<'_>> = containers
        .iter()
        .filter(|c| {
            matches!(
                c.sc.and_then(|sc| sc.get("allowPrivilegeEscalation")),
                Some(YamlValue::Unknown { .. })
            )
        })
        .collect();
    if !ape_bad.is_empty() {
        let first = ape_bad[0];
        let line = first
            .sc
            .unwrap_or(first.map)
            .line_of(Some("allowPrivilegeEscalation"), first.map.line);
        let names: Vec<&str> = ape_bad.iter().map(|c| c.name).collect();
        let any_true = ape_bad.iter().any(|c| {
            matches!(
                c.sc.and_then(|sc| sc.get("allowPrivilegeEscalation")),
                Some(YamlValue::Bool(true))
            )
        });
        let plural = if ape_bad.len() > 1 { "s" } else { "" };
        let detail = if any_true { "true" } else { "not set to false" };
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-06",
                format!(
                    "container{plural} {}: allowPrivilegeEscalation {detail}",
                    names.join(", ")
                ),
            )
            .line(line),
        );
    } else if !ape_maybe.is_empty() {
        let names: Vec<&str> = ape_maybe.iter().map(|c| c.name).collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-06",
                format!(
                    "allowPrivilegeEscalation not resolvable for {}",
                    names.join(", ")
                ),
            )
            .unresolved("value not resolvable"),
        );
    }

    // K8S-POD-07: may run as root
    let pod_nr = check_non_root_ctx(pod_sc);
    let root_containers: Vec<&ContainerInfo<'_>> = containers
        .iter()
        .filter(|c| match check_non_root_ctx(c.sc) {
            NonRootState::Root => true,
            NonRootState::NonRoot => false,
            NonRootState::Unset => pod_nr != NonRootState::NonRoot,
        })
        .collect();
    if !root_containers.is_empty() {
        let first = root_containers[0];
        let line = first.sc.unwrap_or(first.map).line;
        let names: Vec<&str> = root_containers.iter().map(|c| c.name).collect();
        let plural = if root_containers.len() > 1 { "s" } else { "" };
        let explicit_zero = pod_nr == NonRootState::Root
            || root_containers
                .iter()
                .any(|c| check_non_root_ctx(c.sc) == NonRootState::Root);
        let zero_note = if explicit_zero { " (runAsUser: 0)" } else { "" };
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-07",
                format!(
                    "container{plural} {}: no runAsNonRoot: true or non-zero runAsUser{zero_note}",
                    names.join(", ")
                ),
            )
            .line(line),
        );
    }

    // K8S-POD-08: hostPort used
    for c in &containers {
        let host_ports: Vec<&YamlMap> =
            c.map
                .get("ports")
                .and_then(YamlValue::as_seq)
                .map_or_else(Vec::new, |seq| {
                    seq.items
                        .iter()
                        .filter_map(|i| i.value.as_map())
                        .filter(|p| match p.get("hostPort") {
                            None | Some(YamlValue::Null | YamlValue::Int(0)) => false,
                            Some(YamlValue::Float(f)) if *f == 0.0 => false,
                            Some(_) => true,
                        })
                        .collect()
                });
        if !host_ports.is_empty() {
            let vals: Vec<String> = host_ports
                .iter()
                .filter_map(|p| p.get("hostPort").map(YamlValue::to_display_string))
                .collect();
            emit_k8s(
                ctx,
                sub,
                FindingDraft::new(
                    "K8S-POD-08",
                    format!("container {}: hostPort {}", c.name, vals.join(", ")),
                )
                .line(host_ports[0].line_of(Some("hostPort"), c.map.line)),
            );
        }
    }

    // K8S-POD-09: container hardening missing
    let pod_seccomp = pod_sc
        .and_then(|sc| sc.get("seccompProfile"))
        .and_then(YamlValue::as_map)
        .and_then(|sp| sp.get("type"))
        .and_then(YamlValue::as_str);
    let mut pod9 = Vec::new();
    for c in &containers {
        let mut missing = Vec::new();
        let Some(sc) = c.sc else {
            pod9.push(format!("{} (no securityContext)", c.name));
            continue;
        };
        if !matches!(
            sc.get("readOnlyRootFilesystem"),
            Some(YamlValue::Bool(true))
        ) {
            missing.push("readOnlyRootFilesystem");
        }
        let seccomp = sc
            .get("seccompProfile")
            .and_then(YamlValue::as_map)
            .and_then(|sp| sp.get("type"))
            .and_then(YamlValue::as_str)
            .or(pod_seccomp);
        if !matches!(seccomp, Some("RuntimeDefault" | "Localhost")) {
            missing.push("seccompProfile");
        }
        let drops_all = yaml_str_list(
            sc.get("capabilities")
                .and_then(YamlValue::as_map)
                .and_then(|cap| cap.get("drop")),
        )
        .into_iter()
        .any(|d| d.eq_ignore_ascii_case("ALL"));
        if !drops_all {
            missing.push("drop ALL");
        }
        if !missing.is_empty() {
            pod9.push(format!("{} ({})", c.name, missing.join(", ")));
        }
    }
    if !pod9.is_empty() {
        let preview: Vec<&str> = pod9.iter().take(4).map(String::as_str).collect();
        let more = if pod9.len() > 4 { "; \u{2026}" } else { "" };
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-09",
                format!("missing: {}{more}", preview.join("; ")),
            )
            .line(pod_spec.line_of(Some("containers"), sub.line)),
        );
    }

    // K8S-POD-10: no resource requests or limits
    let mut pod10 = Vec::new();
    for c in &containers {
        let res_map = c.map.get("resources").and_then(YamlValue::as_map);
        let limits = res_map
            .and_then(|r| r.get("limits"))
            .and_then(YamlValue::as_map);
        let requests = res_map
            .and_then(|r| r.get("requests"))
            .and_then(YamlValue::as_map);
        let mut missing = Vec::new();
        if limits.and_then(|l| l.get("memory")).is_none() {
            missing.push(if requests.and_then(|r| r.get("memory")).is_some() {
                "memory limit"
            } else {
                "memory"
            });
        }
        if limits.and_then(|l| l.get("cpu")).is_none()
            && requests.and_then(|r| r.get("cpu")).is_none()
        {
            missing.push("cpu");
        }
        if !missing.is_empty() {
            pod10.push(format!("{} ({})", c.name, missing.join(", ")));
        }
    }
    if !pod10.is_empty() {
        let preview: Vec<&str> = pod10.iter().take(4).map(String::as_str).collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-10",
                format!("no requests or limits: {}", preview.join("; ")),
            )
            .line(pod_spec.line_of(Some("containers"), sub.line)),
        );
    }

    // K8S-POD-11: automountServiceAccountToken not false
    let sa = pod_spec
        .get("serviceAccountName")
        .or_else(|| pod_spec.get("serviceAccount"));
    if !matches!(
        pod_spec.get("automountServiceAccountToken"),
        Some(YamlValue::Bool(false))
    ) {
        let sa_note = match sa {
            None => ", default service account".to_owned(),
            Some(YamlValue::String(s)) if s == "default" => ", default service account".to_owned(),
            Some(other) => format!(" (service account {})", other.to_display_string()),
        };
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-11",
                format!("automountServiceAccountToken not false{sa_note}"),
            )
            .verify("Does the pod call the Kubernetes API? If so, the token is needed."),
        );
    }

    // K8S-POD-12: image not pinned
    let unpinned: Vec<&ContainerInfo<'_>> = containers
        .iter()
        .filter(|c| {
            let Some(img) = c.map.get("image").and_then(YamlValue::as_str) else {
                return false;
            };
            if img.contains("@sha256:") {
                return false;
            }
            let tail = img.rsplit('/').next().unwrap_or(img);
            !tail.contains(':') || tail.ends_with(":latest")
        })
        .collect();
    if !unpinned.is_empty() {
        let preview: Vec<String> = unpinned
            .iter()
            .take(4)
            .map(|c| {
                format!(
                    "{}: {}",
                    c.name,
                    c.map.get("image").and_then(YamlValue::as_str).unwrap_or("")
                )
            })
            .collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-POD-12", preview.join("; "))
                .line(unpinned[0].map.line_of(Some("image"), sub.line)),
        );
    }

    // K8S-POD-13: secrets as environment variables
    let secret_env: Vec<&ContainerInfo<'_>> = containers
        .iter()
        .filter(|c| {
            let from_env = c
                .map
                .get("env")
                .and_then(YamlValue::as_seq)
                .is_some_and(|seq| {
                    seq.items.iter().any(|i| {
                        i.value
                            .as_map()
                            .and_then(|e| e.get("valueFrom"))
                            .and_then(YamlValue::as_map)
                            .and_then(|vf| vf.get("secretKeyRef"))
                            .and_then(YamlValue::as_map)
                            .is_some()
                    })
                });
            let from_env_from = c
                .map
                .get("envFrom")
                .and_then(YamlValue::as_seq)
                .is_some_and(|seq| {
                    seq.items.iter().any(|i| {
                        i.value
                            .as_map()
                            .and_then(|ef| ef.get("secretRef"))
                            .and_then(YamlValue::as_map)
                            .is_some()
                    })
                });
            from_env || from_env_from
        })
        .collect();
    if !secret_env.is_empty() {
        let names: Vec<&str> = secret_env.iter().map(|c| c.name).collect();
        let line = secret_env[0].map.line_of(
            Some("env"),
            secret_env[0].map.line_of(Some("envFrom"), sub.line),
        );
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-POD-13",
                format!("secrets as environment variables in {}", names.join(", ")),
            )
            .line(line),
        );
    }

    // K8S-NET-02: no NetworkPolicy for namespace
    if !netpol_namespaces.contains(&sub.namespace) {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-NET-02",
                format!(
                    "no NetworkPolicy for namespace {} in the reviewed files",
                    sub.namespace
                ),
            ),
        );
    }

    // K8S-CTRL-01: Tiller or Kubernetes dashboard
    let images: Vec<&str> = containers
        .iter()
        .filter_map(|c| c.map.get("image").and_then(YamlValue::as_str))
        .collect();
    if sub.name.contains("tiller") || images.iter().any(|i| RE_TILLER_IMAGE.is_match(i)) {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-CTRL-01", "Helm v2 Tiller deployed"),
        );
    } else if sub.name.contains("kubernetes-dashboard")
        || images.iter().any(|i| RE_DASHBOARD_IMAGE.is_match(i))
    {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-CTRL-01", "Kubernetes dashboard deployed"),
        );
    }
}

fn check_service(ctx: &mut RuleContext<'_>, sub: &K8sSubject) {
    const VERIFY: &str =
        "The public entry point (ingress controller, public web front end)? Then say so.";
    let spec = sub.data.get("spec").and_then(YamlValue::as_map);
    let svc_type = spec.and_then(|s| s.get("type"));
    let annotations = sub
        .data
        .get("metadata")
        .and_then(YamlValue::as_map)
        .and_then(|m| m.get("annotations"))
        .and_then(YamlValue::as_map);

    let is_internal = annotations.is_some_and(|ann| {
        ann.entries.iter().any(|(k, entry)| {
            let v = entry.value.to_display_string();
            (k.ends_with("load-balancer-type") && v.to_ascii_lowercase().contains("internal"))
                || (k.ends_with("aws-load-balancer-internal") && v != "false")
                || (k.ends_with("aws-load-balancer-scheme") && v.contains("internal"))
                || k.ends_with("azure-load-balancer-internal")
                || k.ends_with("cloud.google.com/load-balancer-type")
        })
    });

    let has_source_ranges = spec
        .and_then(|s| s.get("loadBalancerSourceRanges"))
        .and_then(YamlValue::as_seq)
        .is_some_and(|seq| !seq.items.is_empty());

    let line = spec.map_or(sub.line, |s| s.line_of(Some("type"), sub.line));
    match svc_type {
        Some(YamlValue::String(s)) if s == "LoadBalancer" && !has_source_ranges && !is_internal => {
            emit_k8s(
                ctx,
                sub,
                FindingDraft::new(
                    "K8S-NET-01",
                    "type: LoadBalancer without loadBalancerSourceRanges or an internal load-balancer annotation",
                )
                .line(line)
                .verify(VERIFY),
            );
        }
        Some(YamlValue::String(s)) if s == "NodePort" => {
            emit_k8s(
                ctx,
                sub,
                FindingDraft::new("K8S-NET-01", "type: NodePort")
                    .line(line)
                    .verify(VERIFY),
            );
        }
        Some(YamlValue::Unknown { why }) => {
            emit_k8s(
                ctx,
                sub,
                FindingDraft::new("K8S-NET-01", "Service type not resolvable")
                    .unresolved(why.clone()),
            );
        }
        _ => {}
    }
}

fn check_ingress(ctx: &mut RuleContext<'_>, sub: &K8sSubject) {
    let Some(ann) = sub
        .data
        .get("metadata")
        .and_then(YamlValue::as_map)
        .and_then(|m| m.get("annotations"))
        .and_then(YamlValue::as_map)
    else {
        return;
    };
    let hits: Vec<&str> = ann
        .entries
        .keys()
        .map(String::as_str)
        .filter(|k| RE_NGINX_SNIPPET.is_match(k))
        .collect();
    if !hits.is_empty() {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-ING-01", format!("annotations {}", hits.join(", ")))
                .line(ann.line_of(Some(hits[0]), sub.line)),
        );
    }
}

struct RbacRule<'a> {
    api_groups: Vec<&'a str>,
    resources: Vec<&'a str>,
    verbs: Vec<&'a str>,
    resource_names: Vec<&'a str>,
    line: usize,
}

fn extract_rbac_rules(sub: &K8sSubject) -> Vec<RbacRule<'_>> {
    sub.data
        .get("rules")
        .and_then(YamlValue::as_seq)
        .map_or_else(Vec::new, |seq| {
            seq.items
                .iter()
                .filter_map(|item| item.value.as_map())
                .map(|m| RbacRule {
                    api_groups: yaml_str_list(m.get("apiGroups")),
                    resources: yaml_str_list(m.get("resources")),
                    verbs: yaml_str_list(m.get("verbs")),
                    resource_names: yaml_str_list(m.get("resourceNames")),
                    line: m.line,
                })
                .collect()
        })
}

fn escalation_findings(rules: &[RbacRule<'_>]) -> Vec<(String, usize)> {
    let mut raw: Vec<(String, usize)> = Vec::new();
    for rule in rules {
        let has_res = |r: &str| rule.resources.contains(&"*") || rule.resources.contains(&r);
        let has_verb =
            |vs: &[&str]| rule.verbs.contains(&"*") || vs.iter().any(|v| rule.verbs.contains(v));
        if has_res("secrets")
            && has_verb(&["get", "list", "watch"])
            && rule.resource_names.is_empty()
        {
            raw.push((
                format!("{} on secrets without resourceNames", rule.verbs.join(",")),
                rule.line,
            ));
        }
        for subres in ["pods/exec", "pods/attach", "nodes/proxy"] {
            if has_res(subres) && has_verb(&["create", "get"]) {
                raw.push((format!("create on {subres}"), rule.line));
            }
        }
        if rule.verbs.contains(&"impersonate")
            || (rule.verbs.contains(&"*")
                && ["users", "groups", "serviceaccounts"]
                    .into_iter()
                    .any(has_res))
        {
            raw.push(("impersonate".to_owned(), rule.line));
        }
        if (has_res("roles") || has_res("clusterroles"))
            && (rule.verbs.contains(&"escalate")
                || rule.verbs.contains(&"bind")
                || rule.verbs.contains(&"*"))
        {
            raw.push(("escalate/bind on roles".to_owned(), rule.line));
        }
        if (has_res("validatingwebhookconfigurations") || has_res("mutatingwebhookconfigurations"))
            && has_verb(&["update", "patch"])
        {
            raw.push(("update/patch on admission webhooks".to_owned(), rule.line));
        }
        if has_res("certificatesigningrequests/approval")
            || (has_res("signers") && rule.verbs.contains(&"approve"))
        {
            raw.push(("approve certificate signing requests".to_owned(), rule.line));
        }
        if has_res("services/status") && has_verb(&["update", "patch"]) {
            raw.push(("update/patch on services/status".to_owned(), rule.line));
        }
    }
    let mut seen = BTreeSet::new();
    raw.into_iter()
        .filter(|(text, _)| seen.insert(text.clone()))
        .collect()
}

fn check_role(ctx: &mut RuleContext<'_>, sub: &K8sSubject) {
    let rules = extract_rbac_rules(sub);
    let wild: Vec<&RbacRule<'_>> = rules
        .iter()
        .filter(|r| {
            r.verbs.contains(&"*") || r.resources.contains(&"*") || r.api_groups.contains(&"*")
        })
        .collect();
    if let Some(first) = wild.first() {
        let extra = if wild.len() > 1 {
            format!(" (+{} more)", wild.len() - 1)
        } else {
            String::new()
        };
        let mut draft = FindingDraft::new(
            "K8S-RBAC-01",
            format!(
                "rule apiGroups [{}] resources [{}] verbs [{}]{extra}",
                first.api_groups.join(", "),
                first.resources.join(", "),
                first.verbs.join(", ")
            ),
        )
        .line(first.line);
        if sub.name == "cluster-admin" {
            draft = draft.verify(
                "Built-in style cluster-admin bound only to a break-glass group? See K8S-RBAC-02 for its bindings.",
            );
        }
        emit_k8s(ctx, sub, draft);
    }

    let esc = escalation_findings(&rules);
    if !esc.is_empty() {
        let preview: Vec<&str> = esc.iter().take(4).map(|(t, _)| t.as_str()).collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new("K8S-RBAC-03", preview.join("; ")).line(esc[0].1),
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates RBAC-02 and RBAC-03 bindings and subjects"
)]
fn check_role_binding(
    ctx: &mut RuleContext<'_>,
    sub: &K8sSubject,
    all_subjects: &[K8sSubject],
    roles_by_key: &BTreeMap<String, usize>,
) {
    let role_ref = sub.data.get("roleRef").and_then(YamlValue::as_map);
    let role_name = role_ref
        .and_then(|r| r.get("name"))
        .and_then(YamlValue::as_str)
        .unwrap_or("?");
    let role_kind = role_ref
        .and_then(|r| r.get("kind"))
        .and_then(YamlValue::as_str)
        .unwrap_or("ClusterRole");
    let lookup_key = if role_kind == "ClusterRole" {
        format!("ClusterRole/{role_name}")
    } else {
        format!("Role/{}/{role_name}", sub.namespace)
    };
    let target_role = roles_by_key.get(&lookup_key).map(|&idx| &all_subjects[idx]);

    let subjects: Vec<&YamlMap> = sub
        .data
        .get("subjects")
        .and_then(YamlValue::as_seq)
        .map_or_else(Vec::new, |seq| {
            seq.items.iter().filter_map(|i| i.value.as_map()).collect()
        });
    let subject_labels: Vec<String> = subjects
        .iter()
        .map(|s| {
            let k = s
                .get("kind")
                .map_or_else(|| "undefined".to_owned(), YamlValue::to_display_string);
            let n = s
                .get("name")
                .map_or_else(|| "undefined".to_owned(), YamlValue::to_display_string);
            match s.get("namespace") {
                Some(ns) if !matches!(ns, YamlValue::Null) => {
                    format!("{k} {}/{n}", ns.to_display_string())
                }
                _ => format!("{k} {n}"),
            }
        })
        .collect();
    let broad_subjects: Vec<&YamlMap> = subjects
        .iter()
        .copied()
        .filter(|s| {
            let k = s.get("kind").and_then(YamlValue::as_str).unwrap_or("");
            let n = s
                .get("name")
                .map_or_else(String::new, YamlValue::to_display_string);
            k == "ServiceAccount"
                || ((k == "Group" || k == "User") && RE_BROAD_SUBJECT.is_match(&n))
        })
        .collect();

    let target_rules = target_role.map_or_else(Vec::new, extract_rbac_rules);
    let is_wild_admin = target_rules.iter().any(|r| {
        r.verbs.contains(&"*")
            && r.resources.contains(&"*")
            && (r.api_groups.contains(&"*") || r.api_groups.is_empty())
    });

    if (role_name == "cluster-admin" || is_wild_admin) && !broad_subjects.is_empty() {
        let wild_note = if is_wild_admin && role_name != "cluster-admin" {
            " (\"*\" on \"*\")"
        } else {
            ""
        };
        let ns_note = if sub.kind == "RoleBinding" {
            " (in its namespace)"
        } else {
            ""
        };
        let bs_labels: Vec<String> = broad_subjects
            .iter()
            .map(|s| {
                let k = s
                    .get("kind")
                    .map_or_else(|| "undefined".to_owned(), YamlValue::to_display_string);
                let n = s
                    .get("name")
                    .map_or_else(|| "undefined".to_owned(), YamlValue::to_display_string);
                format!("{k} {n}")
            })
            .collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-RBAC-02",
                format!(
                    "binds {role_kind} {role_name}{wild_note} to {}{ns_note}",
                    bs_labels.join(", ")
                ),
            )
            .line(sub.data.line_of(Some("subjects"), sub.line)),
        );
    }

    let esc = escalation_findings(&target_rules);
    let preview_subjects: Vec<&str> = subject_labels.iter().take(3).map(String::as_str).collect();
    if !esc.is_empty() && !subjects.is_empty() {
        let preview_esc: Vec<&str> = esc.iter().take(3).map(|(t, _)| t.as_str()).collect();
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-RBAC-03",
                format!(
                    "grants {role_kind} {role_name} ({}) to {}",
                    preview_esc.join("; "),
                    preview_subjects.join(", ")
                ),
            )
            .line(sub.data.line_of(Some("roleRef"), sub.line)),
        );
    } else if target_role.is_none()
        && role_name != "cluster-admin"
        && matches!(role_name, "admin" | "edit")
        && !subjects.is_empty()
    {
        emit_k8s(
            ctx,
            sub,
            FindingDraft::new(
                "K8S-RBAC-03",
                format!(
                    "grants built-in ClusterRole {role_name} (reads secrets) to {}",
                    preview_subjects.join(", ")
                ),
            )
            .line(sub.data.line_of(Some("roleRef"), sub.line))
            .verify("Built-in role: confirm the subjects need it."),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use serde_json::Value;

    use crate::inventory::scan_workspace;
    use crate::rules::k8s::run_k8s_rules;
    use crate::rules::{CheckFilter, RuleContext};

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[test]
    fn all_20_k8s_rules_match_golden_findings_and_negative_cases() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let filter = CheckFilter::from_patterns(&["K8S".to_owned()]).expect("filter");
        let mut ctx = RuleContext::new(&scan.tf, &scan.k8s, filter);
        run_k8s_rules(&mut ctx);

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
            .filter(|f| f["check"].as_str().is_some_and(|c| c.starts_with("K8S-")))
            .cloned()
            .collect();

        let distinct_checks: BTreeSet<&str> = got_findings
            .iter()
            .filter_map(|f| f["check"].as_str())
            .collect();
        assert_eq!(distinct_checks.len(), 20, "all 20 K8S checks must fire");
        assert_eq!(got_findings, want_findings);

        // Negative cases: hardened YAML pod with merge keys + internal LB service emit zero findings
        for safe_res in ["Pod/isolated/merged-pod", "Service/prod/internal-lb-safe"] {
            assert!(
                !got_findings.iter().any(|f| f["resource"] == safe_res),
                "unexpected finding on safe K8S resource {safe_res}"
            );
        }
    }
}
