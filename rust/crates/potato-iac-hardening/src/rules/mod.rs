//! Hardening rule catalog, finding collector, and shared rule evaluation helpers.

pub mod aws;
pub mod aws_iam;
pub mod gcp;
pub mod k8s;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::eval::{
    EvalValue, TriState, eval_to_json, eval_tri, flatten_value, has_placeholder,
    replace_placeholders, unresolved_reason,
};
use crate::k8s_parser::K8sScanResult;
use crate::tf_model::{EvalState, TfModel};

const MAX_INSTANCES: usize = 4;

const PUBLIC_CIDRS: &[&str] = &["0.0.0.0/0", "::/0", "0.0.0.0/00", "::0/0"];
const ADMIN_PORTS: &[i64] = &[22, 3389];
const DATA_PORTS: &[i64] = &[
    3306, 5432, 1433, 1521, 6379, 11211, 9200, 9300, 5601, 27017, 2375, 2376, 2379, 2380, 10250, 21,
];

static RE_SLASH_ZERO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/0$").expect("valid regex"));
static RE_ONLY_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^__IAC_U\d+__$").expect("valid regex"));

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Low severity.
    Low = 1,
    /// Medium severity.
    Medium = 2,
    /// High severity.
    High = 3,
    /// Critical severity.
    Critical = 4,
}

impl Severity {
    /// Lowercase wire name matching `iac_check` output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Numeric severity rank (`critical = 4 .. low = 1`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

impl FromStr for Severity {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            _ => Err(()),
        }
    }
}

/// Resolution status of a candidate finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingStatus {
    /// Value was resolved and violates the check.
    Confirmed,
    /// Value could not be fully resolved or the resource may be disabled.
    Unresolved,
}

impl FindingStatus {
    /// Lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Static metadata for one hardening check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckMeta {
    /// Stable check ID (for example `"AWS-NET-01"`).
    pub id: &'static str,
    /// Default severity.
    pub severity: Severity,
    /// Short finding title.
    pub title: &'static str,
}

/// Complete catalog of all 74 implemented hardening checks in reference `implemented_checks` order.
pub const ALL_CHECKS: &[CheckMeta] = &[
    // AWS (28)
    CheckMeta {
        id: "AWS-NET-01",
        severity: Severity::Critical,
        title: "Administration ports open to the internet",
    },
    CheckMeta {
        id: "AWS-NET-02",
        severity: Severity::Critical,
        title: "All ports, or data-service ports, open to the internet",
    },
    CheckMeta {
        id: "AWS-NET-03",
        severity: Severity::Medium,
        title: "Network ACL allows administration or all ports from the internet",
    },
    CheckMeta {
        id: "AWS-NET-04",
        severity: Severity::Medium,
        title: "Public IP addresses assigned automatically",
    },
    CheckMeta {
        id: "AWS-NET-05",
        severity: Severity::Medium,
        title: "Default security group not locked down",
    },
    CheckMeta {
        id: "AWS-NET-06",
        severity: Severity::Medium,
        title: "VPC without flow logs",
    },
    CheckMeta {
        id: "AWS-S3-01",
        severity: Severity::Critical,
        title: "Bucket made public by ACL",
    },
    CheckMeta {
        id: "AWS-S3-02",
        severity: Severity::Medium,
        title: "Bucket without a public access block",
    },
    CheckMeta {
        id: "AWS-S3-03",
        severity: Severity::Low,
        title: "Bucket encryption, versioning or access logs not configured",
    },
    CheckMeta {
        id: "AWS-DB-01",
        severity: Severity::Critical,
        title: "Database or data service reachable from the internet",
    },
    CheckMeta {
        id: "AWS-ENC-01",
        severity: Severity::Medium,
        title: "Storage not encrypted at rest",
    },
    CheckMeta {
        id: "AWS-ENC-02",
        severity: Severity::Medium,
        title: "Traffic not encrypted in transit",
    },
    CheckMeta {
        id: "AWS-IAM-01",
        severity: Severity::Critical,
        title: "Administrator-equivalent permissions",
    },
    CheckMeta {
        id: "AWS-IAM-02",
        severity: Severity::High,
        title: "Wildcard action",
    },
    CheckMeta {
        id: "AWS-IAM-03",
        severity: Severity::High,
        title: "Privilege escalation or credential access without constraint",
    },
    CheckMeta {
        id: "AWS-IAM-04",
        severity: Severity::Medium,
        title: "Data or write access on every resource",
    },
    CheckMeta {
        id: "AWS-IAM-05",
        severity: Severity::Critical,
        title: "Role that anyone can assume",
    },
    CheckMeta {
        id: "AWS-RES-01",
        severity: Severity::Critical,
        title: "Resource policy open to everyone",
    },
    CheckMeta {
        id: "AWS-IAM-06",
        severity: Severity::Low,
        title: "Long-lived IAM users with direct permissions",
    },
    CheckMeta {
        id: "AWS-EC2-01",
        severity: Severity::High,
        title: "Instance metadata v1 allowed",
    },
    CheckMeta {
        id: "AWS-EC2-02",
        severity: Severity::High,
        title: "Privileged container",
    },
    CheckMeta {
        id: "AWS-EKS-01",
        severity: Severity::High,
        title: "EKS API endpoint open to the internet",
    },
    CheckMeta {
        id: "AWS-EKS-02",
        severity: Severity::Medium,
        title: "EKS secrets encryption or control-plane logging off",
    },
    CheckMeta {
        id: "AWS-LAMBDA-01",
        severity: Severity::High,
        title: "Function or API reachable without authentication",
    },
    CheckMeta {
        id: "AWS-ECR-01",
        severity: Severity::Low,
        title: "Image tags mutable or not scanned",
    },
    CheckMeta {
        id: "AWS-LOG-01",
        severity: Severity::Medium,
        title: "CloudTrail incomplete",
    },
    CheckMeta {
        id: "AWS-LOG-02",
        severity: Severity::Low,
        title: "Service access logs off",
    },
    CheckMeta {
        id: "AWS-KMS-01",
        severity: Severity::Low,
        title: "KMS key rotation off",
    },
    // GCP (26)
    CheckMeta {
        id: "GCP-NET-01",
        severity: Severity::Critical,
        title: "Administration ports open to the internet",
    },
    CheckMeta {
        id: "GCP-NET-02",
        severity: Severity::Critical,
        title: "All ports, or data-service ports, open to the internet",
    },
    CheckMeta {
        id: "GCP-NET-03",
        severity: Severity::Medium,
        title: "Default or legacy network used",
    },
    CheckMeta {
        id: "GCP-NET-04",
        severity: Severity::Low,
        title: "Subnet without flow logs",
    },
    CheckMeta {
        id: "GCP-PUB-01",
        severity: Severity::Critical,
        title: "Data or keys granted to a public principal",
    },
    CheckMeta {
        id: "GCP-PUB-02",
        severity: Severity::High,
        title: "Serverless endpoint invokable by anyone",
    },
    CheckMeta {
        id: "GCP-GCS-01",
        severity: Severity::Medium,
        title: "Bucket without public access prevention or uniform access",
    },
    CheckMeta {
        id: "GCP-GCS-02",
        severity: Severity::Low,
        title: "Bucket versioning or access logs off",
    },
    CheckMeta {
        id: "GCP-SQL-01",
        severity: Severity::Critical,
        title: "Cloud SQL open to the internet",
    },
    CheckMeta {
        id: "GCP-SQL-02",
        severity: Severity::Medium,
        title: "Cloud SQL with a public IP or without TLS enforcement",
    },
    CheckMeta {
        id: "GCP-REDIS-01",
        severity: Severity::Medium,
        title: "Memorystore without AUTH or in-transit encryption",
    },
    CheckMeta {
        id: "GCP-IAM-01",
        severity: Severity::High,
        title: "Basic roles granted",
    },
    CheckMeta {
        id: "GCP-IAM-02",
        severity: Severity::High,
        title: "Service account impersonation granted broadly",
    },
    CheckMeta {
        id: "GCP-IAM-03",
        severity: Severity::High,
        title: "Service account holds an administrator role",
    },
    CheckMeta {
        id: "GCP-IAM-04",
        severity: Severity::Critical,
        title: "Workload identity federation without an attribute condition",
    },
    CheckMeta {
        id: "GCP-IAM-05",
        severity: Severity::Medium,
        title: "User-managed service account keys",
    },
    CheckMeta {
        id: "GCP-GCE-01",
        severity: Severity::High,
        title: "Default compute service account used",
    },
    CheckMeta {
        id: "GCP-GCE-02",
        severity: Severity::Medium,
        title: "VM with an external IP",
    },
    CheckMeta {
        id: "GCP-GCE-03",
        severity: Severity::Medium,
        title: "Instance access hardening off",
    },
    CheckMeta {
        id: "GCP-GCE-04",
        severity: Severity::Low,
        title: "Shielded VM or IP forwarding",
    },
    CheckMeta {
        id: "GCP-GKE-01",
        severity: Severity::High,
        title: "Control plane reachable from anywhere",
    },
    CheckMeta {
        id: "GCP-GKE-02",
        severity: Severity::High,
        title: "Legacy authentication or metadata exposure",
    },
    CheckMeta {
        id: "GCP-GKE-03",
        severity: Severity::Medium,
        title: "Nodes with public IPs",
    },
    CheckMeta {
        id: "GCP-GKE-04",
        severity: Severity::Low,
        title: "Cluster hygiene",
    },
    CheckMeta {
        id: "GCP-LOG-01",
        severity: Severity::Medium,
        title: "Data Access audit logs not configured",
    },
    CheckMeta {
        id: "GCP-KMS-01",
        severity: Severity::Low,
        title: "KMS key rotation or deletion protection",
    },
    // K8S (20)
    CheckMeta {
        id: "K8S-POD-01",
        severity: Severity::Critical,
        title: "Privileged container",
    },
    CheckMeta {
        id: "K8S-POD-02",
        severity: Severity::Critical,
        title: "Container runtime socket mounted",
    },
    CheckMeta {
        id: "K8S-POD-03",
        severity: Severity::High,
        title: "Host namespaces shared",
    },
    CheckMeta {
        id: "K8S-POD-04",
        severity: Severity::High,
        title: "Host filesystem mounted",
    },
    CheckMeta {
        id: "K8S-POD-05",
        severity: Severity::High,
        title: "Dangerous capabilities added",
    },
    CheckMeta {
        id: "K8S-POD-06",
        severity: Severity::Medium,
        title: "Privilege escalation not blocked",
    },
    CheckMeta {
        id: "K8S-POD-07",
        severity: Severity::Medium,
        title: "May run as root",
    },
    CheckMeta {
        id: "K8S-POD-08",
        severity: Severity::Medium,
        title: "hostPort used",
    },
    CheckMeta {
        id: "K8S-POD-09",
        severity: Severity::Low,
        title: "Container hardening missing",
    },
    CheckMeta {
        id: "K8S-POD-10",
        severity: Severity::Low,
        title: "No resource requests or limits",
    },
    CheckMeta {
        id: "K8S-POD-11",
        severity: Severity::Low,
        title: "Service account token mounted by default",
    },
    CheckMeta {
        id: "K8S-POD-12",
        severity: Severity::Low,
        title: "Image not pinned",
    },
    CheckMeta {
        id: "K8S-POD-13",
        severity: Severity::Low,
        title: "Secrets passed as environment variables",
    },
    CheckMeta {
        id: "K8S-NET-01",
        severity: Severity::Medium,
        title: "Service exposed outside the cluster without source restriction",
    },
    CheckMeta {
        id: "K8S-NET-02",
        severity: Severity::Low,
        title: "No NetworkPolicy",
    },
    CheckMeta {
        id: "K8S-ING-01",
        severity: Severity::Medium,
        title: "NGINX ingress snippet annotations",
    },
    CheckMeta {
        id: "K8S-RBAC-01",
        severity: Severity::High,
        title: "Wildcards in a Role or ClusterRole",
    },
    CheckMeta {
        id: "K8S-RBAC-02",
        severity: Severity::Critical,
        title: "Cluster-wide administrator granted broadly",
    },
    CheckMeta {
        id: "K8S-RBAC-03",
        severity: Severity::High,
        title: "Escalation-prone permissions",
    },
    CheckMeta {
        id: "K8S-CTRL-01",
        severity: Severity::Medium,
        title: "Legacy cluster components deployed",
    },
];

/// Looks up static metadata for `check_id`.
#[must_use]
pub fn check_meta(check_id: &str) -> Option<&'static CheckMeta> {
    ALL_CHECKS.iter().find(|meta| meta.id == check_id)
}

/// Filter selecting which check IDs are active during an `iac_check` run.
#[derive(Debug, Clone)]
pub struct CheckFilter {
    selected: BTreeSet<&'static str>,
}

impl CheckFilter {
    /// Selects all 74 implemented checks.
    #[must_use]
    pub fn all() -> Self {
        Self {
            selected: ALL_CHECKS.iter().map(|c| c.id).collect(),
        }
    }

    /// Builds a filter from check IDs or prefixes (e.g. `"AWS-IAM"`, `"K8S-POD-01"`).
    pub fn from_patterns(patterns: &[String]) -> Result<Self, String> {
        if patterns.is_empty() {
            return Ok(Self::all());
        }
        let cleaned: Vec<String> = patterns
            .iter()
            .map(|p| p.trim().to_uppercase())
            .filter(|p| !p.is_empty())
            .collect();
        let unknown: Vec<&str> = cleaned
            .iter()
            .filter(|pat| {
                !ALL_CHECKS
                    .iter()
                    .any(|c| c.id == pat.as_str() || c.id.starts_with(&format!("{pat}-")))
            })
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "Unknown check IDs or prefixes: {}. Use IDs such as AWS-NET-01, or prefixes such as AWS-IAM, GCP, K8S-POD.",
                unknown.join(", ")
            ));
        }
        let selected = ALL_CHECKS
            .iter()
            .filter(|c| {
                cleaned
                    .iter()
                    .any(|pat| c.id == pat.as_str() || c.id.starts_with(&format!("{pat}-")))
            })
            .map(|c| c.id)
            .collect();
        Ok(Self { selected })
    }

    /// Returns true if `check_id` is enabled.
    #[must_use]
    pub fn contains(&self, check_id: &str) -> bool {
        self.selected.contains(check_id)
    }

    /// Returns true if any check ID in `ids` is enabled.
    #[must_use]
    pub fn any(&self, ids: &[&str]) -> bool {
        ids.iter().any(|id| self.contains(id))
    }
}

/// Candidate finding emitted by a hardening rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Check identifier.
    pub check: &'static str,
    /// Relative source file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Resource address (Terraform address or `Kind/namespace/name`).
    pub resource: String,
    /// Resolution status.
    pub status: FindingStatus,
    /// Quoted evidence text.
    pub evidence: String,
    /// Effective severity.
    pub severity: Severity,
    /// True if severity was explicitly overridden by the rule (preserves JSON key position).
    pub severity_override: bool,
    /// Optional explanation for a severity adjustment.
    pub severity_note: Option<String>,
    /// Optional model verification guidance.
    pub verify: Option<String>,
    /// Optional reason why the finding is unresolved.
    pub unresolved: Option<String>,
    /// Optional module call chain string.
    pub module: Option<String>,
    /// Check title from [`ALL_CHECKS`].
    pub title: &'static str,
    /// Up to 4 expanded instance addresses.
    pub instances: Vec<String>,
    /// Count of additional instances omitted beyond 4.
    pub more_instances: usize,
}

impl Finding {
    /// Serializes this finding in the exact JSON key order used by the reference server.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("check".to_owned(), json!(self.check));
        map.insert("file".to_owned(), json!(self.file));
        map.insert("line".to_owned(), json!(self.line));
        map.insert("resource".to_owned(), json!(self.resource));
        map.insert("status".to_owned(), json!(self.status.as_str()));
        map.insert("evidence".to_owned(), json!(self.evidence));
        if self.severity_override {
            map.insert("severity".to_owned(), json!(self.severity.as_str()));
        }
        if let Some(ref note) = self.severity_note {
            map.insert("severity_note".to_owned(), json!(note));
        }
        if let Some(ref v) = self.verify {
            map.insert("verify".to_owned(), json!(v));
        }
        if let Some(ref u) = self.unresolved {
            map.insert("unresolved".to_owned(), json!(u));
        }
        if let Some(ref m) = self.module {
            map.insert("module".to_owned(), json!(m));
        }
        if !self.severity_override {
            map.insert("severity".to_owned(), json!(self.severity.as_str()));
        }
        map.insert("title".to_owned(), json!(self.title));
        if !self.instances.is_empty() {
            map.insert("instances".to_owned(), json!(self.instances));
        }
        if self.more_instances > 0 {
            map.insert("more_instances".to_owned(), json!(self.more_instances));
        }
        Value::Object(map)
    }
}

/// Draft arguments passed when recording a Terraform or Kubernetes finding.
#[derive(Debug, Clone)]
pub struct FindingDraft {
    /// Check identifier.
    pub check: &'static str,
    /// Optional explicit 1-based line (defaults to resource start line).
    pub line: Option<usize>,
    /// Evidence string.
    pub evidence: String,
    /// Status override (defaults to [`FindingStatus::Confirmed`]).
    pub status: FindingStatus,
    /// Optional severity override.
    pub severity: Option<Severity>,
    /// Optional severity adjustment note.
    pub severity_note: Option<String>,
    /// Optional verification hint.
    pub verify: Option<String>,
    /// Optional unresolved explanation.
    pub unresolved: Option<String>,
}

impl FindingDraft {
    /// Creates a confirmed finding draft with the check's default severity.
    #[must_use]
    pub fn new(check: &'static str, evidence: impl Into<String>) -> Self {
        Self {
            check,
            line: None,
            evidence: evidence.into(),
            status: FindingStatus::Confirmed,
            severity: None,
            severity_note: None,
            verify: None,
            unresolved: None,
        }
    }

    /// Sets the 1-based line number.
    #[must_use]
    pub const fn line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    /// Marks the finding unresolved with an explanation.
    #[must_use]
    pub fn unresolved(mut self, why: impl Into<String>) -> Self {
        self.status = FindingStatus::Unresolved;
        self.unresolved = Some(why.into());
        self
    }

    /// Sets the verification hint.
    #[must_use]
    pub fn verify(mut self, text: impl Into<String>) -> Self {
        self.verify = Some(text.into());
        self
    }

    /// Overrides the finding severity.
    #[must_use]
    pub const fn severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// Attaches a severity adjustment note.
    #[must_use]
    pub fn severity_note(mut self, note: impl Into<String>) -> Self {
        self.severity_note = Some(note.into());
        self
    }
}

/// Entry recorded in `set_aside` when a mechanical narrowing rule suppresses a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetAsideEntry {
    /// Check or check range label (for example `"AWS-IAM-01..04"`).
    pub check: String,
    /// Relative source file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Resource address.
    pub resource: String,
    /// Reason the statement or rule was set aside.
    pub reason: String,
}

/// Entry recorded in `unread_policies` when an IAM/resource policy could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnreadPolicyEntry {
    /// Relative source file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Resource address.
    pub resource: String,
    /// Full instance address.
    pub instance: String,
    /// Reason the policy could not be read.
    pub why: String,
}

/// Deduplicating, severity-upgrading finding collector (matching JS `eg`).
#[derive(Debug)]
pub struct FindingCollector {
    filter: CheckFilter,
    map: IndexMap<String, Finding>,
}

impl FindingCollector {
    /// Creates a new collector filtered by `filter`.
    #[must_use]
    pub fn new(filter: CheckFilter) -> Self {
        Self {
            filter,
            map: IndexMap::new(),
        }
    }

    /// Returns a reference to the active check filter.
    #[must_use]
    pub const fn filter(&self) -> &CheckFilter {
        &self.filter
    }

    /// Inserts or merges a finding directly.
    pub fn add(&mut self, mut finding: Finding, instance: Option<String>) {
        if !self.filter.contains(finding.check) {
            return;
        }
        let Some(meta) = check_meta(finding.check) else {
            return;
        };
        finding.evidence = replace_placeholders(&finding.evidence);
        if let Some(ref u) = finding.unresolved {
            finding.unresolved = Some(replace_placeholders(u));
        }
        finding.title = meta.title;

        let dedup_key = format!("{}|{}|{}", finding.check, finding.file, finding.resource);
        if let Some(existing) = self.map.get_mut(&dedup_key) {
            let upgrade = (existing.status == FindingStatus::Unresolved
                && finding.status == FindingStatus::Confirmed)
                || finding.severity.rank() > existing.severity.rank();
            let mut instances = std::mem::take(&mut existing.instances);
            let mut more = existing.more_instances;
            if let Some(inst) = instance
                && !instances.contains(&inst)
            {
                if instances.len() < MAX_INSTANCES {
                    instances.push(inst);
                } else {
                    more += 1;
                }
            }
            if upgrade {
                *existing = finding;
            }
            existing.instances = instances;
            existing.more_instances = more;
        } else {
            if let Some(inst) = instance {
                finding.instances.push(inst);
            }
            self.map.insert(dedup_key, finding);
        }
    }

    /// Records a Terraform finding for resource instance `ri_idx`.
    pub fn tf(&mut self, model: &TfModel, ri_idx: usize, draft: FindingDraft) {
        let Some(meta) = check_meta(draft.check) else {
            return;
        };
        let ri = &model.res_instances[ri_idx];
        let res = model.resource_of(ri);
        let mut status = draft.status;
        let mut unresolved = draft.unresolved;
        if let Some(ref dis) = ri.disabled {
            status = FindingStatus::Unresolved;
            unresolved = Some(match unresolved {
                Some(existing) => format!("{existing}; {dis} (the resource may not exist)"),
                None => format!("{dis} (the resource may not exist)"),
            });
        }
        let chain = model.module_chain(ri.mod_id);
        let module = if chain.is_empty() { None } else { Some(chain) };
        let mod_id_str = &model.modules[ri.mod_id].id;
        let instance = if ri.key.is_some() || !mod_id_str.is_empty() {
            Some(model.instance_addr(ri_idx))
        } else {
            None
        };
        let finding = Finding {
            check: draft.check,
            file: res.file.clone(),
            line: draft.line.unwrap_or(res.range.start),
            resource: res.addr.clone(),
            status,
            evidence: draft.evidence,
            severity: draft.severity.unwrap_or(meta.severity),
            severity_override: draft.severity.is_some(),
            severity_note: draft.severity_note,
            verify: draft.verify,
            unresolved,
            module,
            title: meta.title,
            instances: Vec::new(),
            more_instances: 0,
        };
        self.add(finding, instance);
    }

    /// Conditionally records a Terraform finding from a [`TriState`] condition (matching JS `eg::tri`).
    pub fn tri(
        &mut self,
        model: &TfModel,
        ri_idx: usize,
        state: TriState,
        mut draft: FindingDraft,
        why: Option<String>,
    ) {
        match state {
            TriState::False => {}
            TriState::Maybe => {
                let effective = draft
                    .severity
                    .or_else(|| check_meta(draft.check).map(|m| m.severity))
                    .unwrap_or(Severity::Low);
                if effective == Severity::Low {
                    return;
                }
                draft.status = FindingStatus::Unresolved;
                draft.unresolved = Some(why.unwrap_or_else(|| {
                    "the value depends on something the tool could not resolve".to_owned()
                }));
                self.tf(model, ri_idx, draft);
            }
            TriState::True => self.tf(model, ri_idx, draft),
        }
    }

    /// Returns all collected findings in deterministic reference sort order.
    #[must_use]
    pub fn into_sorted(self) -> Vec<Finding> {
        let mut items: Vec<Finding> = self.map.into_values().collect();
        items.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.check.cmp(b.check))
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.resource.cmp(&b.resource))
        });
        items
    }
}

/// Shared execution context passed to all AWS, GCP, and Kubernetes rule runners.
pub struct RuleContext<'a> {
    /// Parsed and expanded Terraform model.
    pub tf: &'a TfModel,
    /// Parsed Kubernetes YAML scan result.
    pub k8s: &'a K8sScanResult,
    /// Mutable evaluation caches for `BodyView` queries.
    pub eval: EvalState,
    /// Finding collector.
    pub out: FindingCollector,
    /// Mechanically narrowed statements / disabled rules.
    pub set_aside: Vec<SetAsideEntry>,
    /// Unparsed IAM / resource policies.
    pub unread_policies: Vec<UnreadPolicyEntry>,
}

impl<'a> RuleContext<'a> {
    /// Creates a new rule execution context.
    #[must_use]
    pub fn new(tf: &'a TfModel, k8s: &'a K8sScanResult, filter: CheckFilter) -> Self {
        Self {
            tf,
            k8s,
            eval: EvalState::default(),
            out: FindingCollector::new(filter),
            set_aside: Vec::new(),
            unread_policies: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared predicate helpers matching iac-domain.js lines 1271..1430
// ---------------------------------------------------------------------------

/// Checks whether a value (scalar or list) includes a public internet CIDR (matching JS `Sr`).
#[must_use]
pub fn is_public_cidr(val: Option<&EvalValue>) -> TriState {
    let Some(v) = val else {
        return TriState::False;
    };
    let mut maybe = false;
    for item in flatten_value(v) {
        if let Some(s) = item.as_str() {
            if PUBLIC_CIDRS.contains(&s.trim()) {
                return TriState::True;
            }
            continue;
        }
        if !item.is_ref()
            && let Some(u) = item.as_unknown()
        {
            if let Some(options) = &u.options {
                let list_val = EvalValue::List(options.clone());
                if is_public_cidr(Some(&list_val)) != TriState::False {
                    maybe = true;
                }
                continue;
            }
            if let Some(partial) = &u.partial {
                if RE_SLASH_ZERO.is_match(partial) || RE_ONLY_PLACEHOLDER.is_match(partial.trim()) {
                    maybe = true;
                }
                continue;
            }
            maybe = true;
        }
    }
    if maybe {
        TriState::Maybe
    } else {
        TriState::False
    }
}

/// Extracts all concrete public internet CIDR strings from a list of optional values (matching JS `tg`).
#[must_use]
pub fn extract_public_cidrs(vals: &[Option<&EvalValue>]) -> Vec<String> {
    let mut out = Vec::new();
    for v in vals.iter().flatten() {
        for item in flatten_value(v) {
            if let Some(s) = item.as_str()
                && PUBLIC_CIDRS.contains(&s.trim())
            {
                out.push(s.to_owned());
            }
        }
    }
    out
}

/// Three-valued test for `== true` (matching JS `Ye`).
#[must_use]
pub fn is_true(val: Option<&EvalValue>) -> TriState {
    val.map_or(TriState::False, |v| {
        eval_tri(v, &|x| x.as_bool_loose() == Some(true))
    })
}

/// Three-valued test for `== false` (matching JS `dr`).
#[must_use]
pub fn is_false(val: Option<&EvalValue>) -> TriState {
    val.map_or(TriState::False, |v| {
        eval_tri(v, &|x| x.as_bool_loose() == Some(false))
    })
}

/// Three-valued test for absent or `!= true` (matching JS `ot`).
#[must_use]
pub fn is_not_true(val: Option<&EvalValue>) -> TriState {
    val.map_or(TriState::True, |v| {
        eval_tri(v, &|x| x.as_bool_loose() != Some(true))
    })
}

/// Case-insensitive three-valued string membership test (matching JS `ut`).
#[must_use]
pub fn is_one_of(val: Option<&EvalValue>, targets: &[&str]) -> TriState {
    let Some(v) = val else {
        return TriState::False;
    };
    let lowered: Vec<String> = targets.iter().map(|t| t.to_lowercase()).collect();
    eval_tri(v, &|x| {
        x.as_str()
            .is_some_and(|s| lowered.iter().any(|t| t == &s.to_lowercase()))
    })
}

/// Extracts an integer port or numeric attribute if resolved (matching JS `Sn`).
#[must_use]
pub fn as_i64(val: Option<&EvalValue>) -> Option<i64> {
    let n = val?.as_number_loose()?;
    if n.is_finite() {
        #[expect(clippy::cast_possible_truncation, reason = "port / rule number")]
        Some(n as i64)
    } else {
        None
    }
}

/// Checks whether `val` references Terraform resource instance `target_idx` (matching JS `aH`).
pub fn points_to_resource(
    val: Option<&EvalValue>,
    target_idx: usize,
    name_attrs: &[&str],
    model: &TfModel,
    state: &mut EvalState,
) -> TriState {
    let Some(v) = val else {
        return TriState::False;
    };
    let target_ri = &model.res_instances[target_idx];
    let target_res = model.resource_of(target_ri);
    let target_view = model.view_of(target_idx);
    let mut maybe = false;

    for item in flatten_value(v) {
        if let Some(r) = item.as_ref_val() {
            if r.addr == target_res.addr && r.mod_id == target_ri.mod_id {
                return TriState::True;
            }
            continue;
        }
        if let Some(s) = item.as_str() {
            for attr in name_attrs {
                if let Some(tv) = target_view.get(attr, model, state)
                    && let Some(ts) = tv.as_str()
                    && (ts == s || s.ends_with(&format!(":{ts}")) || s.ends_with(&format!("/{ts}")))
                {
                    return TriState::True;
                }
            }
            continue;
        }
        if item.is_unknown() {
            if let Some(partial) = item.as_str_or_partial()
                && !has_placeholder(partial)
            {
                continue;
            }
            maybe = true;
        }
    }

    if maybe {
        TriState::Maybe
    } else {
        TriState::False
    }
}

/// Result of searching companion resources pointing at a target resource (matching JS `co`).
#[derive(Debug, Default)]
pub struct LinkedResources {
    /// Confirmed companion resource instance indices.
    pub hits: Vec<usize>,
    /// True if a companion resource in the same module had an unresolved link attribute.
    pub maybe: bool,
}

/// Finds companion resources of `companion_type` whose `link_attr` references `target_idx`.
pub fn find_linked(
    companion_type: &str,
    target_idx: usize,
    link_attr: &str,
    name_attrs: &[&str],
    model: &TfModel,
    state: &mut EvalState,
) -> LinkedResources {
    let target_mod = model.res_instances[target_idx].mod_id;
    let mut out = LinkedResources::default();
    let candidates: Vec<usize> = model.instances_of(companion_type).to_vec();
    for cand_idx in candidates {
        let cand_val = model.view_of(cand_idx).get(link_attr, model, state);
        match points_to_resource(cand_val.as_ref(), target_idx, name_attrs, model, state) {
            TriState::True => out.hits.push(cand_idx),
            TriState::Maybe if model.res_instances[cand_idx].mod_id == target_mod => {
                out.maybe = true;
            }
            _ => {}
        }
    }
    out
}

/// Parses a JSON policy/container document from an evaluated Terraform value (matching JS `ng`).
#[must_use]
pub fn parse_json_doc(val: Option<&EvalValue>) -> Option<Value> {
    let v = val?;
    match v {
        EvalValue::Unknown(u) => {
            if let Some(ref j) = u.json {
                return Some(eval_to_json(j));
            }
            if let Some(ref p) = u.partial {
                return serde_json::from_str::<Value>(p).ok();
            }
            None
        }
        EvalValue::String(s) => serde_json::from_str::<Value>(s).ok(),
        other => Some(eval_to_json(other)),
    }
}

/// Normalized IP protocol class (matching JS `lu`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoKind {
    /// `"-1"` or `"all"`.
    All,
    /// `"tcp"` or `"6"`.
    Tcp,
    /// `"udp"` or `"17"`.
    Udp,
    /// ICMP or another protocol.
    Other,
    /// Absent or unresolved protocol.
    Unknown,
}

/// Classifies a Terraform security-group/NACL protocol attribute.
#[must_use]
pub fn classify_protocol(val: Option<&EvalValue>) -> ProtoKind {
    let Some(v) = val else {
        return ProtoKind::Unknown;
    };
    if v.is_unknown() {
        return ProtoKind::Unknown;
    }
    let Some(raw) = v.as_scalar_string() else {
        return ProtoKind::Unknown;
    };
    match raw.to_lowercase().as_str() {
        "-1" | "all" => ProtoKind::All,
        "tcp" | "6" => ProtoKind::Tcp,
        "udp" | "17" => ProtoKind::Udp,
        _ => ProtoKind::Other,
    }
}

/// Descriptor for one security-group ingress rule checked by [`check_open_ingress`].
pub struct IngressCheck<'a> {
    /// `from_port` value.
    pub from: Option<&'a EvalValue>,
    /// `to_port` value.
    pub to: Option<&'a EvalValue>,
    /// `protocol` / `ip_protocol` value.
    pub proto: Option<&'a EvalValue>,
    /// Candidate CIDR values (`cidr_blocks`, `ipv6_cidr_blocks`, etc.).
    pub cidrs: Vec<Option<&'a EvalValue>>,
    /// 1-based line number of the rule.
    pub line: usize,
    /// Pre-formatted evidence prefix.
    pub ev: String,
}

/// Checks an AWS security group ingress rule against `AWS-NET-01` and `AWS-NET-02` (matching JS `jS`).
#[expect(
    clippy::too_many_lines,
    reason = "single ingress port/CIDR classification routine"
)]
pub fn check_open_ingress(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    rule: &IngressCheck<'_>,
    admin_check: &'static str,
    all_check: &'static str,
) {
    let cidr_states: Vec<TriState> = rule.cidrs.iter().map(|c| is_public_cidr(*c)).collect();
    let cidr_state = TriState::any(&cidr_states);
    if cidr_state == TriState::False {
        return;
    }
    let proto = classify_protocol(rule.proto);
    let from = as_i64(rule.from);
    let to = as_i64(rule.to);
    let public_list = extract_public_cidrs(&rule.cidrs);
    let source_label = if public_list.is_empty() {
        "an unresolved source".to_owned()
    } else {
        public_list.join(", ")
    };
    let unresolved_cidr = if cidr_state == TriState::Maybe {
        rule.cidrs
            .iter()
            .find(|c| is_public_cidr(**c) == TriState::Maybe)
            .and_then(|c| unresolved_reason(*c))
    } else {
        None
    };

    if proto == ProtoKind::Unknown || (proto != ProtoKind::All && (from.is_none() || to.is_none()))
    {
        let why = unresolved_reason(rule.proto)
            .or_else(|| unresolved_reason(rule.from))
            .or_else(|| unresolved_reason(rule.to))
            .unwrap_or_else(|| "not resolvable".to_owned());
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                admin_check,
                format!("{}; ports or protocol not resolvable", rule.ev),
            )
            .line(rule.line)
            .unresolved(format!("ports/protocol: {why}")),
        );
        return;
    }
    if proto == ProtoKind::Other {
        return;
    }

    let lo = from.unwrap_or(0);
    let hi = to.unwrap_or(65535);
    let all_ports = proto == ProtoKind::All || (lo <= 0 && hi >= 65535);
    let make_draft = |check: &'static str, ev: String| {
        let mut d = FindingDraft::new(check, ev).line(rule.line);
        if cidr_state == TriState::Maybe {
            d.status = FindingStatus::Unresolved;
            d.unresolved.clone_from(&unresolved_cidr);
        }
        d
    };

    if all_ports {
        let all_proto_note = if proto == ProtoKind::All {
            ", all protocols"
        } else {
            ""
        };
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            make_draft(
                all_check,
                format!(
                    "{} (all ports{all_proto_note} from {source_label})",
                    rule.ev
                ),
            ),
        );
        return;
    }

    if proto != ProtoKind::Udp {
        let admin_hits: Vec<String> = ADMIN_PORTS
            .iter()
            .copied()
            .filter(|&p| lo <= p && p <= hi)
            .map(|p| p.to_string())
            .collect();
        if !admin_hits.is_empty() {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                make_draft(
                    admin_check,
                    format!(
                        "{} (port {} from {source_label})",
                        rule.ev,
                        admin_hits.join(", ")
                    ),
                ),
            );
        }
    }

    let data_hits: Vec<String> = DATA_PORTS
        .iter()
        .copied()
        .filter(|&p| lo <= p && p <= hi)
        .take(5)
        .map(|p| p.to_string())
        .collect();
    if !data_hits.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            make_draft(
                all_check,
                format!(
                    "{} (data/control port {} from {source_label})",
                    rule.ev,
                    data_hits.join(", ")
                ),
            ),
        );
    }
}

/// Checks whether an AWS resource list contains a given coverage mapping helper.
#[must_use]
pub fn resource_type_of_finding(resource: &str) -> String {
    if let Some((kind, _)) = resource.split_once('/') {
        kind.to_owned()
    } else if let Some((prefix, _)) = resource.rsplit_once('.') {
        prefix.to_owned()
    } else {
        resource.to_owned()
    }
}

/// Returns a sorted coverage map entry helper for `BTreeMap<String, BTreeSet<&'static str>>`.
pub fn register_coverage(
    coverage: &mut BTreeMap<String, BTreeSet<&'static str>>,
    res_type: &str,
    checks: &[&'static str],
    filter: &CheckFilter,
) {
    let entry = coverage.entry(res_type.to_owned()).or_default();
    for &c in checks {
        if filter.contains(c) {
            entry.insert(c);
        }
    }
}
