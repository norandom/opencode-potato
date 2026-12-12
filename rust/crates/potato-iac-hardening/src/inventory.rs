//! Top-level folder scanning and `iac_inventory` report generation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::k8s_parser::{K8sScanResult, parse_k8s_yaml_content, record_unreadable_yaml};
use crate::scanner::{
    MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, SkippedEntry, UserFacingError, WalkedFile,
    WorkspaceTarget, resolve_target, walk_directory,
};
use crate::tf_model::{ResourceMode, TfModel, build_tf_model};

/// Soft JSON character budget before lists are truncated (`gi` in reference).
pub const MAX_OUTPUT_CHARS: usize = 95_000;
/// Maximum listed resources or Kubernetes objects before capping (`ua` in reference).
pub const MAX_INVENTORY_LIST: usize = 1_500;
/// Maximum parse errors or skipped entries listed in `iac_inventory`.
pub const MAX_DIAGNOSTIC_LIST: usize = 50;

const SCAN_TIME_BUDGET: Duration = Duration::from_secs(45);

const IN_SCOPE_OR_UTILITY_PROVIDERS: &[&str] = &[
    "aws",
    "google",
    "kubernetes",
    "terraform",
    "random",
    "null",
    "local",
    "tls",
    "archive",
    "time",
    "external",
    "template",
    "http",
    "helm",
];

static RE_SCAN_EXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.(tf|tfvars|ya?ml|tf\.json|tfvars\.json)$").expect("regex"));
static RE_TF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\.tf$").expect("regex"));
static RE_TFVARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\.tfvars$").expect("regex"));
static RE_YAML: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\.ya?ml$").expect("regex"));

/// Complete parsed workspace state shared by `iac_inventory` and `iac_check`.
#[derive(Debug)]
pub struct WorkspaceScan {
    /// Resolved workspace/folder target.
    pub target: WorkspaceTarget,
    /// Parsed and expanded Terraform model.
    pub tf: TfModel,
    /// Parsed Kubernetes YAML manifests and diagnostics.
    pub k8s: K8sScanResult,
    /// Files or symlinks skipped during directory walking or size checks.
    pub skipped: Vec<SkippedEntry>,
    /// Unparsed `.tf.json` and `.tfvars.json` relative paths.
    pub tf_json_files: Vec<String>,
    /// True if directory walking hit [`MAX_FILES`].
    pub truncated: bool,
    /// Informational notes collected across scanning and parsing.
    pub notes: Vec<String>,
}

/// Scans `path` within `workspace` and parses all Terraform and Kubernetes files.
pub fn scan_workspace(
    path: Option<&str>,
    workspace: Option<&str>,
) -> Result<WorkspaceScan, UserFacingError> {
    let deadline = Instant::now() + SCAN_TIME_BUDGET;
    let target = resolve_target(path, workspace)?;
    let walk = walk_directory(&target.abs, |rel| RE_SCAN_EXT.is_match(rel));

    let mut notes = Vec::new();
    let mut skipped = walk.skipped;
    let mut total_bytes = 0u64;
    let mut tf_files: Vec<WalkedFile> = Vec::new();
    let mut tfvars_files: Vec<WalkedFile> = Vec::new();
    let mut yaml_files: Vec<WalkedFile> = Vec::new();
    let mut tf_json_files: Vec<String> = Vec::new();

    for file in walk.files {
        if file.size > MAX_FILE_BYTES {
            skipped.push(SkippedEntry {
                path: file.rel,
                reason: format!(
                    "larger than {} MiB, not parsed",
                    MAX_FILE_BYTES / 1024 / 1024
                ),
            });
            continue;
        }
        if total_bytes.saturating_add(file.size) > MAX_TOTAL_BYTES {
            skipped.push(SkippedEntry {
                path: file.rel,
                reason: "total size limit reached, not parsed".to_owned(),
            });
            continue;
        }
        total_bytes += file.size;
        if RE_TF.is_match(&file.rel) {
            tf_files.push(file);
        } else if RE_TFVARS.is_match(&file.rel) {
            tfvars_files.push(file);
        } else if RE_YAML.is_match(&file.rel) {
            yaml_files.push(file);
        } else {
            tf_json_files.push(file.rel);
        }
    }

    if walk.truncated {
        notes.push(format!(
            "More than {MAX_FILES} entries in the folder: the walk stopped early. Review a narrower folder."
        ));
    }

    let tf = build_tf_model(&target.abs, &tf_files, &tfvars_files, deadline);
    let mut k8s = K8sScanResult::default();
    for yf in &yaml_files {
        match fs::read_to_string(&yf.abs) {
            Ok(content) => parse_k8s_yaml_content(&yf.rel, &content, &mut k8s),
            Err(_) => record_unreadable_yaml(&yf.rel, &mut k8s),
        }
    }

    notes.extend(tf.notes.iter().cloned());
    Ok(WorkspaceScan {
        target,
        tf,
        k8s,
        skipped,
        tf_json_files,
        truncated: walk.truncated,
        notes,
    })
}

/// Builds the structured JSON output for `iac_inventory`.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "assembles the complete iac_inventory JSON payload"
)]
pub fn build_inventory(scan: &WorkspaceScan) -> Value {
    let declared = scan.tf.declared();
    let mut all_resources: Vec<&crate::tf_model::TfResource> = scan
        .tf
        .dirs
        .values()
        .flat_map(|d| d.resources.iter())
        .collect();
    all_resources.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.range.start.cmp(&b.range.start))
    });

    let mut provider_counts: BTreeMap<String, usize> = BTreeMap::new();
    for res in &all_resources {
        if res.mode == ResourceMode::Resource
            && let Some(prov) = res.res_type.split('_').next()
        {
            *provider_counts.entry(prov.to_owned()).or_insert(0) += 1;
        }
    }
    for dir in scan.tf.dirs.values() {
        for prov in &dir.providers {
            provider_counts.entry(prov.clone()).or_insert(0);
        }
    }

    let local_module_dirs: BTreeSet<String> = scan
        .tf
        .dirs
        .values()
        .flat_map(|d| d.calls.iter())
        .filter_map(|c| c.kind.local_dir().map(str::to_owned))
        .collect();

    let folders: Vec<Value> = scan
        .tf
        .dirs
        .values()
        .map(|d| {
            let role = if local_module_dirs.contains(&d.dir) {
                "local module"
            } else if d.has_backend {
                "root (has a backend)"
            } else {
                "root or module (not called from the folder)"
            };
            let res_count = d
                .resources
                .iter()
                .filter(|r| r.mode == ResourceMode::Resource)
                .count();
            let data_count = d
                .resources
                .iter()
                .filter(|r| r.mode == ResourceMode::Data)
                .count();
            json!({
                "folder": d.dir,
                "role": role,
                "tf_files": d.files.len(),
                "resources": res_count,
                "data_sources": data_count,
                "module_calls": d.calls.len(),
                "count": d.usage.count,
                "for_each": d.usage.for_each,
                "dynamic_blocks": d.usage.dynamic,
            })
        })
        .collect();

    let resources_list: Vec<Value> = all_resources
        .iter()
        .map(|r| {
            let iterates = if r.body.attr("for_each").is_some() {
                Some("for_each")
            } else if r.body.attr("count").is_some() {
                Some("count")
            } else {
                None
            };
            let mut obj = Map::new();
            obj.insert("address".to_owned(), json!(r.addr));
            obj.insert("file".to_owned(), json!(r.file));
            obj.insert("line".to_owned(), json!(r.range.start));
            if let Some(it) = iterates {
                obj.insert("iterates".to_owned(), json!(it));
            }
            Value::Object(obj)
        })
        .collect();

    let mut modules_raw: Vec<(&str, usize, Value)> = scan
        .tf
        .dirs
        .values()
        .flat_map(|d| d.calls.iter())
        .map(|c| {
            let mut obj = Map::new();
            obj.insert("call".to_owned(), json!(format!("module.{}", c.name)));
            obj.insert("file".to_owned(), json!(c.file));
            obj.insert("line".to_owned(), json!(c.line));
            obj.insert(
                "source".to_owned(),
                json!(c.source.as_deref().unwrap_or("(not a literal)")),
            );
            obj.insert("kind".to_owned(), json!(c.kind.as_str()));
            if let Some(dir) = c.kind.local_dir() {
                obj.insert("folder".to_owned(), json!(dir));
            }
            (c.file.as_str(), c.line, Value::Object(obj))
        })
        .collect();
    modules_raw.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    let modules_list: Vec<Value> = modules_raw.into_iter().map(|(_, _, v)| v).collect();

    let mut k8s_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    for obj in &scan.k8s.objects {
        *k8s_kind_counts.entry(obj.kind.clone()).or_insert(0) += 1;
    }

    let mut k8s_objects_raw: Vec<(&str, usize, Value)> = scan
        .k8s
        .objects
        .iter()
        .map(|obj| {
            (
                obj.file.as_str(),
                obj.range.start,
                json!({
                    "id": obj.id,
                    "file": obj.file,
                    "line": obj.range.start,
                }),
            )
        })
        .collect();
    k8s_objects_raw.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    let k8s_objects_list: Vec<Value> = k8s_objects_raw.into_iter().map(|(_, _, v)| v).collect();

    let mut parse_errors_raw: Vec<(String, usize, String)> = Vec::new();
    for f in &scan.tf.files {
        for e in &f.errors {
            parse_errors_raw.push((f.rel.clone(), e.line, e.message.clone()));
        }
    }
    for f in &scan.k8s.files {
        for e in &f.errors {
            parse_errors_raw.push((f.rel.clone(), e.line, e.message.clone()));
        }
    }
    parse_errors_raw.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let parse_errors_total = parse_errors_raw.len();
    let parse_errors_list: Vec<Value> = parse_errors_raw
        .into_iter()
        .take(MAX_DIAGNOSTIC_LIST)
        .map(|(file, line, message)| json!({ "file": file, "line": line, "message": message }))
        .collect();

    let mut out_of_scope: Vec<String> = Vec::new();
    for (prov, count) in &provider_counts {
        if !IN_SCOPE_OR_UTILITY_PROVIDERS.contains(&prov.as_str()) && *count > 0 {
            out_of_scope.push(format!(
                "{count} {prov}_* resources (provider {prov} is out of scope)"
            ));
        }
    }
    if let Some(&helm_count) = provider_counts.get("helm")
        && helm_count > 0
    {
        out_of_scope.push(format!(
            "{helm_count} helm_* resources: charts are not rendered"
        ));
    }
    if !scan.k8s.helm_charts.is_empty() {
        let preview: Vec<&str> = scan
            .k8s
            .helm_charts
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        let more = if scan.k8s.helm_charts.len() > 3 {
            ", \u{2026}"
        } else {
            ""
        };
        out_of_scope.push(format!(
            "{} Helm chart(s) ({}{more}): templates not rendered",
            scan.k8s.helm_charts.len(),
            preview.join(", ")
        ));
    }
    let templated_yaml: Vec<&str> = scan
        .k8s
        .files
        .iter()
        .filter(|f| f.skipped.as_deref().is_some_and(|s| s.starts_with("Helm")))
        .map(|f| f.rel.as_str())
        .collect();
    if !templated_yaml.is_empty() {
        let preview: Vec<&str> = templated_yaml.iter().take(3).copied().collect();
        let more = if templated_yaml.len() > 3 {
            ", \u{2026}"
        } else {
            ""
        };
        out_of_scope.push(format!(
            "{} templated YAML file(s) skipped ({}{more})",
            templated_yaml.len(),
            preview.join(", ")
        ));
    }
    if !scan.k8s.cloud_formation.is_empty() {
        out_of_scope.push(format!(
            "{} CloudFormation template(s)",
            scan.k8s.cloud_formation.len()
        ));
    }
    if !scan.tf_json_files.is_empty() {
        out_of_scope.push(format!(
            "{} Terraform JSON file(s) (*.tf.json, *.tfvars.json) not parsed",
            scan.tf_json_files.len()
        ));
    }

    let remote_modules = modules_list
        .iter()
        .filter(|m| m.get("kind").and_then(Value::as_str) == Some("remote"))
        .count();
    let tf_file_count: usize = scan.tf.dirs.values().map(|d| d.files.len()).sum();
    let total_res_count = all_resources
        .iter()
        .filter(|r| r.mode == ResourceMode::Resource)
        .count();
    let total_data_count = all_resources
        .iter()
        .filter(|r| r.mode == ResourceMode::Data)
        .count();
    let yaml_with_k8s = scan.k8s.files.iter().filter(|f| f.objects > 0).count();

    let mut providers_sorted: Vec<(&String, &usize)> = provider_counts.iter().collect();
    providers_sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let providers_json: Vec<Value> = providers_sorted
        .into_iter()
        .map(|(name, count)| json!({ "name": name, "resources": count }))
        .collect();

    let resource_types_json: Vec<Value> = declared
        .iter()
        .map(|(ty, items)| json!({ "type": ty, "count": items.len() }))
        .collect();

    let k8s_kinds_json: Vec<Value> = k8s_kind_counts
        .iter()
        .map(|(kind, count)| json!({ "kind": kind, "count": count }))
        .collect();

    let skipped_json: Vec<Value> = scan
        .skipped
        .iter()
        .take(MAX_DIAGNOSTIC_LIST)
        .map(|s| json!({ "path": s.path, "reason": s.reason }))
        .collect();

    let mut notes = scan.notes.clone();
    if resources_list.len() > MAX_INVENTORY_LIST {
        notes.push(format!(
            "Listed {MAX_INVENTORY_LIST} of {} resources: resource_types has every count. Call again with a narrower path for the rest.",
            resources_list.len()
        ));
    }
    if k8s_objects_list.len() > MAX_INVENTORY_LIST {
        notes.push(format!(
            "Listed {MAX_INVENTORY_LIST} of {} Kubernetes objects.",
            k8s_objects_list.len()
        ));
    }
    if parse_errors_total > MAX_DIAGNOSTIC_LIST {
        notes.push(format!(
            "{parse_errors_total} parse errors, {MAX_DIAGNOSTIC_LIST} listed."
        ));
    }

    let summary = format!(
        "{tf_file_count} .tf files, {total_res_count} resources, {total_data_count} data sources, {} module calls ({remote_modules} remote); {} YAML files, {} Kubernetes objects",
        modules_list.len(),
        scan.k8s.files.len(),
        scan.k8s.objects.len()
    );

    let mut root = Map::new();
    root.insert("scope".to_owned(), json!(scan.target.rel));
    root.insert("summary".to_owned(), json!(summary));
    root.insert(
        "files".to_owned(),
        json!({
            "terraform": tf_file_count,
            "tfvars": scan.tf.tfvars_files.len(),
            "yaml": scan.k8s.files.len(),
            "yaml_with_kubernetes_objects": yaml_with_k8s,
            "kustomizations": scan.k8s.kustomizations.len(),
        }),
    );
    root.insert("providers".to_owned(), Value::Array(providers_json));
    root.insert(
        "resource_types".to_owned(),
        Value::Array(resource_types_json),
    );
    root.insert("folders".to_owned(), Value::Array(folders));
    root.insert("modules".to_owned(), Value::Array(modules_list));
    root.insert("kubernetes_kinds".to_owned(), Value::Array(k8s_kinds_json));
    root.insert(
        "resources".to_owned(),
        Value::Array(
            resources_list
                .into_iter()
                .take(MAX_INVENTORY_LIST)
                .collect(),
        ),
    );
    root.insert(
        "kubernetes_objects".to_owned(),
        Value::Array(
            k8s_objects_list
                .into_iter()
                .take(MAX_INVENTORY_LIST)
                .collect(),
        ),
    );
    root.insert("parse_errors".to_owned(), Value::Array(parse_errors_list));
    root.insert("out_of_scope".to_owned(), json!(out_of_scope));
    root.insert("skipped".to_owned(), Value::Array(skipped_json));
    root.insert("notes".to_owned(), json!(notes));

    let capped = cap_inventory_size(Value::Object(root));
    prefix_output_paths(capped, &scan.target.rel)
}

fn cap_inventory_size(mut value: Value) -> Value {
    let mut size = value.to_string().len();
    if size <= MAX_OUTPUT_CHARS {
        return value;
    }
    let Some(obj) = value.as_object_mut() else {
        return value;
    };
    let mut extra_notes = Vec::new();
    for field in ["resources", "kubernetes_objects", "modules"] {
        let Some(orig_len) = obj.get(field).and_then(Value::as_array).map(Vec::len) else {
            continue;
        };
        while size > MAX_OUTPUT_CHARS {
            let Some(arr) = obj.get_mut(field).and_then(Value::as_array_mut) else {
                break;
            };
            if arr.is_empty() {
                break;
            }
            let drop_n = (arr.len().div_ceil(10)).max(1);
            let new_len = arr.len().saturating_sub(drop_n);
            arr.truncate(new_len);
            size = Value::Object(obj.clone()).to_string().len();
        }
        let new_len = obj
            .get(field)
            .and_then(Value::as_array)
            .map_or(orig_len, Vec::len);
        if new_len < orig_len {
            extra_notes.push(format!(
                "{field}: listed {new_len} of {orig_len} to stay under {MAX_OUTPUT_CHARS} characters. Call again with a narrower path for the rest."
            ));
        }
        if size <= MAX_OUTPUT_CHARS {
            break;
        }
    }
    if let Some(notes) = obj.get_mut("notes").and_then(Value::as_array_mut) {
        for n in extra_notes {
            notes.push(Value::String(n));
        }
    }
    obj.insert("truncated".to_owned(), Value::Bool(true));
    value
}

/// Prefixes `file`, `path`, and `folder` string fields with `scope` when `scope != "."` (matching JS `xj`).
#[must_use]
pub fn prefix_output_paths(value: Value, scope: &str) -> Value {
    if scope.is_empty() || scope == "." {
        return value;
    }
    prefix_value(value, scope)
}

fn prefix_value(value: Value, scope: &str) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| prefix_value(item, scope))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let next_v = match (&k as &str, v) {
                    ("file" | "path" | "folder", Value::String(s)) if !s.is_empty() => {
                        let prefixed = if s == "." {
                            scope.to_owned()
                        } else if s == scope || s.starts_with(&format!("{scope}/")) {
                            s
                        } else {
                            format!("{scope}/{}", s.trim_start_matches("./"))
                        };
                        Value::String(prefixed)
                    }
                    (_, other) => prefix_value(other, scope),
                };
                out.insert(k, next_v);
            }
            Value::Object(out)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[test]
    fn inventory_all_matches_golden_characterization() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let got = build_inventory(&scan);

        let golden_raw =
            fs::read_to_string(golden_dir().join("inventory_all.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want = &golden["structuredContent"];

        // Compare every top-level key except YAML parser error message wording (parser library differs)
        for key in [
            "scope",
            "summary",
            "files",
            "providers",
            "resource_types",
            "folders",
            "modules",
            "kubernetes_kinds",
            "resources",
            "kubernetes_objects",
            "out_of_scope",
            "skipped",
            "notes",
        ] {
            assert_eq!(got[key], want[key], "mismatch in inventory.{key}");
        }

        // Parse errors: same files, lines, and HCL messages; YAML error line matches too
        let got_errs = got["parse_errors"].as_array().expect("got errors");
        let want_errs = want["parse_errors"].as_array().expect("want errors");
        assert_eq!(got_errs.len(), want_errs.len(), "parse_errors count");
        assert_eq!(got_errs[0], want_errs[0]);
        assert_eq!(got_errs[1], want_errs[1]);
        assert_eq!(got_errs[2]["file"], want_errs[2]["file"]);
        assert_eq!(got_errs[2]["line"], want_errs[2]["line"]);
    }

    #[test]
    fn inventory_aws_subfolder_matches_golden_byte_for_byte() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("aws"), Some(ws.to_str().expect("utf8"))).expect("scan");
        let got = build_inventory(&scan);

        let golden_raw =
            fs::read_to_string(golden_dir().join("inventory_aws.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want = &golden["structuredContent"];
        assert_eq!(got, *want);
        assert_eq!(got.to_string(), want.to_string());
    }
}
