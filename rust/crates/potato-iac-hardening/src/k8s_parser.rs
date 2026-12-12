//! Multi-document Kubernetes YAML parser with 1-based line tracking.
//!
//! Uses `saphyr` to parse YAML 1.2 documents, resolve anchors/aliases and
//! `<<` merge keys, unwrap Kubernetes `List` manifests, classify Helm /
//! `CloudFormation` / Kustomize files, and collect per-document
//! [`ParseDiagnostic`] entries without aborting directory scans.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use saphyr::{MarkedYaml, Scalar, YamlData, YamlLoader};
use saphyr_parser::Parser as YamlParser;

use crate::types::{LineRange, ParseDiagnostic};

/// Maximum number of errors recorded per YAML document.
pub const MAX_DOC_ERRORS: usize = 5;

const MAX_YAML_DEPTH: usize = 60;

static RE_KIND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t-]*kind[ \t]*:").expect("valid regex"));
static RE_API_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"apiVersion[ \t]*:").expect("valid regex"));
static RE_HELM_TEMPLATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{-?\s*[.$A-Za-z(]").expect("valid regex"));
static RE_CFN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^AWSTemplateFormatVersion:").expect("valid regex"));

/// A parsed YAML value with line-tracked maps and sequences.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlValue {
    /// YAML null / empty scalar.
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer scalar.
    Int(i64),
    /// Floating-point scalar.
    Float(f64),
    /// String scalar.
    String(String),
    /// Sequence with per-item 1-based line numbers.
    Seq(YamlSeq),
    /// Mapping preserving insertion order with per-key 1-based line numbers.
    Map(YamlMap),
    /// Placeholder for unresolved values produced when adapting Terraform `kubernetes_*` resources.
    Unknown {
        /// Human-readable reason the value could not be resolved.
        why: String,
    },
}

impl YamlValue {
    /// Returns the inner string slice if this value is a [`YamlValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the inner map if this value is a [`YamlValue::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&YamlMap> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// Returns the inner sequence if this value is a [`YamlValue::Seq`].
    #[must_use]
    pub fn as_seq(&self) -> Option<&YamlSeq> {
        match self {
            Self::Seq(s) => Some(s),
            _ => None,
        }
    }

    /// Returns true if this value represents an unresolved Terraform value.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// Formats a scalar YAML value for display (matching JS `String(v)`).
    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => format_js_float(*f),
            Self::String(s) => s.clone(),
            Self::Seq(_) => "[array]".to_owned(),
            Self::Map(_) => "[object]".to_owned(),
            Self::Unknown { .. } => "?".to_owned(),
        }
    }
}

/// One entry in a [`YamlMap`] with the 1-based line of its key.
#[derive(Debug, Clone, PartialEq)]
pub struct YamlEntry {
    /// 1-based line number of the mapping key.
    pub key_line: usize,
    /// Entry value.
    pub value: YamlValue,
}

/// Ordered YAML mapping with 1-based start line and per-key line numbers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct YamlMap {
    /// 1-based line where the mapping begins.
    pub line: usize,
    /// Key/value pairs in declaration order.
    pub entries: IndexMap<String, YamlEntry>,
}

impl YamlMap {
    /// Gets the value for `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Gets the 1-based line of `key`, falling back to the map's own line or `fallback`.
    #[must_use]
    pub fn line_of(&self, key: Option<&str>, fallback: usize) -> usize {
        if let Some(k) = key
            && let Some(entry) = self.entries.get(k)
        {
            return entry.key_line;
        }
        if self.line > 0 { self.line } else { fallback }
    }
}

/// One element of a [`YamlSeq`] with its 1-based line number.
#[derive(Debug, Clone, PartialEq)]
pub struct YamlSeqItem {
    /// 1-based line where this sequence element starts.
    pub line: usize,
    /// Element value.
    pub value: YamlValue,
}

/// YAML sequence with 1-based start line and per-element line numbers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct YamlSeq {
    /// 1-based line where the sequence begins.
    pub line: usize,
    /// Sequence items in order.
    pub items: Vec<YamlSeqItem>,
}

/// A parsed Kubernetes manifest object (`apiVersion` + `kind`).
#[derive(Debug, Clone, PartialEq)]
pub struct K8sObject {
    /// Kubernetes `kind` (for example `"Pod"`, `"Deployment"`).
    pub kind: String,
    /// Kubernetes `apiVersion` (for example `"v1"`, `"apps/v1"`).
    pub api_version: String,
    /// Object name (`metadata.name`, `metadata.generateName*`, or `"(unnamed)"`).
    pub name: String,
    /// Object namespace (`metadata.namespace` or `"default"`).
    pub namespace: String,
    /// Canonical identifier `"{kind}/{namespace}/{name}"`.
    pub id: String,
    /// Relative path of the source YAML file (POSIX separators).
    pub file: String,
    /// 1-based line span of the object document.
    pub range: LineRange,
    /// Parsed document body with line tracking.
    pub data: YamlMap,
}

/// Per-file summary produced while scanning Kubernetes YAML files.
#[derive(Debug, Clone, PartialEq)]
pub struct K8sFileSummary {
    /// Relative file path.
    pub rel: String,
    /// Number of Kubernetes objects extracted from this file.
    pub objects: usize,
    /// Non-fatal parse diagnostics encountered in this file.
    pub errors: Vec<ParseDiagnostic>,
    /// Number of non-Kubernetes YAML documents/files skipped silently.
    pub other: usize,
    /// Reason the entire file was skipped (Helm template or `CloudFormation`), if any.
    pub skipped: Option<String>,
}

/// Aggregated result of scanning one or more YAML files.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct K8sScanResult {
    /// Extracted Kubernetes objects in file/document order.
    pub objects: Vec<K8sObject>,
    /// Per-file summaries.
    pub files: Vec<K8sFileSummary>,
    /// Relative paths of detected `kustomization.yaml` / `kustomization.yml` files.
    pub kustomizations: Vec<String>,
    /// Relative paths of detected Helm `Chart.yaml` files.
    pub helm_charts: Vec<String>,
    /// Relative paths of detected `CloudFormation` templates.
    pub cloud_formation: Vec<String>,
}

/// Records an unreadable YAML file in `out`.
pub fn record_unreadable_yaml(rel: &str, out: &mut K8sScanResult) {
    record_special_filenames(rel, out);
    out.files.push(K8sFileSummary {
        rel: rel.to_owned(),
        objects: 0,
        errors: vec![ParseDiagnostic::new(1, "not readable")],
        other: 0,
        skipped: None,
    });
}

/// Parses a single YAML file's content into Kubernetes objects and diagnostics.
pub fn parse_k8s_yaml_content(rel: &str, content: &str, out: &mut K8sScanResult) {
    record_special_filenames(rel, out);

    let mut summary = K8sFileSummary {
        rel: rel.to_owned(),
        objects: 0,
        errors: Vec::new(),
        other: 0,
        skipped: None,
    };

    if !RE_KIND.is_match(content) || !RE_API_VERSION.is_match(content) {
        summary.other = 1;
        out.files.push(summary);
        return;
    }

    if RE_HELM_TEMPLATE.is_match(content) {
        summary.skipped =
            Some("Helm or Go template ({{ }}): not rendered, out of scope".to_owned());
        out.files.push(summary);
        return;
    }

    if RE_CFN.is_match(content) {
        out.cloud_formation.push(rel.to_owned());
        summary.skipped = Some("CloudFormation template: out of scope".to_owned());
        out.files.push(summary);
        return;
    }

    match load_marked_yaml(content) {
        Ok(docs) => {
            for doc in &docs {
                let end_line = doc.span.end.line().max(doc.span.start.line()).max(1);
                let val = convert_marked_yaml(doc, 0, 0);
                ingest_yaml_doc(rel, val, end_line, &mut summary, &mut out.objects);
            }
        }
        Err(_) => {
            // Fall back to document-by-document parsing so valid documents in a
            // multi-document manifest are still analyzed when one document is malformed.
            for (line_offset, chunk) in split_yaml_documents(content) {
                if chunk.trim().is_empty() {
                    continue;
                }
                match load_marked_yaml(chunk) {
                    Ok(docs) => {
                        for doc in &docs {
                            let end_line =
                                doc.span.end.line().max(doc.span.start.line()).max(1) + line_offset;
                            let val = convert_marked_yaml(doc, line_offset, 0);
                            ingest_yaml_doc(rel, val, end_line, &mut summary, &mut out.objects);
                        }
                    }
                    Err(err) => {
                        if summary.errors.len() < MAX_DOC_ERRORS {
                            let line = err.marker().line().max(1) + line_offset;
                            let msg = err.info().lines().next().unwrap_or("YAML error").to_owned();
                            summary.errors.push(ParseDiagnostic::new(line, msg));
                        }
                    }
                }
            }
        }
    }

    out.files.push(summary);
}

/// Parses arbitrary YAML text into a [`serde_json::Value`] (used by HCL `yamldecode()`).
pub fn parse_yaml_to_json(content: &str) -> Result<serde_json::Value, String> {
    let docs = load_marked_yaml(content).map_err(|err| err.to_string())?;
    let Some(first) = docs.first() else {
        return Ok(serde_json::Value::Null);
    };
    let val = convert_marked_yaml(first, 0, 0);
    Ok(yaml_value_to_json(&val))
}

fn record_special_filenames(rel: &str, out: &mut K8sScanResult) {
    let basename = rel.rsplit('/').next().unwrap_or(rel);
    if basename == "Chart.yaml" {
        out.helm_charts.push(rel.to_owned());
    }
    if basename == "kustomization.yaml" || basename == "kustomization.yml" {
        out.kustomizations.push(rel.to_owned());
    }
}

fn load_marked_yaml(content: &str) -> Result<Vec<MarkedYaml<'_>>, saphyr::ScanError> {
    let mut loader: YamlLoader<'_, MarkedYaml<'_>> = YamlLoader::default();
    loader.allow_duplicate_keys(true);
    let mut parser = YamlParser::new_from_str(content);
    parser.load(&mut loader, true)?;
    if let Some(err) = loader.error() {
        return Err(err.clone());
    }
    Ok(loader.into_documents())
}

fn split_yaml_documents(content: &str) -> Vec<(usize, &str)> {
    let mut chunks = Vec::new();
    let mut chunk_start = 0usize;
    let mut chunk_line_offset = 0usize;
    let mut pos = 0usize;

    for (current_line, raw_line) in content.split_inclusive('\n').enumerate() {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        let is_sep =
            trimmed == "---" || trimmed.starts_with("--- ") || trimmed.starts_with("---\t");
        if is_sep && pos > chunk_start {
            chunks.push((chunk_line_offset, &content[chunk_start..pos]));
            chunk_start = pos + raw_line.len();
            chunk_line_offset = current_line + 1;
        } else if is_sep && pos == chunk_start {
            chunk_start = pos + raw_line.len();
            chunk_line_offset = current_line + 1;
        }
        pos += raw_line.len();
    }
    if chunk_start < content.len() {
        chunks.push((chunk_line_offset, &content[chunk_start..]));
    }
    chunks
}

fn convert_marked_yaml(node: &MarkedYaml<'_>, line_offset: usize, depth: usize) -> YamlValue {
    if depth > MAX_YAML_DEPTH {
        return YamlValue::Null;
    }
    let node_line = node.span.start.line().max(1) + line_offset;
    match &node.data {
        YamlData::Value(scalar) => scalar_to_yaml(scalar),
        YamlData::Representation(raw, _, _) => YamlValue::String(raw.to_string()),
        YamlData::Tagged(_, inner) => convert_marked_yaml(inner, line_offset, depth + 1),
        YamlData::Sequence(seq) => {
            let items = seq
                .iter()
                .map(|item| YamlSeqItem {
                    line: item.span.start.line().max(1) + line_offset,
                    value: convert_marked_yaml(item, line_offset, depth + 1),
                })
                .collect();
            YamlValue::Seq(YamlSeq {
                line: node_line,
                items,
            })
        }
        YamlData::Mapping(map) => {
            let mut entries: IndexMap<String, YamlEntry> = IndexMap::new();
            for (k, v) in map {
                let key_str = marked_key_to_string(k);
                let key_line = k.span.start.line().max(1) + line_offset;
                if key_str == "<<" {
                    let merged = convert_marked_yaml(v, line_offset, depth + 1);
                    apply_yaml_merge(&mut entries, merged);
                    continue;
                }
                let val = convert_marked_yaml(v, line_offset, depth + 1);
                entries.insert(
                    key_str,
                    YamlEntry {
                        key_line,
                        value: val,
                    },
                );
            }
            YamlValue::Map(YamlMap {
                line: node_line,
                entries,
            })
        }
        YamlData::Alias(_) | YamlData::BadValue => YamlValue::Null,
    }
}

fn apply_yaml_merge(entries: &mut IndexMap<String, YamlEntry>, merged: YamlValue) {
    match merged {
        YamlValue::Map(map) => {
            for (k, entry) in map.entries {
                entries.entry(k).or_insert(entry);
            }
        }
        YamlValue::Seq(seq) => {
            for item in seq.items {
                if let YamlValue::Map(map) = item.value {
                    for (k, entry) in map.entries {
                        entries.entry(k).or_insert(entry);
                    }
                }
            }
        }
        _ => {}
    }
}

fn scalar_to_yaml(scalar: &Scalar<'_>) -> YamlValue {
    match scalar {
        Scalar::Null => YamlValue::Null,
        Scalar::Boolean(b) => YamlValue::Bool(*b),
        Scalar::Integer(i) => YamlValue::Int(*i),
        Scalar::FloatingPoint(f) => YamlValue::Float(f.into_inner()),
        Scalar::String(s) => YamlValue::String(s.to_string()),
    }
}

fn marked_key_to_string(key: &MarkedYaml<'_>) -> String {
    match &key.data {
        YamlData::Value(scalar) => match scalar {
            Scalar::Null => "null".to_owned(),
            Scalar::Boolean(b) => b.to_string(),
            Scalar::Integer(i) => i.to_string(),
            Scalar::FloatingPoint(f) => format_js_float(f.into_inner()),
            Scalar::String(s) => s.to_string(),
        },
        YamlData::Representation(raw, _, _) => raw.to_string(),
        YamlData::Tagged(_, inner) => marked_key_to_string(inner),
        _ => String::new(),
    }
}

fn ingest_yaml_doc(
    rel: &str,
    val: YamlValue,
    end_line: usize,
    summary: &mut K8sFileSummary,
    objects: &mut Vec<K8sObject>,
) {
    match val {
        YamlValue::Map(map) => extract_k8s_object(rel, map, end_line, summary, objects),
        YamlValue::Null => {}
        _ => summary.other += 1,
    }
}

fn extract_k8s_object(
    rel: &str,
    map: YamlMap,
    end_line: usize,
    summary: &mut K8sFileSummary,
    objects: &mut Vec<K8sObject>,
) {
    let Some(kind) = map
        .get("kind")
        .and_then(YamlValue::as_str)
        .map(str::to_owned)
    else {
        summary.other += 1;
        return;
    };
    let Some(api_version) = map
        .get("apiVersion")
        .and_then(YamlValue::as_str)
        .map(str::to_owned)
    else {
        summary.other += 1;
        return;
    };

    if kind.ends_with("List")
        && let Some(YamlValue::Seq(seq)) = map.get("items")
    {
        let items = seq.items.clone();
        for item in items {
            if let YamlValue::Map(item_map) = item.value {
                extract_k8s_object(rel, item_map, end_line, summary, objects);
            }
        }
        return;
    }

    let metadata = map.get("metadata").and_then(YamlValue::as_map);
    let name = metadata
        .and_then(|m| m.get("name"))
        .and_then(YamlValue::as_str)
        .map(str::to_owned)
        .or_else(|| {
            metadata
                .and_then(|m| m.get("generateName"))
                .and_then(YamlValue::as_str)
                .map(|prefix| format!("{prefix}*"))
        })
        .unwrap_or_else(|| "(unnamed)".to_owned());
    let namespace = metadata
        .and_then(|m| m.get("namespace"))
        .and_then(YamlValue::as_str)
        .unwrap_or("default")
        .to_owned();
    let start_line = map.line.max(1);
    let id = format!("{kind}/{namespace}/{name}");

    objects.push(K8sObject {
        kind,
        api_version,
        name,
        namespace,
        id,
        file: rel.to_owned(),
        range: LineRange::new(start_line, end_line.max(start_line)),
        data: map,
    });
    summary.objects += 1;
}

fn yaml_value_to_json(val: &YamlValue) -> serde_json::Value {
    match val {
        YamlValue::Null | YamlValue::Unknown { .. } => serde_json::Value::Null,
        YamlValue::Bool(b) => serde_json::Value::Bool(*b),
        YamlValue::Int(i) => serde_json::Value::Number((*i).into()),
        YamlValue::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        YamlValue::String(s) => serde_json::Value::String(s.clone()),
        YamlValue::Seq(seq) => serde_json::Value::Array(
            seq.items
                .iter()
                .map(|item| yaml_value_to_json(&item.value))
                .collect(),
        ),
        YamlValue::Map(map) => {
            let mut obj = serde_json::Map::new();
            for (k, entry) in &map.entries {
                obj.insert(k.clone(), yaml_value_to_json(&entry.value));
            }
            serde_json::Value::Object(obj)
        }
    }
}

fn format_js_float(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        #[expect(clippy::cast_possible_truncation, reason = "bounded integral float")]
        let i = f as i64;
        i.to_string()
    } else {
        f.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    #[test]
    fn parses_multidoc_and_list_manifests_with_line_numbers() {
        let src = fs::read_to_string(fixtures_dir().join("k8s/manifests.yaml"))
            .expect("read manifests.yaml");
        let mut out = K8sScanResult::default();
        parse_k8s_yaml_content("k8s/manifests.yaml", &src, &mut out);

        assert_eq!(out.files.len(), 1);
        assert!(out.files[0].errors.is_empty(), "{:?}", out.files[0].errors);
        assert_eq!(out.objects.len(), 11);
        assert_eq!(out.objects[0].id, "Pod/prod/bad-pod");
        assert_eq!(out.objects[0].range.start, 1);
        assert_eq!(out.objects[3].id, "Deployment/kube-system/tiller-deploy");

        let spec = out.objects[0]
            .data
            .get("spec")
            .and_then(YamlValue::as_map)
            .expect("spec map");
        assert_eq!(spec.line_of(Some("hostNetwork"), 1), 7);
    }

    #[test]
    fn resolves_yaml_anchors_and_merge_keys() {
        let src = fs::read_to_string(fixtures_dir().join("k8s/anchor_merge.yml"))
            .expect("read anchor_merge.yml");
        let mut out = K8sScanResult::default();
        parse_k8s_yaml_content("k8s/anchor_merge.yml", &src, &mut out);

        assert_eq!(out.objects.len(), 1);
        let pod = &out.objects[0];
        assert_eq!(pod.id, "Pod/isolated/merged-pod");
        let sc = pod
            .data
            .get("spec")
            .and_then(YamlValue::as_map)
            .and_then(|s| s.get("containers"))
            .and_then(YamlValue::as_seq)
            .and_then(|seq| seq.items.first())
            .and_then(|item| item.value.as_map())
            .and_then(|c| c.get("securityContext"))
            .and_then(YamlValue::as_map)
            .expect("merged securityContext");
        assert_eq!(
            sc.get("allowPrivilegeEscalation"),
            Some(&YamlValue::Bool(false))
        );
        assert_eq!(sc.get("runAsNonRoot"), Some(&YamlValue::Bool(true)));
        assert_eq!(
            sc.get("readOnlyRootFilesystem"),
            Some(&YamlValue::Bool(true))
        );
    }

    #[test]
    fn recovers_valid_docs_and_records_errors_in_malformed_yaml() {
        let src = fs::read_to_string(fixtures_dir().join("edge_cases/malformed.yaml"))
            .expect("read malformed.yaml");
        let mut out = K8sScanResult::default();
        parse_k8s_yaml_content("edge_cases/malformed.yaml", &src, &mut out);

        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.objects[0].id, "Pod/edge/valid-before-bad");
        assert_eq!(out.files[0].errors.len(), 1);
        assert!(
            out.files[0].errors[0].line >= 12,
            "error line: {:?}",
            out.files[0].errors[0]
        );
    }

    #[test]
    fn classifies_helm_cloudformation_and_kustomize() {
        let mut out = K8sScanResult::default();
        for rel in [
            "edge_cases/helm_chart/Chart.yaml",
            "edge_cases/helm_chart/templates/deploy.yaml",
            "edge_cases/cfn.yaml",
            "edge_cases/kustomization.yaml",
        ] {
            let src = fs::read_to_string(fixtures_dir().join(rel)).expect(rel);
            parse_k8s_yaml_content(rel, &src, &mut out);
        }

        assert_eq!(out.helm_charts, vec!["edge_cases/helm_chart/Chart.yaml"]);
        assert_eq!(out.cloud_formation, vec!["edge_cases/cfn.yaml"]);
        assert_eq!(out.kustomizations, vec!["edge_cases/kustomization.yaml"]);
        assert!(
            out.files[1]
                .skipped
                .as_deref()
                .is_some_and(|s| s.starts_with("Helm"))
        );
        assert!(
            out.files[2]
                .skipped
                .as_deref()
                .is_some_and(|s| s.starts_with("CloudFormation"))
        );
        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.objects[0].kind, "Kustomization");
    }

    #[test]
    fn parses_yaml_to_json_for_yamldecode() {
        let val = parse_yaml_to_json("a: 1\nb:\n  - true\n  - hello\n").expect("yamldecode");
        assert_eq!(val["a"], serde_json::json!(1));
        assert_eq!(val["b"][0], serde_json::json!(true));
        assert_eq!(val["b"][1], serde_json::json!(("hello")));
    }
}
