//! Atomic run/map state persistence, domain newtypes, and path confinement.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Subdirectory under a repository root where review runs are stored.
pub const RUNS_DIR_NAME: &str = ".potato-review";

/// Subdirectory under a repository root where attack-surface maps are stored.
pub const MAPS_DIR_NAME: &str = ".potato-map";

/// Strongly typed review run identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(String);

impl RunId {
    /// Creates a new [`RunId`] after validating it is non-empty.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, StateError> {
        let s = raw.into();
        if s.trim().is_empty() {
            return Err(StateError::InvalidId("run id must not be empty"));
        }
        Ok(Self(s))
    }

    /// Generates a new unique timestamp-and-sequence [`RunId`].
    #[must_use]
    pub fn generate(prefix: &str) -> Self {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        Self(format!("{prefix}-{millis}-{seq}"))
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strongly typed 1-based positive integer finding identifier (matching MCP `inputSchema`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FindingId(u64);

impl FindingId {
    /// Creates a new positive [`FindingId`] (`>= 1`).
    pub fn try_new(raw: u64) -> Result<Self, StateError> {
        if raw == 0 {
            return Err(StateError::InvalidId("finding id must be >= 1"));
        }
        Ok(Self(raw))
    }

    /// Returns the underlying integer identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strongly typed 1-based positive integer entry-point identifier (matching MCP `inputSchema`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntrypointId(u64);

impl EntrypointId {
    /// Creates a new positive [`EntrypointId`] (`>= 1`).
    pub fn try_new(raw: u64) -> Result<Self, StateError> {
        if raw == 0 {
            return Err(StateError::InvalidId("entrypoint id must be >= 1"));
        }
        Ok(Self(raw))
    }

    /// Returns the underlying integer identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for EntrypointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strongly typed attack-surface-map entry-point identifier (e.g. `EP-1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MapEntrypointId(String);

impl MapEntrypointId {
    /// Creates a new [`MapEntrypointId`] after validating it is non-empty.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, StateError> {
        let s = raw.into();
        if s.trim().is_empty() {
            return Err(StateError::InvalidId("map entrypoint id must not be empty"));
        }
        Ok(Self(s))
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MapEntrypointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Review run mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// Diff/changes review against a base ref (wire value `"base"`).
    #[serde(alias = "changes")]
    Base,
    /// Whole-repository security scan.
    Repository,
}

impl RunMode {
    /// Returns the wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Repository => "repository",
        }
    }
}

/// Lifecycle state of a file under review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// Not yet started.
    #[default]
    Pending,
    /// Currently being reviewed.
    InProgress,
    /// Review submitted cleanly.
    Done,
    /// Review failed.
    Failed,
    /// Review timed out.
    Timeout,
    /// File skipped.
    Skipped,
}

impl FileStatus {
    /// Returns the wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
            Self::Skipped => "skipped",
        }
    }
}

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Critical severity.
    Critical,
    /// High severity.
    High,
    /// Medium severity.
    Medium,
    /// Low severity.
    Low,
    /// Informational.
    Info,
}

impl Severity {
    /// All severities in descending order.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    /// Parses a case-insensitive severity string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "info" | "informational" => Some(Self::Info),
            _ => None,
        }
    }

    /// Returns the lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// Maps severity to SARIF 2.1.0 level.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

/// Errors returned by state persistence and path confinement.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Invalid domain identifier.
    #[error("{0}")]
    InvalidId(&'static str),
    /// Run folder is missing or invalid.
    #[error("{0}")]
    InvalidRun(String),
    /// Path escapes the repository root.
    #[error("path escapes repository root: {0}")]
    PathEscape(String),
    /// Requested file is not part of the run.
    #[error("{0}")]
    UnknownFile(String),
    /// Underlying I/O error.
    #[error("state I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization error.
    #[error("state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Tracked file entry inside a [`RunState`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Normalized repo-relative path (`/` separated).
    pub path: String,
    /// Unit identifier (slug of path).
    pub unit: String,
    /// Current status.
    pub status: FileStatus,
    /// Optional git change status (`M`, `A`, `D`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    /// Optional batch name this file is assigned to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<String>,
    /// Optional summary recorded on `file_submit` or reason on `file_fail`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Last updated ISO-8601 timestamp.
    pub updated_at: String,
}

/// Batch assignment inside a [`RunState`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchRecord {
    /// Batch name (e.g. `batch-1`).
    pub name: String,
    /// Assigned repo-relative file paths.
    pub files: Vec<String>,
    /// Current status (`pending`, `running`, `done`, `failed`).
    pub status: String,
    /// Number of wake/retry attempts.
    #[serde(default)]
    pub attempts: u32,
}

/// Selection metadata for repository scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionRecord {
    /// Method used (`quick`, `deep`, `manual`).
    pub method: String,
    /// Selected repo-relative file paths.
    pub files: Vec<String>,
    /// Timestamp of selection.
    pub at: String,
}

/// Persistent state of a review or scan run (`run.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunState {
    /// Unique run identifier.
    pub id: RunId,
    /// Absolute path to the run directory.
    pub dir: String,
    /// Absolute path to the repository root.
    pub repo: String,
    /// Review mode.
    pub mode: RunMode,
    /// Base git ref (for changes reviews).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Human-readable scope label.
    pub base_label: String,
    /// HEAD commit hash.
    pub head: String,
    /// Creation timestamp (ISO-8601 UTC).
    pub created_at: String,
    /// Tracked files in deterministic sorted order.
    pub files: Vec<FileEntry>,
    /// Skipped file paths.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Planned batches.
    #[serde(default)]
    pub batches: Vec<BatchRecord>,
    /// Selection record for repository scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SelectionRecord>,
    /// Whether entry points have been submitted/locked.
    #[serde(default)]
    pub entrypoints_submitted: bool,
    /// Optional summary from `entrypoints_submit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoints_summary: Option<String>,
    /// Recorded scan notes from `scan_record`.
    #[serde(default)]
    pub scan_notes: Vec<serde_json::Value>,
    /// Scan strategy (`depth`, `quick`, `entry-points`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    /// Maximum files limit configured for this run/scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<usize>,
    /// Maximum parallel sub-agents configured for this scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel: Option<usize>,
    /// Whether `reset_file(unfinished: true)` has already planned a retry pass.
    #[serde(default)]
    pub retry_planned: bool,
    /// Findings dropped via `findings_delete` with an explicit `reason`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_findings: Vec<serde_json::Value>,
}

/// A single security finding recorded for a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRecord {
    /// Finding ID (e.g. `F-1`).
    pub id: FindingId,
    /// Repo-relative file path.
    pub file: String,
    /// Short finding title.
    pub title: String,
    /// Severity level.
    pub severity: Severity,
    /// Confidence level (`high`, `medium`, `low`).
    pub confidence: String,
    /// 1-based line number of the sink/issue.
    pub line: u32,
    /// Numeric CWE identifier (e.g. `89`).
    pub cwe_id: u32,
    /// Short summary.
    pub summary: String,
    /// Source description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Sink description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<String>,
    /// Security impact description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    /// Remediation guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Whether the finding is in the changed lines.
    #[serde(default)]
    pub in_change: bool,
    /// Extra fields preserved from caller input.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Per-file unit state (`units/<unit>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitState {
    /// Repo-relative file path.
    pub path: String,
    /// Current status.
    pub status: FileStatus,
    /// Findings recorded for this file.
    pub findings: Vec<FindingRecord>,
    /// Next finding sequence number.
    #[serde(default = "default_one")]
    pub next_finding_seq: u32,
    /// Optional review summary or failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Last updated ISO-8601 timestamp.
    pub updated_at: String,
}

const fn default_one() -> u32 {
    1
}

/// Entry-point record stored in `entrypoints.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrypointRecord {
    /// Entry-point ID (e.g. `EP-1`).
    pub id: EntrypointId,
    /// Repo-relative file path.
    pub file: String,
    /// 1-based line number.
    #[serde(default)]
    pub line: u32,
    /// Kind (`http`, `rpc`, `cli`, `queue`, `cron`, `event`, etc.).
    pub kind: String,
    /// Trigger or route name.
    pub name: String,
    /// Handler symbol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// Exposure (`public`, `authenticated`, `internal`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<String>,
    /// Optional notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Persistent entry-points store (`entrypoints.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntrypointsStore {
    /// Status (`open` or `submitted`).
    pub status: String,
    /// Stored entry points in deterministic order.
    pub items: Vec<EntrypointRecord>,
    /// Next sequence number.
    #[serde(default = "default_one")]
    pub next_seq: u32,
    /// Last updated ISO-8601 timestamp.
    pub updated_at: String,
}

/// Attack-surface-map entry point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapEntrypoint {
    /// Entry-point ID (e.g. `EP-1`).
    pub id: MapEntrypointId,
    /// Kind (`route`, `server_action`, `webhook`, `job`, `admin_page`, `rpc`, `ws`, `upload`, `llm_tool`, `client_db_access`).
    pub kind: String,
    /// Trigger (e.g. `POST /api/login`).
    pub trigger: String,
    /// Exposure (`public`, `authenticated`, `internal`).
    pub exposure: String,
    /// Handler location (`file:line`).
    pub handler: String,
    /// Optional registration location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<String>,
    /// Optional mount prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
}

/// Attack-surface-map batch plan entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapBatch {
    /// Batch name.
    pub name: String,
    /// Entry-point IDs in this batch.
    pub ids: Vec<String>,
    /// Related files.
    pub files: Vec<String>,
    /// Status (`pending`, `running`, `done`, `gave_up`).
    pub status: String,
    /// Wake attempts.
    #[serde(default)]
    pub attempts: u32,
}

/// Attack-surface-map plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapPlan {
    /// Batches for sub-agents.
    pub batches: Vec<MapBatch>,
    /// Entry-point IDs kept in the main batch.
    pub main: Vec<String>,
    /// Creation timestamp.
    pub created_at: String,
}

/// Persistent attack-surface-map state (`map.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapState {
    /// Unique map ID.
    pub id: RunId,
    /// Absolute path to the map directory.
    pub dir: String,
    /// Absolute path to the repository root.
    pub repo: String,
    /// HEAD commit hash.
    pub commit: String,
    /// Scope label.
    pub scope: String,
    /// Creation timestamp.
    pub created_at: String,
    /// Discovered entry points.
    #[serde(default)]
    pub entry_points: Vec<MapEntrypoint>,
    /// Known guards.
    #[serde(default)]
    pub guards: Vec<serde_json::Value>,
    /// Known principals.
    #[serde(default)]
    pub principals: Vec<serde_json::Value>,
    /// Role model entries.
    #[serde(default)]
    pub role_model: Vec<serde_json::Value>,
    /// Privileged clients.
    #[serde(default)]
    pub privileged_clients: Vec<serde_json::Value>,
    /// Next entry-point sequence number.
    #[serde(default = "default_one")]
    pub next_ep_seq: u32,
    /// Review plan (populated by `map_plan`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<MapPlan>,
    /// Submitted authorization rows keyed by entry-point ID.
    #[serde(default)]
    pub rows: BTreeMap<String, serde_json::Value>,
    /// Submitted finding candidates.
    #[serde(default)]
    pub candidates: Vec<serde_json::Value>,
    /// Entry points explicitly reported as not reviewed.
    #[serde(default)]
    pub not_reviewed: Vec<serde_json::Value>,
    /// Repository files read during map review.
    #[serde(default)]
    pub read_files: Vec<String>,
    /// Submitted notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Returns the current UTC timestamp formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SS.sssZ`).
#[must_use]
pub fn utc_now_iso8601() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();

    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Strips Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) for clean display and comparison.
#[must_use]
pub fn strip_windows_verbatim_str(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Canonicalizes `path` and strips any Windows verbatim prefix (`\\?\`).
pub fn clean_canonical_path(path: &Path) -> Result<PathBuf, std::io::Error> {
    let canonical = fs::canonicalize(path)?;
    Ok(match canonical.to_str() {
        Some(s) => PathBuf::from(strip_windows_verbatim_str(s)),
        None => canonical,
    })
}

/// Normalizes a repo-relative path to use `/` separators without leading `./`.
#[must_use]
pub fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    replaced
        .strip_prefix("./")
        .unwrap_or(&replaced)
        .trim_start_matches('/')
        .to_owned()
}

/// Converts a repo-relative path into a filesystem-safe unit slug.
#[must_use]
pub fn unit_slug(rel_path: &str) -> String {
    let mut out = String::with_capacity(rel_path.len());
    for ch in rel_path.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "root".to_owned()
    } else {
        out
    }
}

/// Confines a relative or absolute candidate path strictly within `repo_root`.
///
/// Rejects `..` traversal and symlink escapes.
pub fn confine_path(repo_root: &Path, candidate: &str) -> Result<PathBuf, StateError> {
    let canonical_root = clean_canonical_path(repo_root)?;
    let cleaned_candidate = strip_windows_verbatim_str(candidate);
    let rel = Path::new(&cleaned_candidate);
    if rel.is_absolute() {
        let canonical =
            clean_canonical_path(rel).map_err(|_| StateError::PathEscape(candidate.to_owned()))?;
        if canonical.starts_with(&canonical_root) {
            return Ok(canonical);
        }
        return Err(StateError::PathEscape(candidate.to_owned()));
    }

    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(StateError::PathEscape(candidate.to_owned()));
        }
    }

    let joined = canonical_root.join(rel);
    if joined.exists() {
        let canonical = clean_canonical_path(&joined)?;
        if !canonical.starts_with(&canonical_root) {
            return Err(StateError::PathEscape(candidate.to_owned()));
        }
        Ok(canonical)
    } else {
        Ok(joined)
    }
}

/// Atomically writes a JSON value to `path` via a temp file in the same directory + rename.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), StateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    tmp.write_all(&bytes)?;
    tmp.write_all(b"\n")?;
    tmp.flush()?;
    tmp.persist(path).map_err(|e| StateError::Io(e.error))?;
    Ok(())
}

/// Atomically writes UTF-8 text to `path` via temp file + rename.
pub fn write_text_atomic(path: &Path, content: &str) -> Result<(), StateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_bytes())?;
    tmp.flush()?;
    tmp.persist(path).map_err(|e| StateError::Io(e.error))?;
    Ok(())
}

/// Loads and validates a [`RunState`] from a run directory.
pub fn load_run(run_dir: &str) -> Result<RunState, StateError> {
    let dir = Path::new(run_dir);
    if !dir.is_absolute() {
        return Err(StateError::InvalidRun(format!(
            "run must be the absolute run folder start_review returned; got {run_dir}."
        )));
    }
    let run_file = dir.join("run.json");
    if !run_file.is_file() {
        return Err(StateError::InvalidRun(format!(
            "No review run at {run_dir}: start one with start_review or start_scan and pass the run it returns."
        )));
    }
    let text = fs::read_to_string(&run_file)?;
    let state: RunState = serde_json::from_str(&text)?;
    Ok(state)
}

/// Saves a [`RunState`] atomically to `<run.dir>/run.json`.
pub fn save_run(state: &RunState) -> Result<(), StateError> {
    let path = Path::new(&state.dir).join("run.json");
    write_json_atomic(&path, state)
}

/// Loads a per-file [`UnitState`], creating an empty pending one if not yet written.
pub fn load_unit(run: &RunState, rel_path: &str) -> Result<UnitState, StateError> {
    let entry = find_file_entry(run, rel_path)?;
    let path = Path::new(&run.dir)
        .join("units")
        .join(format!("{}.json", entry.unit));
    if path.is_file() {
        let text = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    } else {
        Ok(UnitState {
            path: entry.path.clone(),
            status: entry.status,
            findings: Vec::new(),
            next_finding_seq: 1,
            summary: entry.summary.clone(),
            updated_at: entry.updated_at.clone(),
        })
    }
}

/// Saves a per-file [`UnitState`] atomically.
pub fn save_unit(run: &RunState, unit: &UnitState) -> Result<(), StateError> {
    let slug = unit_slug(&unit.path);
    let path = Path::new(&run.dir)
        .join("units")
        .join(format!("{slug}.json"));
    write_json_atomic(&path, unit)
}

/// Finds a tracked [`FileEntry`] by normalized path or unit slug.
pub fn find_file_entry<'a>(run: &'a RunState, raw: &str) -> Result<&'a FileEntry, StateError> {
    let norm = normalize_rel_path(raw);
    run.files
        .iter()
        .find(|f| f.path == norm || f.unit == norm)
        .ok_or_else(|| {
            let preview: Vec<&str> = run.files.iter().take(20).map(|f| f.path.as_str()).collect();
            let suffix = if run.files.len() > 20 { ", ..." } else { "" };
            StateError::UnknownFile(format!(
                "{raw} is not a file of this review. Its files: {}{suffix}.",
                preview.join(", ")
            ))
        })
}

/// Loads the run's [`EntrypointsStore`], creating an empty open store if absent.
pub fn load_entrypoints(run: &RunState) -> Result<EntrypointsStore, StateError> {
    let path = Path::new(&run.dir).join("entrypoints.json");
    if path.is_file() {
        let text = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    } else {
        Ok(EntrypointsStore {
            status: if run.entrypoints_submitted {
                "submitted".to_owned()
            } else {
                "open".to_owned()
            },
            items: Vec::new(),
            next_seq: 1,
            updated_at: run.created_at.clone(),
        })
    }
}

/// Saves the run's [`EntrypointsStore`] atomically.
pub fn save_entrypoints(run: &RunState, store: &EntrypointsStore) -> Result<(), StateError> {
    let path = Path::new(&run.dir).join("entrypoints.json");
    write_json_atomic(&path, store)
}

/// Loads a [`MapState`] from a map directory.
pub fn load_map(map_dir: &str) -> Result<MapState, StateError> {
    let dir = Path::new(map_dir);
    if !dir.is_absolute() {
        return Err(StateError::InvalidRun(format!(
            "map must be the absolute map folder map_start returned; got {map_dir}."
        )));
    }
    let map_file = dir.join("map.json");
    if !map_file.is_file() {
        return Err(StateError::InvalidRun(format!(
            "No attack-surface map at {map_dir}: start one with map_start."
        )));
    }
    let text = fs::read_to_string(&map_file)?;
    Ok(serde_json::from_str(&text)?)
}

/// Saves a [`MapState`] atomically to `<map.dir>/map.json`.
pub fn save_map(state: &MapState) -> Result<(), StateError> {
    let path = Path::new(&state.dir).join("map.json");
    write_json_atomic(&path, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_json_roundtrip_and_confinement() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let nested = tmp.path().join("src");
        fs::create_dir_all(&nested).expect("mkdir");
        let file = nested.join("app.rs");
        fs::write(&file, "fn main() {}\n").expect("write");

        let confined = confine_path(tmp.path(), "src/app.rs").expect("confine");
        assert!(confined.ends_with("src/app.rs"));

        let err = confine_path(tmp.path(), "../etc/passwd").expect_err("must reject traversal");
        assert!(matches!(err, StateError::PathEscape(_)));

        let run_dir = tmp.path().join(RUNS_DIR_NAME).join("run-1");
        let run = RunState {
            id: RunId::try_new("run-1").expect("id"),
            dir: run_dir.to_string_lossy().into_owned(),
            repo: tmp.path().to_string_lossy().into_owned(),
            mode: RunMode::Base,
            base: Some("HEAD~1".to_owned()),
            base_label: "HEAD~1..HEAD".to_owned(),
            head: "deadbeef".to_owned(),
            created_at: utc_now_iso8601(),
            files: Vec::new(),
            skipped: Vec::new(),
            batches: Vec::new(),
            selection: None,
            entrypoints_submitted: false,
            entrypoints_summary: None,
            scan_notes: Vec::new(),
            strategy: None,
            max_files: None,
            parallel: None,
            retry_planned: false,
            dropped_findings: Vec::new(),
        };
        save_run(&run).expect("save_run");
        let loaded = load_run(&run.dir).expect("load_run");
        assert_eq!(loaded.id, run.id);
        assert_eq!(loaded.mode, RunMode::Base);
        assert_ne!(RunId::generate("rev"), RunId::generate("rev"));
        assert_eq!(strip_windows_verbatim_str(r"\\?\C:\repo"), r"C:\repo");
    }
}
