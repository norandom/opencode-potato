//! Review lifecycle, whole-repo scan, and batch dispatch workflow module.
//!
//! Registers: `start_review`, `review_status`, `reset_file`, `start_scan`,
//! `select_files`, `dispatch`, `batch_instructions`, `scan_record`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use mcp_core::{McpError, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::git;
use crate::records::parse_finding_for_tool;
use crate::schemas::tool_def;
use crate::spawn_blocking_tool;
use crate::state::{
    BatchRecord, FileEntry, FileStatus, FindingId, RUNS_DIR_NAME, RunId, RunMode, RunState,
    SelectionRecord, find_file_entry, load_run, load_unit, normalize_rel_path, save_run, save_unit,
    unit_slug, utc_now_iso8601,
};

/// Default batch size for parallel sub-agent dispatch.
const DEFAULT_BATCH_SIZE: usize = 8;
/// Default max files limit for reviews and depth scans.
const DEFAULT_MAX_FILES: usize = 40;
/// Default concurrency limit for scan sub-agents.
const DEFAULT_PARALLEL: usize = 4;

/// Workflow registering the 8 review/scan lifecycle tools.
#[derive(Debug, Default)]
pub struct ReviewWorkflow;

impl Workflow for ReviewWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(tool_def("start_review"), |args| {
            spawn_blocking_tool(args, handle_start_review)
        });
        registry.register(tool_def("review_status"), |args| {
            spawn_blocking_tool(args, handle_review_status)
        });
        registry.register(tool_def("reset_file"), |args| {
            spawn_blocking_tool(args, handle_reset_file)
        });
        registry.register(tool_def("start_scan"), |args| {
            spawn_blocking_tool(args, handle_start_scan)
        });
        registry.register(tool_def("select_files"), |args| {
            spawn_blocking_tool(args, handle_select_files)
        });
        registry.register(tool_def("dispatch"), |args| {
            spawn_blocking_tool(args, handle_dispatch)
        });
        registry.register(tool_def("batch_instructions"), |args| {
            spawn_blocking_tool(args, handle_batch_instructions)
        });
        registry.register(tool_def("scan_record"), |args| {
            spawn_blocking_tool(args, handle_scan_record)
        });
    }
}

fn require_str<'a>(tool: &str, args: &'a Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(tool, format!("Missing required string parameter: {key}"))
        })
}

fn build_batches(files: &[String], batch_size: usize, prefix: &str) -> Vec<BatchRecord> {
    let size = batch_size.max(1);
    files
        .chunks(size)
        .enumerate()
        .map(|(i, chunk)| BatchRecord {
            name: format!("{prefix}-{}", i + 1),
            files: chunk.to_vec(),
            status: "pending".to_owned(),
            attempts: 0,
        })
        .collect()
}

fn parse_path_filters(args: &Value) -> Vec<String> {
    args.get("paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(normalize_rel_path)
                .map(|p| p.trim_end_matches('/').to_owned())
                .filter(|p| !p.is_empty() && p != ".")
                .collect()
        })
        .unwrap_or_default()
}

fn matches_path_filters(rel_path: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|prefix| {
        rel_path == prefix
            || rel_path
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn resolve_review_base(repo_path: &Path, args: &Value) -> Result<String, McpError> {
    if let Some(base) = args
        .get("base")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Ok(base.to_owned());
    }
    let mode = args.get("mode").and_then(Value::as_str).unwrap_or("auto");
    match mode {
        "uncommitted" => Ok("HEAD".to_owned()),
        "last-commit" | "branch" => Ok("HEAD~1".to_owned()),
        "base" => Err(McpError::invalid_arguments(
            "start_review",
            "mode \"base\" requires the base parameter",
        )),
        "auto" => {
            if let Ok(uncommitted) = git::diff_name_status(repo_path, "HEAD")
                && !uncommitted.is_empty()
            {
                return Ok("HEAD".to_owned());
            }
            Ok("HEAD~1".to_owned())
        }
        other => Err(McpError::invalid_arguments(
            "start_review",
            format!("Invalid mode: {other}"),
        )),
    }
}

fn handle_start_review(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "start_review";
    let repo_raw = require_str(TOOL, args, "repo")?;
    let repo_path = git::top_level(Path::new(repo_raw))
        .map_err(|e| McpError::execution(format!("Not a git repository ({repo_raw}): {e}")))?;
    let base = resolve_review_base(&repo_path, args)?;
    let path_filters = parse_path_filters(args);
    let max_files = args
        .get("max_files")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_MAX_FILES, |v| v.clamp(1, 200));

    let head = git::head_commit(&repo_path);
    let changed = git::diff_name_status(&repo_path, &base)
        .map_err(|e| McpError::execution(format!("git diff failed for base {base}: {e}")))?;

    let now = utc_now_iso8601();
    let run_id = RunId::generate("rev");
    let run_dir = repo_path.join(RUNS_DIR_NAME).join(run_id.as_str());

    let mut files = Vec::new();
    let mut skipped = Vec::new();
    for ch in changed {
        if !matches_path_filters(&ch.path, &path_filters) {
            continue;
        }
        if ch.status == "D" {
            skipped.push(ch.path);
            continue;
        }
        if files.len() >= max_files {
            skipped.push(ch.path);
            continue;
        }
        files.push(FileEntry {
            unit: unit_slug(&ch.path),
            path: ch.path,
            status: FileStatus::Pending,
            change: Some(ch.status),
            batch: None,
            summary: None,
            updated_at: now.clone(),
        });
    }

    let file_paths: Vec<String> = files.iter().map(|f| f.path.clone()).collect();
    let batches = build_batches(&file_paths, DEFAULT_BATCH_SIZE, "batch");
    for b in &batches {
        for f in &mut files {
            if b.files.contains(&f.path) {
                f.batch = Some(b.name.clone());
            }
        }
    }

    let scope = format!("{base}..HEAD");
    let state = RunState {
        id: run_id,
        dir: run_dir.to_string_lossy().into_owned(),
        repo: repo_path.to_string_lossy().into_owned(),
        mode: RunMode::Base,
        base: Some(base.clone()),
        base_label: scope.clone(),
        head: head.clone(),
        created_at: now,
        files,
        skipped: skipped.clone(),
        batches: batches.clone(),
        selection: None,
        entrypoints_submitted: false,
        entrypoints_summary: None,
        scan_notes: Vec::new(),
        strategy: None,
        max_files: Some(max_files),
        parallel: None,
        retry_planned: false,
        dropped_findings: Vec::new(),
    };
    save_run(&state).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Started changes review.\nrun: {}\nscope: {scope}\nfiles: {} ({} skipped)",
        state.dir,
        state.files.len(),
        skipped.len()
    );
    let structured = json!({
        "text": text,
        "run": state.dir,
        "scope": scope,
        "mode": state.mode.as_str(),
        "base": base,
        "head": head,
        "files": file_paths,
        "batches": batches,
        "skipped": skipped,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_review_status(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "review_status";
    let run_dir = require_str(TOOL, args, "run")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let mut done = 0usize;
    let mut in_progress = Vec::new();
    let mut pending = Vec::new();
    let mut failed = Vec::new();
    let mut timeout = Vec::new();
    let mut skipped = run.skipped.clone();

    for f in &run.files {
        match f.status {
            FileStatus::Done => done += 1,
            FileStatus::InProgress => in_progress.push(f.path.clone()),
            FileStatus::Pending => pending.push(f.path.clone()),
            FileStatus::Failed => failed.push(f.path.clone()),
            FileStatus::Timeout => timeout.push(f.path.clone()),
            FileStatus::Skipped => skipped.push(f.path.clone()),
        }
    }
    let total = run.files.len();
    let complete = pending.is_empty() && in_progress.is_empty();
    let text = format!(
        "Status: {done}/{total} done, {} in_progress, {} pending, {} failed, {} timeout, {} skipped",
        in_progress.len(),
        pending.len(),
        failed.len(),
        timeout.len(),
        skipped.len(),
    );
    let structured = json!({
        "text": text,
        "files": total,
        "done": done,
        "in_progress": in_progress,
        "pending": pending,
        "failed": failed,
        "timeout": timeout,
        "skipped": skipped,
        "complete": complete,
        "batches": run.batches,
    });
    Ok(ToolOutput::new(text, structured))
}

fn reset_unfinished_files(run: &mut RunState, now: &str) -> Result<ToolOutput, McpError> {
    if run.retry_planned {
        return Err(McpError::execution(
            "A retry pass was already planned for this run; a second retry is not allowed.",
        ));
    }
    let mut reset_paths = Vec::new();
    for entry in &mut run.files {
        if entry.status != FileStatus::Done {
            entry.status = FileStatus::Pending;
            entry.summary = None;
            now.clone_into(&mut entry.updated_at);
            reset_paths.push(entry.path.clone());
        }
    }
    for path in &reset_paths {
        let mut unit = load_unit(run, path).map_err(|e| McpError::execution(e.to_string()))?;
        unit.status = FileStatus::Pending;
        unit.summary = None;
        unit.findings.clear();
        now.clone_into(&mut unit.updated_at);
        save_unit(run, &unit).map_err(|e| McpError::execution(e.to_string()))?;
    }
    let batch_size = reset_paths.len().div_ceil(4).max(1);
    let retry_batches = build_batches(&reset_paths, batch_size, "potato-retry");
    for b in &retry_batches {
        for entry in &mut run.files {
            if b.files.contains(&entry.path) {
                entry.batch = Some(b.name.clone());
            }
        }
    }
    run.batches.extend(retry_batches.clone());
    run.retry_planned = true;
    save_run(run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Retry: {} file(s) back to pending across {} retry batch(es).",
        reset_paths.len(),
        retry_batches.len()
    );
    let structured = json!({
        "text": text,
        "files": reset_paths,
        "batches": retry_batches,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_reset_file(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "reset_file";
    let run_dir = require_str(TOOL, args, "run")?;
    let unfinished = args
        .get("unfinished")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let file_opt = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let now = utc_now_iso8601();

    if unfinished {
        return reset_unfinished_files(&mut run, &now);
    }

    let Some(file_raw) = file_opt else {
        return Err(McpError::invalid_arguments(
            TOOL,
            "Specify either file or unfinished: true",
        ));
    };

    let norm = normalize_rel_path(file_raw);
    let Some(entry) = run
        .files
        .iter_mut()
        .find(|f| f.path == norm || f.unit == norm)
    else {
        return Err(McpError::execution(format!(
            "{file_raw} is not a file of this review."
        )));
    };
    if entry.status == FileStatus::Done {
        return Err(McpError::execution(format!(
            "{} is already submitted and cannot be reset.",
            entry.path
        )));
    }
    entry.status = FileStatus::Pending;
    entry.summary = None;
    entry.updated_at.clone_from(&now);
    let canonical_path = entry.path.clone();

    let mut unit =
        load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;
    unit.status = FileStatus::Pending;
    unit.summary = None;
    unit.findings.clear();
    unit.updated_at = now;
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Reset {canonical_path} to pending.");
    let structured = json!({
        "text": text,
        "path": canonical_path,
        "status": "pending",
    });
    Ok(ToolOutput::new(text, structured))
}

fn parse_scan_strategy(args: &Value) -> Result<&'static str, McpError> {
    let raw_strategy = args
        .get("strategy")
        .and_then(Value::as_str)
        .unwrap_or("depth");
    match raw_strategy {
        "depth" | "deep" => Ok("depth"),
        "quick" | "precision" => Ok("quick"),
        "entry-points" => Ok("entry-points"),
        other => Err(McpError::invalid_arguments(
            "start_scan",
            format!("Invalid scan strategy: {other}"),
        )),
    }
}

/// Ask before a large repository review or an implicit partial depth pass.
fn scope_confirmation(strategy: &str, count: usize, filtered: bool, explicit_limit: bool) -> bool {
    strategy == "depth"
        && ((!filtered && count > 250) || (!explicit_limit && count > DEFAULT_MAX_FILES))
}

/// Describe the limits before consent. No selection has been made at this point.
fn scope_preview(
    state: &RunState,
    args: &Value,
    paths: &[String],
    tracked_total: usize,
) -> ToolOutput {
    let count = state.files.len();
    let strategy = state.strategy.as_deref().unwrap_or("depth");
    let max_files = state.max_files.unwrap_or(DEFAULT_MAX_FILES);
    let parallel = state.parallel.unwrap_or(DEFAULT_PARALLEL);
    let mut folders = BTreeMap::<&str, usize>::new();
    for file in &state.files {
        let top = file.path.split_once('/').map_or(".", |(top, _)| top);
        *folders.entry(top).or_default() += 1;
    }

    let mut adjustments = Vec::new();
    if strategy == "depth" {
        for (key, actual) in [("max_files", max_files), ("parallel", parallel)] {
            let Some(requested) = args.get(key) else {
                continue;
            };
            if requested.as_u64() != u64::try_from(actual).ok() {
                adjustments.push(format!("{key} requested {requested}, effective {actual}"));
            }
        }
    }
    let ask = !adjustments.is_empty()
        || scope_confirmation(
            strategy,
            count,
            !paths.is_empty(),
            args.get("max_files").and_then(Value::as_u64).is_some(),
        );
    let mut text = format!(
        "Started repository scan ({strategy}).\nrun: {}\nhead: {}\nGit-tracked files in scope: {count} of {tracked_total}.",
        state.dir, state.head
    );
    if !paths.is_empty() {
        let _ = write!(text, "\nRequested paths: {}", json!(paths));
    }
    if !folders.is_empty() {
        let _ = write!(text, "\nFiles by top-level folder: {}", json!(folders));
    }
    let mut estimate = format!("{count} files");
    if strategy == "depth" {
        let ceiling = count.min(max_files);
        estimate =
            format!("up to {ceiling} of {count} in scope. Reviewer concurrency limit: {parallel}.");
        if ceiling < count {
            let _ = write!(
                estimate,
                " Files in scope outside the depth pass: at least {}.",
                count - ceiling
            );
        }
        let _ = write!(text, "\nDepth estimate: {estimate}");
    }
    for adjustment in &adjustments {
        let _ = write!(text, "\nLimit adjusted: {adjustment}.");
    }
    if ask {
        text.push_str("\nASK FIRST: Confirm the scope, depth file limit and concurrency with the user before continuing.");
    }
    let structured = json!({
        "text": text,
        "run": state.dir,
        "scope": "repository",
        "mode": "repository",
        "strategy": strategy,
        "strategy_version": "depth v3",
        "head": state.head,
        "files": count,
        "eligible": count,
        "tracked_total": tracked_total,
        "outside_scope": tracked_total - count,
        "paths": paths,
        "skipped": 0,
        "max_files": max_files,
        "depth_limit": max_files,
        "parallel": parallel,
        "estimate": estimate,
        "adjustments": adjustments,
        "ask": ask,
        "folders": folders.keys().collect::<Vec<_>>(),
        "folder_counts": folders,
    });
    ToolOutput::new(text, structured)
}

fn handle_start_scan(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "start_scan";
    let repo_raw = require_str(TOOL, args, "repo")?;
    let repo_path = git::top_level(Path::new(repo_raw))
        .map_err(|e| McpError::execution(format!("Not a git repository ({repo_raw}): {e}")))?;
    let path_filters = parse_path_filters(args);
    let strategy = parse_scan_strategy(args)?;
    let max_files = args
        .get("max_files")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_MAX_FILES, |v| v.clamp(1, 500));
    let parallel = args
        .get("parallel")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_PARALLEL, |v| v.clamp(1, 16));

    let head = git::head_commit(&repo_path);
    let mut tracked = git::ls_files(&repo_path)
        .map_err(|e| McpError::execution(format!("git ls-files failed: {e}")))?;
    let tracked_total = tracked.len();
    tracked.retain(|p| matches_path_filters(p, &path_filters));

    let now = utc_now_iso8601();
    let run_id = RunId::generate("scan");
    let run_dir = repo_path.join(RUNS_DIR_NAME).join(run_id.as_str());

    let mut files = Vec::with_capacity(tracked.len());
    for p in tracked {
        files.push(FileEntry {
            unit: unit_slug(&p),
            path: p,
            status: FileStatus::Pending,
            change: None,
            batch: None,
            summary: None,
            updated_at: now.clone(),
        });
    }

    let state = RunState {
        id: run_id,
        dir: run_dir.to_string_lossy().into_owned(),
        repo: repo_path.to_string_lossy().into_owned(),
        mode: RunMode::Repository,
        base: None,
        base_label: "repository".to_owned(),
        head,
        created_at: now,
        files,
        skipped: Vec::new(),
        batches: Vec::new(),
        selection: None,
        entrypoints_submitted: false,
        entrypoints_summary: None,
        scan_notes: Vec::new(),
        strategy: Some(strategy.to_owned()),
        max_files: Some(max_files),
        parallel: Some(parallel),
        retry_planned: false,
        dropped_findings: Vec::new(),
    };
    save_run(&state).map_err(|e| McpError::execution(e.to_string()))?;

    Ok(scope_preview(&state, args, &path_filters, tracked_total))
}

fn collect_selected_files(
    run: &RunState,
    args: &Value,
    limit: usize,
) -> (Vec<String>, usize, usize) {
    let allow_fallback = args
        .get("allow_fallback")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let tracked: Vec<String> = run.files.iter().map(|f| f.path.clone()).collect();
    let tracked_set: BTreeSet<&str> = tracked.iter().map(String::as_str).collect();

    let mut flagged_paths = Vec::new();
    if let Some(flagged_arr) = args.get("flagged").and_then(Value::as_array) {
        for item in flagged_arr {
            let path_opt = item
                .get("path")
                .or_else(|| item.get("file"))
                .and_then(Value::as_str)
                .or_else(|| item.as_str());
            if let Some(raw) = path_opt {
                let norm = normalize_rel_path(raw);
                if tracked_set.contains(norm.as_str()) && !flagged_paths.contains(&norm) {
                    flagged_paths.push(norm);
                }
            }
        }
    }

    let explicit_files: Vec<String> = args
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(normalize_rel_path)
                .collect()
        })
        .unwrap_or_default();

    let flagged_count = flagged_paths.len();
    let mut candidates = flagged_paths;
    if !explicit_files.is_empty() {
        for p in explicit_files {
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    } else if allow_fallback || candidates.is_empty() {
        for p in &tracked {
            if !candidates.contains(p) {
                candidates.push(p.clone());
            }
        }
    }

    let over_limit = candidates.len().saturating_sub(limit);
    let selected = candidates.into_iter().take(limit).collect();
    (selected, flagged_count, over_limit)
}

fn handle_select_files(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "select_files";
    let run_dir = require_str(TOOL, args, "run")?;
    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let already = run.selection.is_some();
    let limit = run.max_files.unwrap_or(DEFAULT_MAX_FILES);
    let parallel = run.parallel.unwrap_or(DEFAULT_PARALLEL);
    let (selected, flagged_count, over_limit) = collect_selected_files(&run, args, limit);

    let now = utc_now_iso8601();
    if !already {
        let batches = build_batches(&selected, DEFAULT_BATCH_SIZE, "batch");
        run.files = selected
            .iter()
            .map(|p| {
                let batch = batches
                    .iter()
                    .find(|b| b.files.contains(p))
                    .map(|b| b.name.clone());
                FileEntry {
                    unit: unit_slug(p),
                    path: p.clone(),
                    status: FileStatus::Pending,
                    change: None,
                    batch,
                    summary: None,
                    updated_at: now.clone(),
                }
            })
            .collect();
        run.batches = batches;
        run.selection = Some(SelectionRecord {
            method: if flagged_count > 0 {
                "flagged".to_owned()
            } else {
                "auto".to_owned()
            },
            files: selected.clone(),
            at: now,
        });
        run.entrypoints_submitted = true;
        save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;
    }

    let count = run.files.len();
    let text = format!(
        "Selected {count} files across {} batch(es).",
        run.batches.len()
    );
    let structured = json!({
        "text": text,
        "run": run.dir,
        "already": already,
        "files": count,
        "over_limit": over_limit,
        "limit": limit,
        "tiers": {
            "flagged": flagged_count.min(count),
            "rest": count.saturating_sub(flagged_count.min(count)),
        },
        "parallel": parallel,
        "estimate": format!("{count} files"),
        "lists": { "selected": selected },
        "script": "",
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_dispatch(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "dispatch";
    let run_dir = require_str(TOOL, args, "run")?;
    let agents = args
        .get("agents")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required array parameter: agents")
        })?;
    let failed_names: BTreeSet<String> = args
        .get("failed")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let active_agents: BTreeSet<String> = agents
        .iter()
        .filter(|a| {
            matches!(
                a.get("status").and_then(Value::as_str),
                Some("running" | "pending" | "starting")
            )
        })
        .filter_map(|a| a.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let mut spawn = Vec::new();
    let mut done_batches = 0usize;
    let mut running_batches = 0usize;
    for b in &mut run.batches {
        let all_done = b.files.iter().all(|p| {
            run.files
                .iter()
                .find(|f| f.path == *p)
                .is_some_and(|f| matches!(f.status, FileStatus::Done | FileStatus::Skipped))
        });
        if all_done {
            "done".clone_into(&mut b.status);
            done_batches += 1;
        } else if failed_names.contains(&b.name) {
            if b.attempts >= 2 {
                "failed".clone_into(&mut b.status);
            } else {
                "pending".clone_into(&mut b.status);
            }
        } else if active_agents.contains(&b.name) {
            "running".clone_into(&mut b.status);
            running_batches += 1;
        } else if b.status == "pending" {
            "running".clone_into(&mut b.status);
            b.attempts += 1;
            running_batches += 1;
            spawn.push(json!({
                "name": b.name,
                "files": b.files,
                "run": run.dir,
            }));
        } else if b.status == "running" {
            running_batches += 1;
        }
    }
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let next = if spawn.is_empty() && done_batches == run.batches.len() {
        "report"
    } else {
        "wait"
    };
    let text = format!(
        "Dispatch: {done_batches}/{} batches done, {} to spawn (next: {next}).",
        run.batches.len(),
        spawn.len()
    );
    let structured = json!({
        "text": text,
        "spawn": spawn,
        "wake": [],
        "interrupt": [],
        "moved": [],
        "next": next,
        "retry_planned": run.retry_planned,
        "counts": {
            "batches": run.batches.len(),
            "done": done_batches,
            "running": running_batches,
        },
        "body": text,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_batch_instructions(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "batch_instructions";
    let run_dir = require_str(TOOL, args, "run")?;
    let batch_name = require_str(TOOL, args, "batch")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let Some(batch) = run.batches.iter().find(|b| b.name == batch_name) else {
        return Err(McpError::execution(format!(
            "Unknown batch {batch_name} in run {run_dir}."
        )));
    };
    let text = format!(
        "Batch {batch_name} (run: {}):\nReview files: {}\nUse repo_read, findings_add, and file_submit for each file.",
        run.dir,
        batch.files.join(", ")
    );
    let structured = json!({
        "text": text,
        "run": run.dir,
        "batch": batch.name,
        "files": batch.files,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_scan_record(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "scan_record";
    let run_dir = require_str(TOOL, args, "run")?;
    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let now = utc_now_iso8601();

    let mut reads = Vec::new();
    let mut outside = Vec::new();
    if let Some(read_arr) = args.get("read").and_then(Value::as_array) {
        for item in read_arr {
            let path_opt = item
                .get("path")
                .and_then(Value::as_str)
                .or_else(|| item.as_str());
            let Some(raw) = path_opt else {
                continue;
            };
            let norm = normalize_rel_path(raw);
            if run.files.iter().any(|f| f.path == norm) {
                reads.push(json!({
                    "path": norm,
                    "ranges": item.get("ranges").and_then(Value::as_str).unwrap_or("full"),
                }));
            } else {
                outside.push(norm);
            }
        }
    }

    let mut added = Vec::new();
    let mut errors = Vec::new();
    if let Some(findings_arr) = args.get("findings").and_then(Value::as_array) {
        for raw in findings_arr {
            let Some(file_raw) = raw
                .get("file")
                .or_else(|| raw.get("path"))
                .and_then(Value::as_str)
            else {
                errors.push("finding missing required field: file".to_owned());
                continue;
            };
            let Ok(entry) = find_file_entry(&run, file_raw) else {
                errors.push(format!("{file_raw} is not in scan scope"));
                continue;
            };
            let canonical_path = entry.path.clone();
            let mut unit =
                load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;
            let id = FindingId::try_new(u64::from(unit.next_finding_seq))
                .map_err(|e| McpError::execution(e.to_string()))?;
            unit.next_finding_seq += 1;
            match parse_finding_for_tool(TOOL, raw, &canonical_path, id) {
                Ok(rec) => {
                    added.push(rec.clone());
                    unit.findings.push(rec);
                    unit.updated_at.clone_from(&now);
                    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;
                }
                Err(err) => errors.push(err.to_string()),
            }
        }
    }

    let note = json!({
        "at": now,
        "payload": args,
    });
    run.scan_notes.push(note);
    let count = run.scan_notes.len();
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Reads recorded: {} file(s), {} finding(s) added ({count} scan record(s) total).",
        reads.len(),
        added.len()
    );
    let structured = json!({
        "text": text,
        "reads": reads,
        "outside": outside,
        "added": added,
        "errors": errors,
        "count": count,
    });
    Ok(ToolOutput::new(text, structured))
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_MAX_FILES, scope_confirmation};

    #[test]
    fn large_scope_confirmation_respects_user_choices() {
        assert!(!scope_confirmation("depth", 250, false, true));
        assert!(scope_confirmation("depth", 251, false, true));
        assert!(!scope_confirmation("depth", 251, true, true));
        assert!(!scope_confirmation(
            "depth",
            DEFAULT_MAX_FILES,
            false,
            false
        ));
        assert!(scope_confirmation(
            "depth",
            DEFAULT_MAX_FILES + 1,
            true,
            false
        ));
        assert!(!scope_confirmation("quick", 251, false, false));
        assert!(!scope_confirmation("entry-points", 251, false, false));
    }
}
