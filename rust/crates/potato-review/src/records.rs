//! Entry-point, finding, and file-completion CRUD workflow module.
//!
//! Registers: `entrypoints_add`, `entrypoints_list`, `entrypoints_replace`,
//! `entrypoints_delete`, `entrypoints_submit`, `findings_add`, `findings_list`,
//! `findings_replace`, `findings_delete`, `file_submit`, `file_fail`.

use std::collections::BTreeMap;

use mcp_core::{McpError, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::schemas::tool_def;
use crate::spawn_blocking_tool;
use crate::state::{
    EntrypointId, EntrypointRecord, FileStatus, FindingId, FindingRecord, Severity,
    find_file_entry, load_entrypoints, load_run, load_unit, normalize_rel_path, save_entrypoints,
    save_run, save_unit, utc_now_iso8601,
};

/// Workflow registering the 11 entry-point, finding, and file-completion tools.
#[derive(Debug, Default)]
pub struct RecordsWorkflow;

impl Workflow for RecordsWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(tool_def("entrypoints_add"), |args| {
            spawn_blocking_tool(args, handle_entrypoints_add)
        });
        registry.register(tool_def("entrypoints_list"), |args| {
            spawn_blocking_tool(args, handle_entrypoints_list)
        });
        registry.register(tool_def("entrypoints_replace"), |args| {
            spawn_blocking_tool(args, handle_entrypoints_replace)
        });
        registry.register(tool_def("entrypoints_delete"), |args| {
            spawn_blocking_tool(args, handle_entrypoints_delete)
        });
        registry.register(tool_def("entrypoints_submit"), |args| {
            spawn_blocking_tool(args, handle_entrypoints_submit)
        });
        registry.register(tool_def("findings_add"), |args| {
            spawn_blocking_tool(args, handle_findings_add)
        });
        registry.register(tool_def("findings_list"), |args| {
            spawn_blocking_tool(args, handle_findings_list)
        });
        registry.register(tool_def("findings_replace"), |args| {
            spawn_blocking_tool(args, handle_findings_replace)
        });
        registry.register(tool_def("findings_delete"), |args| {
            spawn_blocking_tool(args, handle_findings_delete)
        });
        registry.register(tool_def("file_submit"), |args| {
            spawn_blocking_tool(args, handle_file_submit)
        });
        registry.register(tool_def("file_fail"), |args| {
            spawn_blocking_tool(args, handle_file_fail)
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

fn require_positive_id(tool: &str, args: &Value, key: &str) -> Result<u64, McpError> {
    let val = args.get(key).ok_or_else(|| {
        McpError::invalid_arguments(tool, format!("Missing required integer parameter: {key}"))
    })?;
    let id = val.as_u64().ok_or_else(|| {
        McpError::invalid_arguments(
            tool,
            format!("Invalid input: expected positive integer for {key}"),
        )
    })?;
    if id == 0 {
        return Err(McpError::invalid_arguments(
            tool,
            format!("Invalid input: {key} must be >= 1"),
        ));
    }
    Ok(id)
}

fn parse_entrypoint(
    tool: &str,
    item: &Value,
    id: EntrypointId,
) -> Result<EntrypointRecord, McpError> {
    let file = item
        .get("file")
        .or_else(|| item.get("path"))
        .and_then(Value::as_str)
        .map(normalize_rel_path)
        .ok_or_else(|| {
            McpError::invalid_arguments(tool, "Entry point missing required field: file")
        })?;
    let line = item
        .get("line")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let kind = item
        .get("type")
        .or_else(|| item.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("http_route")
        .to_owned();
    let name = item
        .get("route")
        .or_else(|| item.get("name"))
        .or_else(|| item.get("trigger"))
        .and_then(Value::as_str)
        .unwrap_or(&file)
        .to_owned();
    let handler = item
        .get("handler")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let exposure = item
        .get("exposure")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let notes = item
        .get("description")
        .or_else(|| item.get("notes"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(EntrypointRecord {
        id,
        file,
        line,
        kind,
        name,
        handler,
        exposure,
        notes,
    })
}

pub(crate) fn parse_finding_for_tool(
    tool: &str,
    item: &Value,
    file: &str,
    id: FindingId,
) -> Result<FindingRecord, McpError> {
    let title = item
        .get("title")
        .or_else(|| item.get("vulnerability"))
        .or_else(|| item.get("cwe"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            McpError::invalid_arguments(
                tool,
                "Finding missing required field: vulnerability/cwe/title",
            )
        })?
        .to_owned();
    let sev_raw = item
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("medium");
    let severity = Severity::parse(sev_raw).ok_or_else(|| {
        McpError::invalid_arguments(tool, format!("Invalid finding severity: {sev_raw}"))
    })?;
    let confidence = item
        .get("confidence")
        .and_then(Value::as_str)
        .unwrap_or("medium")
        .to_owned();
    let line = item
        .get("line")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let cwe_id = item
        .get("cwe_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let summary = item
        .get("summary")
        .or_else(|| item.get("reasoning"))
        .or_else(|| item.get("description"))
        .and_then(Value::as_str)
        .unwrap_or(&title)
        .to_owned();
    let source = item
        .get("source")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let sink = item.get("sink").and_then(Value::as_str).map(str::to_owned);
    let impact = item
        .get("impact")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let remediation = item
        .get("remediation")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let in_change = item
        .get("in_change")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(FindingRecord {
        id,
        file: file.to_owned(),
        title,
        severity,
        confidence,
        line,
        cwe_id,
        summary,
        source,
        sink,
        impact,
        remediation,
        in_change,
        extra: BTreeMap::new(),
    })
}

fn handle_entrypoints_add(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "entrypoints_add";
    let run_dir = require_str(TOOL, args, "run")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    if run.entrypoints_submitted {
        return Err(McpError::execution(
            "The files to review were already selected: the entry points can no longer change.",
        ));
    }
    let items_arr = args.get("items").and_then(Value::as_array).ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required array parameter: items")
    })?;

    let mut store = load_entrypoints(&run).map_err(|e| McpError::execution(e.to_string()))?;
    let mut added = Vec::new();
    for raw in items_arr {
        let id = EntrypointId::try_new(u64::from(store.next_seq))
            .map_err(|e| McpError::execution(e.to_string()))?;
        store.next_seq += 1;
        let ep = parse_entrypoint(TOOL, raw, id)?;
        added.push(ep.clone());
        store.items.push(ep);
    }
    if store.status == "open" && !store.items.is_empty() {
        "in_progress".clone_into(&mut store.status);
    }
    store.updated_at = utc_now_iso8601();
    save_entrypoints(&run, &store).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Added {} entry point(s) ({} total).",
        added.len(),
        store.items.len()
    );
    let structured = json!({
        "text": text,
        "added": added,
        "items": added,
        "count": store.items.len(),
        "errors": [],
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_entrypoints_list(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "entrypoints_list";
    let run_dir = require_str(TOOL, args, "run")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let store = load_entrypoints(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let file_filter = args
        .get("file")
        .and_then(Value::as_str)
        .map(normalize_rel_path)
        .filter(|s| !s.is_empty());

    let filtered: Vec<&EntrypointRecord> = match &file_filter {
        Some(target) => store.items.iter().filter(|e| e.file == *target).collect(),
        None => store.items.iter().collect(),
    };

    let text = format!(
        "Entry points ({}, status: {}): {}",
        filtered.len(),
        store.status,
        filtered
            .iter()
            .map(|e| format!("[{}] {} ({}:{})", e.id, e.name, e.file, e.line))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let structured = json!({
        "text": text,
        "status": store.status,
        "count": filtered.len(),
        "items": filtered,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_entrypoints_replace(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "entrypoints_replace";
    let run_dir = require_str(TOOL, args, "run")?;
    let id = require_positive_id(TOOL, args, "id")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    if run.entrypoints_submitted {
        return Err(McpError::execution(
            "Entry points are locked and can no longer change.",
        ));
    }
    let mut store = load_entrypoints(&run).map_err(|e| McpError::execution(e.to_string()))?;
    let Some(slot) = store.items.iter_mut().find(|e| e.id.get() == id) else {
        return Err(McpError::execution(format!(
            "No entry point {id}; entrypoints_list shows the ids."
        )));
    };
    let payload = args.get("item").ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required object parameter: item")
    })?;
    let updated = parse_entrypoint(TOOL, payload, slot.id)?;
    *slot = updated.clone();
    store.updated_at = utc_now_iso8601();
    save_entrypoints(&run, &store).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Replaced entry point {id}.");
    let structured = json!({ "text": text, "item": updated });
    Ok(ToolOutput::new(text, structured))
}

fn handle_entrypoints_delete(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "entrypoints_delete";
    let run_dir = require_str(TOOL, args, "run")?;
    let id = require_positive_id(TOOL, args, "id")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    if run.entrypoints_submitted {
        return Err(McpError::execution(
            "Entry points are locked and can no longer change.",
        ));
    }
    let mut store = load_entrypoints(&run).map_err(|e| McpError::execution(e.to_string()))?;
    let before = store.items.len();
    store.items.retain(|e| e.id.get() != id);
    if store.items.len() == before {
        return Err(McpError::execution(format!(
            "No entry point {id}; entrypoints_list shows the ids."
        )));
    }
    store.updated_at = utc_now_iso8601();
    save_entrypoints(&run, &store).map_err(|e| McpError::execution(e.to_string()))?;

    let remaining = store.items.len();
    let text = format!("Removed entry point {id}; {remaining} remain.");
    let structured = json!({
        "text": text,
        "deleted": id,
        "remaining": remaining,
        "count": remaining,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_entrypoints_submit(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "entrypoints_submit";
    let run_dir = require_str(TOOL, args, "run")?;
    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    if run.entrypoints_submitted {
        return Err(McpError::execution(
            "The files to review were already selected: the entry points can no longer change.",
        ));
    }
    let mut store = load_entrypoints(&run).map_err(|e| McpError::execution(e.to_string()))?;
    "submitted".clone_into(&mut store.status);
    store.updated_at = utc_now_iso8601();
    save_entrypoints(&run, &store).map_err(|e| McpError::execution(e.to_string()))?;

    run.entrypoints_submitted = true;
    run.entrypoints_summary = args
        .get("summary")
        .and_then(Value::as_str)
        .map(str::to_owned);
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Submitted {} entry point(s).", store.items.len());
    let structured = json!({
        "text": text,
        "status": "submitted",
        "count": store.items.len(),
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_findings_add(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "findings_add";
    let run_dir = require_str(TOOL, args, "run")?;
    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required string parameter: file")
        })?;
    let findings_arr = args
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required array parameter: findings")
        })?;

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let canonical_path = find_file_entry(&run, file_raw)
        .map_err(|e| McpError::execution(e.to_string()))?
        .path
        .clone();
    let mut unit =
        load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;

    let mut added = Vec::new();
    for raw in findings_arr {
        let id = FindingId::try_new(u64::from(unit.next_finding_seq))
            .map_err(|e| McpError::execution(e.to_string()))?;
        unit.next_finding_seq += 1;
        let rec = parse_finding_for_tool(TOOL, raw, &canonical_path, id)?;
        added.push(rec.clone());
        unit.findings.push(rec);
    }
    let now = utc_now_iso8601();
    if unit.status == FileStatus::Pending {
        unit.status = FileStatus::InProgress;
    }
    unit.updated_at.clone_from(&now);
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;

    if let Some(entry) = run.files.iter_mut().find(|f| f.path == canonical_path)
        && entry.status == FileStatus::Pending
    {
        entry.status = FileStatus::InProgress;
        entry.updated_at = now;
        save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;
    }

    let text = format!(
        "Recorded {} finding(s) for {canonical_path} ({} total).",
        added.len(),
        unit.findings.len()
    );
    let structured = json!({
        "text": text,
        "path": canonical_path,
        "added": added,
        "count": unit.findings.len(),
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_findings_list(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "findings_list";
    let run_dir = require_str(TOOL, args, "run")?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if let Some(raw) = file_raw {
        let entry = find_file_entry(&run, raw).map_err(|e| McpError::execution(e.to_string()))?;
        let unit = load_unit(&run, &entry.path).map_err(|e| McpError::execution(e.to_string()))?;

        let text = format!(
            "{} ({}): {} finding(s)",
            entry.path,
            unit.status.as_str(),
            unit.findings.len()
        );
        let structured = json!({
            "text": text,
            "path": entry.path,
            "status": unit.status.as_str(),
            "findings": unit.findings,
        });
        return Ok(ToolOutput::new(text, structured));
    }

    let mut all = Vec::new();
    for entry in &run.files {
        if let Ok(unit) = load_unit(&run, &entry.path) {
            all.extend(unit.findings);
        }
    }
    let text = format!("All files: {} finding(s)", all.len());
    let structured = json!({
        "text": text,
        "findings": all,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_findings_replace(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "findings_replace";
    let run_dir = require_str(TOOL, args, "run")?;
    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required string parameter: file")
        })?;
    let id = require_positive_id(TOOL, args, "id")?;

    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let entry = find_file_entry(&run, file_raw).map_err(|e| McpError::execution(e.to_string()))?;
    let mut unit = load_unit(&run, &entry.path).map_err(|e| McpError::execution(e.to_string()))?;

    let Some(slot) = unit.findings.iter_mut().find(|f| f.id.get() == id) else {
        return Err(McpError::execution(format!(
            "Unknown finding id {id} in {}.",
            entry.path
        )));
    };
    let payload = args.get("finding").ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required object parameter: finding")
    })?;
    let updated = parse_finding_for_tool(TOOL, payload, &entry.path, slot.id)?;
    *slot = updated.clone();
    unit.updated_at = utc_now_iso8601();
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Replaced finding {id} in {}.", entry.path);
    let structured = json!({ "text": text, "path": entry.path, "finding": updated });
    Ok(ToolOutput::new(text, structured))
}

fn handle_findings_delete(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "findings_delete";
    let run_dir = require_str(TOOL, args, "run")?;
    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required string parameter: file")
        })?;
    let id = require_positive_id(TOOL, args, "id")?;
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let canonical_path = find_file_entry(&run, file_raw)
        .map_err(|e| McpError::execution(e.to_string()))?
        .path
        .clone();
    let mut unit =
        load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;

    let removed_idx = unit.findings.iter().position(|f| f.id.get() == id);
    let Some(idx) = removed_idx else {
        return Err(McpError::execution(format!(
            "Unknown finding id {id} in {canonical_path}."
        )));
    };
    let removed = unit.findings.remove(idx);
    unit.updated_at = utc_now_iso8601();
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;

    if let Some(reason_text) = reason {
        run.dropped_findings.push(json!({
            "file": canonical_path,
            "id": id,
            "title": removed.title,
            "reason": reason_text,
            "at": utc_now_iso8601(),
        }));
        save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;
    }

    let remaining = unit.findings.len();
    let text = format!("Removed finding {id}; {remaining} remain.");
    let structured = json!({
        "text": text,
        "path": canonical_path,
        "deleted": id,
        "remaining": remaining,
        "count": remaining,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_file_submit(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "file_submit";
    let run_dir = require_str(TOOL, args, "run")?;
    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required string parameter: file")
        })?;
    let summary = args
        .get("summary")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let rechecked = args
        .get("rechecked")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let norm = normalize_rel_path(file_raw);
    let now = utc_now_iso8601();

    let Some(entry) = run
        .files
        .iter_mut()
        .find(|f| f.path == norm || f.unit == norm)
    else {
        return Err(McpError::execution(format!(
            "{file_raw} is not a file of this review."
        )));
    };
    entry.status = FileStatus::Done;
    entry.summary.clone_from(&summary);
    entry.updated_at.clone_from(&now);
    let canonical_path = entry.path.clone();

    let mut unit =
        load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;
    unit.status = FileStatus::Done;
    unit.summary = summary;
    unit.updated_at = now;
    let findings_count = unit.findings.len();
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Submitted {canonical_path} ({findings_count} finding(s)).");
    let structured = json!({
        "text": text,
        "path": canonical_path,
        "findings": findings_count,
        "rechecked": rechecked,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_file_fail(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "file_fail";
    let run_dir = require_str(TOOL, args, "run")?;
    let file_raw = args
        .get("file")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Missing required string parameter: file")
        })?;
    let reason = args
        .get("reason")
        .or_else(|| args.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("review failed")
        .to_owned();

    let mut run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let norm = normalize_rel_path(file_raw);
    let now = utc_now_iso8601();

    let Some(entry) = run
        .files
        .iter_mut()
        .find(|f| f.path == norm || f.unit == norm)
    else {
        return Err(McpError::execution(format!(
            "{file_raw} is not a file of this review."
        )));
    };
    entry.status = FileStatus::Failed;
    entry.summary = Some(reason.clone());
    entry.updated_at.clone_from(&now);
    let canonical_path = entry.path.clone();

    let mut unit =
        load_unit(&run, &canonical_path).map_err(|e| McpError::execution(e.to_string()))?;
    unit.status = FileStatus::Failed;
    unit.summary = Some(reason.clone());
    unit.updated_at = now;
    save_unit(&run, &unit).map_err(|e| McpError::execution(e.to_string()))?;
    save_run(&run).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!("Marked {canonical_path} as failed: {reason}");
    let structured = json!({
        "text": text,
        "path": canonical_path,
        "status": "failed",
        "reason": reason,
    });
    Ok(ToolOutput::new(text, structured))
}
