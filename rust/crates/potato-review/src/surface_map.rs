//! Attack-surface-map workflow module (`map_*` tools).
//!
//! Registers: `map_start`, `map_entrypoints_add`, `map_plan`, `map_dispatch`,
//! `map_submit`, `map_status`, `map_report`.

use std::collections::BTreeSet;
use std::path::Path;

use mcp_core::{McpError, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::git;
use crate::schemas::tool_def;
use crate::spawn_blocking_tool;
use crate::state::{
    MAPS_DIR_NAME, MapBatch, MapEntrypoint, MapEntrypointId, MapPlan, MapState, RunId, load_map,
    normalize_rel_path, save_map, utc_now_iso8601, write_json_atomic, write_text_atomic,
};

/// Embedded `security-map/index.html` asset compiled directly into the binary.
pub const SECURITY_MAP_HTML: &str = include_str!("../assets/security-map/index.html");

/// Default batch size for `map_plan`.
const MAP_BATCH_SIZE: usize = 16;

/// Workflow registering the 7 attack-surface-map tools.
#[derive(Debug, Default)]
pub struct SurfaceMapWorkflow;

impl Workflow for SurfaceMapWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(tool_def("map_start"), |args| {
            spawn_blocking_tool(args, handle_map_start)
        });
        registry.register(tool_def("map_entrypoints_add"), |args| {
            spawn_blocking_tool(args, handle_map_entrypoints_add)
        });
        registry.register(tool_def("map_plan"), |args| {
            spawn_blocking_tool(args, handle_map_plan)
        });
        registry.register(tool_def("map_dispatch"), |args| {
            spawn_blocking_tool(args, handle_map_dispatch)
        });
        registry.register(tool_def("map_submit"), |args| {
            spawn_blocking_tool(args, handle_map_submit)
        });
        registry.register(tool_def("map_status"), |args| {
            spawn_blocking_tool(args, handle_map_status)
        });
        registry.register(tool_def("map_report"), |args| {
            spawn_blocking_tool(args, handle_map_report)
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

fn handle_map_start(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_start";
    let repo_raw = require_str(TOOL, args, "repo")?;
    let repo_path = git::top_level(Path::new(repo_raw))
        .map_err(|e| McpError::execution(format!("Not a git repository ({repo_raw}): {e}")))?;
    let commit = git::head_commit(&repo_path);
    let scope = args
        .get("scope")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            args.get("paths").and_then(Value::as_array).map(|arr| {
                let paths: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(normalize_rel_path)
                    .filter(|s| !s.is_empty())
                    .collect();
                if paths.is_empty() {
                    "repository".to_owned()
                } else {
                    paths.join(", ")
                }
            })
        })
        .unwrap_or_else(|| "repository".to_owned());

    let id = RunId::generate("map");
    let map_dir = repo_path.join(MAPS_DIR_NAME).join(id.as_str());
    let state = MapState {
        id,
        dir: map_dir.to_string_lossy().into_owned(),
        repo: repo_path.to_string_lossy().into_owned(),
        commit: commit.clone(),
        scope: scope.clone(),
        created_at: utc_now_iso8601(),
        entry_points: Vec::new(),
        guards: Vec::new(),
        principals: Vec::new(),
        role_model: Vec::new(),
        privileged_clients: Vec::new(),
        next_ep_seq: 1,
        plan: None,
        rows: std::collections::BTreeMap::new(),
        candidates: Vec::new(),
        not_reviewed: Vec::new(),
        read_files: Vec::new(),
        notes: Vec::new(),
    };
    save_map(&state).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Started attack-surface map.\nmap: {}\nrepo: {}\ncommit: {commit}",
        state.dir, state.repo
    );
    let structured = json!({
        "text": text,
        "map": state.dir,
        "repo": state.repo,
        "commit": commit,
        "scope": scope,
        "reuse": false,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_map_entrypoints_add(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_entrypoints_add";
    let map_dir = require_str(TOOL, args, "map")?;
    let mut state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let mut added = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    if let Some(items) = args.get("entry_points").and_then(Value::as_array) {
        for raw in items {
            let id = MapEntrypointId::try_new(format!("EP-{}", state.next_ep_seq))
                .map_err(|e| McpError::execution(e.to_string()))?;
            state.next_ep_seq += 1;
            let kind = raw
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("route")
                .to_owned();
            let trigger = raw
                .get("trigger")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let exposure = raw
                .get("exposure")
                .and_then(Value::as_str)
                .unwrap_or("public")
                .to_owned();
            let handler = raw
                .get("handler")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if handler.is_empty() {
                errors.push(format!("{trigger}: handler is required"));
                continue;
            }
            let ep = MapEntrypoint {
                id: id.clone(),
                kind,
                trigger: trigger.clone(),
                exposure,
                handler,
                registration: raw
                    .get("registration")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                mount: raw.get("mount").and_then(Value::as_str).map(str::to_owned),
            };
            added.push(json!({ "id": id, "trigger": trigger }));
            state.entry_points.push(ep);
        }
    }
    if let Some(guards) = args.get("guards").and_then(Value::as_array) {
        state.guards.extend(guards.iter().cloned());
    }
    if let Some(principals) = args.get("principals").and_then(Value::as_array) {
        state.principals.extend(principals.iter().cloned());
    }
    if let Some(role_model) = args.get("role_model").and_then(Value::as_array) {
        state.role_model.extend(role_model.iter().cloned());
    }
    if let Some(privileged_clients) = args.get("privileged_clients").and_then(Value::as_array) {
        state
            .privileged_clients
            .extend(privileged_clients.iter().cloned());
    }
    save_map(&state).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Added {} map entry point(s) ({} total, {} error(s)).",
        added.len(),
        state.entry_points.len(),
        errors.len()
    );
    let structured = json!({
        "text": text,
        "added": added,
        "errors": errors,
        "entry_points": state.entry_points.len(),
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_map_plan(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_plan";
    let map_dir = require_str(TOOL, args, "map")?;
    let mut state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let already = state.plan.is_some();

    if !already {
        let mut main_ids = Vec::new();
        let mut batchable = Vec::new();
        for ep in &state.entry_points {
            if ep.kind == "client_db_access" || state.entry_points.len() <= 20 {
                main_ids.push(ep.id.as_str().to_owned());
            } else {
                batchable.push(ep);
            }
        }
        let batches: Vec<MapBatch> = batchable
            .chunks(MAP_BATCH_SIZE)
            .enumerate()
            .map(|(i, chunk)| {
                let ids = chunk.iter().map(|e| e.id.as_str().to_owned()).collect();
                let mut files: Vec<String> = chunk
                    .iter()
                    .map(|e| e.handler.split(':').next().unwrap_or(&e.handler).to_owned())
                    .collect();
                files.sort();
                files.dedup();
                MapBatch {
                    name: format!("map-batch-{}", i + 1),
                    ids,
                    files,
                    status: "pending".to_owned(),
                    attempts: 0,
                }
            })
            .collect();
        state.plan = Some(MapPlan {
            batches,
            main: main_ids,
            created_at: utc_now_iso8601(),
        });
        save_map(&state).map_err(|e| McpError::execution(e.to_string()))?;
    }

    let plan = state.plan.as_ref().expect("plan was just initialized");
    let text = format!(
        "Map plan ready: {} batch(es), {} main entry point(s).",
        plan.batches.len(),
        plan.main.len()
    );
    let structured = json!({
        "text": text,
        "map": state.dir,
        "already": already,
        "batches": plan.batches,
        "main": plan.main,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_map_dispatch(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_dispatch";
    let map_dir = require_str(TOOL, args, "map")?;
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

    let mut state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let Some(plan) = state.plan.as_mut() else {
        return Err(McpError::execution(
            "The map is not planned yet: call map_plan first.",
        ));
    };

    let mut spawn = Vec::new();
    let mut done = 0usize;
    let mut gave_up = 0usize;
    for b in &mut plan.batches {
        let all_submitted = b.ids.iter().all(|id| state.rows.contains_key(id));
        if all_submitted {
            "done".clone_into(&mut b.status);
            done += 1;
        } else if failed_names.contains(&b.name) {
            if b.attempts >= 2 {
                "gave_up".clone_into(&mut b.status);
                gave_up += 1;
            } else {
                "pending".clone_into(&mut b.status);
            }
        } else if b.status == "pending" && !active_agents.contains(&b.name) {
            "running".clone_into(&mut b.status);
            b.attempts += 1;
            spawn.push(json!({ "name": b.name, "ids": b.ids, "files": b.files }));
        } else if b.status == "gave_up" {
            gave_up += 1;
        }
    }
    let total_batches = plan.batches.len();
    let main_left: Vec<String> = plan
        .main
        .iter()
        .filter(|id| !state.rows.contains_key(id.as_str()))
        .cloned()
        .collect();
    save_map(&state).map_err(|e| McpError::execution(e.to_string()))?;

    let next = if !spawn.is_empty() || done + gave_up < total_batches {
        "wait"
    } else if !main_left.is_empty() {
        "own"
    } else {
        "report"
    };
    let progress_line = format!(
        "S4: {done} of {total_batches} batches done, {} of {} rows, {} candidates",
        state.rows.len(),
        state.entry_points.len(),
        state.candidates.len(),
    );
    let structured = json!({
        "text": progress_line,
        "body": progress_line,
        "next": next,
        "spawn": spawn,
        "wake": [],
        "progress": {
            "batches": total_batches,
            "done": done,
            "gave_up": gave_up,
            "rows": state.rows.len(),
            "total": state.entry_points.len(),
            "candidates": state.candidates.len(),
            "main_left": main_left,
            "line": progress_line,
        },
    });
    Ok(ToolOutput::new(progress_line, structured))
}

struct MapSubmitDelta {
    accepted: Vec<String>,
    candidates: Vec<Value>,
    errors: Vec<String>,
}

fn apply_map_submission(state: &mut MapState, args: &Value) -> Result<MapSubmitDelta, McpError> {
    const TOOL: &str = "map_submit";
    let mut accepted = Vec::new();
    let mut errors = Vec::new();
    if let Some(rows_val) = args.get("rows") {
        let rows = rows_val.as_array().ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Invalid parameter: rows must be an array")
        })?;
        for row in rows {
            if let Some(id) = row.get("id").and_then(Value::as_str) {
                state.rows.insert(id.to_owned(), row.clone());
                accepted.push(id.to_owned());
            } else {
                errors.push("row missing required string field: id".to_owned());
            }
        }
    }

    let mut candidates = Vec::new();
    if let Some(cands_val) = args.get("candidates") {
        let cands = cands_val.as_array().ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Invalid parameter: candidates must be an array")
        })?;
        for cand in cands {
            state.candidates.push(cand.clone());
            candidates.push(cand.clone());
        }
    }

    if let Some(not_rev_val) = args.get("not_reviewed") {
        let not_rev = not_rev_val.as_array().ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Invalid parameter: not_reviewed must be an array")
        })?;
        state.not_reviewed.extend(not_rev.iter().cloned());
    }

    if let Some(notes_val) = args.get("notes") {
        let notes = notes_val.as_array().ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Invalid parameter: notes must be an array")
        })?;
        for note in notes {
            if let Some(s) = note.as_str() {
                state.notes.push(s.to_owned());
            }
        }
    } else if let Some(note) = args.get("note").and_then(Value::as_str) {
        state.notes.push(note.to_owned());
    }

    if let Some(read_val) = args.get("read") {
        let read_arr = read_val.as_array().ok_or_else(|| {
            McpError::invalid_arguments(TOOL, "Invalid parameter: read must be an array")
        })?;
        for entry in read_arr {
            if let Some(path) = entry.as_str() {
                let norm = normalize_rel_path(path);
                if !norm.is_empty() && !state.read_files.contains(&norm) {
                    state.read_files.push(norm);
                }
            }
        }
        state.read_files.sort();
    }

    Ok(MapSubmitDelta {
        accepted,
        candidates,
        errors,
    })
}

fn handle_map_submit(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_submit";
    let map_dir = require_str(TOOL, args, "map")?;
    let batch = require_str(TOOL, args, "batch")?;
    let mut state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let Some(plan) = state.plan.clone() else {
        return Err(McpError::execution(
            "The map is not planned yet: the main agent calls map_plan after the inventory. Sub-agents get their batch from their start message.",
        ));
    };

    let expected_ids: Vec<String> = if batch == "main" {
        plan.main.clone()
    } else if let Some(found) = plan.batches.iter().find(|b| b.name == batch) {
        found.ids.clone()
    } else {
        return Err(McpError::execution(format!(
            "Unknown batch {batch} in map {map_dir}."
        )));
    };

    let delta = apply_map_submission(&mut state, args)?;

    let not_reviewed_ids: BTreeSet<&str> = state
        .not_reviewed
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str))
        .collect();
    let missing: Vec<String> = expected_ids
        .iter()
        .filter(|id| {
            !state.rows.contains_key(id.as_str()) && !not_reviewed_ids.contains(id.as_str())
        })
        .cloned()
        .collect();
    let complete = missing.is_empty();

    save_map(&state).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Recorded {} row(s) and {} candidate(s) for batch {batch} ({} missing).",
        delta.accepted.len(),
        delta.candidates.len(),
        missing.len()
    );
    let structured = json!({
        "text": text,
        "batch": batch,
        "accepted": delta.accepted,
        "candidates": delta.candidates,
        "errors": delta.errors,
        "missing": missing,
        "complete": complete,
        "total_rows": state.rows.len(),
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_map_status(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_status";
    let map_dir = require_str(TOOL, args, "map")?;
    let state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;

    let total = state.entry_points.len();
    let reviewed = state.rows.len();
    let progress = format!("{reviewed}/{total} entry points reviewed");
    let text = format!("Map status ({}): {progress}", state.dir);
    let structured = json!({
        "text": text,
        "progress": {
            "entry_points": total,
            "reviewed": reviewed,
            "planned": state.plan.is_some(),
        },
        "candidates": state.candidates.len(),
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_map_report(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "map_report";
    let map_dir = require_str(TOOL, args, "map")?;
    let state = load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;
    if state.plan.is_none() {
        return Err(McpError::execution(
            "The map is not planned yet: inventory (map_entrypoints_add), map_plan, the rows (map_submit), then map_report.",
        ));
    }

    let summary = args
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("Attack surface map generated by potato-review.");
    let findings = args
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let dir = Path::new(&state.dir);
    let data_path = dir.join("map-data.json");
    let index_path = dir.join("index.html");
    let record_path = dir.join("report.md");

    let payload = json!({
        "generator": "potato-review",
        "repo": state.repo,
        "commit": state.commit,
        "generated_at": utc_now_iso8601(),
        "summary": summary,
        "entry_points": state.entry_points,
        "rows": state.rows,
        "candidates": state.candidates,
        "not_reviewed": state.not_reviewed,
        "notes": state.notes,
        "findings": findings,
    });
    write_json_atomic(&data_path, &payload).map_err(|e| McpError::execution(e.to_string()))?;
    write_text_atomic(&index_path, SECURITY_MAP_HTML)
        .map_err(|e| McpError::execution(e.to_string()))?;

    let md = format!(
        "# Potato Attack Surface Map\n\n{summary}\n\n- Entry points: {}\n- Reviewed rows: {}\n- Findings: {}\n",
        state.entry_points.len(),
        state.rows.len(),
        findings.len()
    );
    write_text_atomic(&record_path, &md).map_err(|e| McpError::execution(e.to_string()))?;

    let text = format!(
        "Attack surface map report written.\nHTML: {}\nMarkdown: {}\nData: {}",
        index_path.display(),
        record_path.display(),
        data_path.display()
    );
    let structured = json!({
        "text": text,
        "index": index_path.to_string_lossy(),
        "record": record_path.to_string_lossy(),
        "data": data_path.to_string_lossy(),
        "counts": {
            "entry_points": state.entry_points.len(),
            "reviewed": state.rows.len(),
            "findings": findings.len(),
        },
    });
    Ok(ToolOutput::new(text, structured))
}
