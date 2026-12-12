//! Report generators (`review_report`) and loopback HTTP viewer (`open_report`).
//!
//! Generates Markdown, SARIF 2.1.0, and standalone HTML reports with `potato` branding.

use std::env;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use mcp_core::{McpError, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::http_server::ReportServer;
use crate::schemas::tool_def;
use crate::state::{
    FileStatus, FindingRecord, RunState, Severity, load_run, load_unit, utc_now_iso8601,
    write_json_atomic, write_text_atomic,
};

/// Workflow registering `review_report` and `open_report`.
#[derive(Debug, Default)]
pub struct ReportWorkflow;

impl Workflow for ReportWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(tool_def("review_report"), |args| {
            Box::pin(handle_review_report(args))
        });
        registry.register(tool_def("open_report"), |args| {
            Box::pin(handle_open_report(args))
        });
    }
}

fn collect_findings(run: &RunState) -> Vec<FindingRecord> {
    let mut all = Vec::new();
    for f in &run.files {
        if let Ok(unit) = load_unit(run, &f.path) {
            all.extend(unit.findings);
        }
    }
    all.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.id.cmp(&b.id))
    });
    all
}

fn severity_counts_json(findings: &[FindingRecord]) -> Value {
    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    for f in findings {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
            Severity::Info => info += 1,
        }
    }
    let mut obj = json!({
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
    });
    if info > 0 {
        obj["info"] = json!(info);
    }
    obj
}

/// Renders a Markdown report for `run` and `findings` with `potato` branding.
#[must_use]
pub fn render_markdown(run: &RunState, findings: &[FindingRecord]) -> String {
    let counts = severity_counts_json(findings);
    let mut md = String::new();
    let _ = writeln!(md, "# Potato Security Review Report\n");
    let _ = writeln!(md, "- **Repository**: `{}`", run.repo);
    let _ = writeln!(md, "- **Scope**: `{}`", run.base_label);
    let _ = writeln!(md, "- **Mode**: `{}`", run.mode.as_str());
    let _ = writeln!(md, "- **Generated**: `{}`", utc_now_iso8601());
    let _ = writeln!(
        md,
        "- **Findings**: {} (critical: {}, high: {}, medium: {}, low: {})\n",
        findings.len(),
        counts["critical"].as_u64().unwrap_or(0),
        counts["high"].as_u64().unwrap_or(0),
        counts["medium"].as_u64().unwrap_or(0),
        counts["low"].as_u64().unwrap_or(0),
    );

    if findings.is_empty() {
        let _ = writeln!(md, "No security findings were recorded.");
    } else {
        for f in findings {
            let _ = writeln!(
                md,
                "## [{}] {} (`{}:{}`)\n",
                f.severity.as_str().to_uppercase(),
                f.title,
                f.file,
                f.line
            );
            let _ = writeln!(
                md,
                "- **ID**: {} | **CWE**: CWE-{} | **Confidence**: {}",
                f.id, f.cwe_id, f.confidence
            );
            let _ = writeln!(md, "- **Summary**: {}", f.summary);
            if let Some(src) = &f.source {
                let _ = writeln!(md, "- **Source**: {src}");
            }
            if let Some(sink) = &f.sink {
                let _ = writeln!(md, "- **Sink**: {sink}");
            }
            if let Some(impact) = &f.impact {
                let _ = writeln!(md, "- **Impact**: {impact}");
            }
            if let Some(rem) = &f.remediation {
                let _ = writeln!(md, "- **Remediation**: {rem}");
            }
            md.push('\n');
        }
    }
    md
}

/// Renders a SARIF 2.1.0 JSON report with `potato-review` tool metadata.
#[must_use]
pub fn render_sarif(run: &RunState, findings: &[FindingRecord]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": format!("CWE-{}", f.cwe_id),
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{}: {}", f.title, f.summary) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "potato-review",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/mistralai/vibe-security",
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "workingDirectory": { "uri": run.repo }
            }],
            "results": results,
        }]
    })
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a standalone HTML report with `potato` branding.
#[must_use]
pub fn render_html(run: &RunState, findings: &[FindingRecord]) -> String {
    let mut rows = String::new();
    for f in findings {
        let _ = writeln!(
            rows,
            "<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}</td><td>CWE-{}</td></tr>",
            escape_html(f.severity.as_str()),
            escape_html(&f.title),
            escape_html(&f.file),
            f.line,
            escape_html(&f.summary),
            f.cwe_id
        );
    }
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Potato Security Review Report</title>\n<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ddd;padding:.5rem;text-align:left}}th{{background:#f5f5f5}}</style>\n</head>\n<body>\n<h1>Potato Security Review Report</h1>\n<p><strong>Repo:</strong> {} | <strong>Scope:</strong> {} | <strong>Findings:</strong> {}</p>\n<table><thead><tr><th>Severity</th><th>Title</th><th>Location</th><th>Summary</th><th>CWE</th></tr></thead><tbody>\n{}</tbody></table>\n</body>\n</html>\n",
        escape_html(&run.repo),
        escape_html(&run.base_label),
        findings.len(),
        rows
    )
}

async fn handle_review_report(args: Value) -> Result<ToolOutput, McpError> {
    let run_dir = args.get("run").and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_arguments("review_report", "Missing required string parameter: run")
    })?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let findings = collect_findings(&run);
    let counts = severity_counts_json(&findings);

    let dir = Path::new(&run.dir);
    let findings_json_path = dir.join("findings.json");
    let md_path = dir.join("report.md");
    let sarif_path = dir.join("report.sarif");
    let html_path = dir.join("report.html");

    let md = render_markdown(&run, &findings);
    let sarif = render_sarif(&run, &findings);
    let html = render_html(&run, &findings);

    write_json_atomic(&findings_json_path, &findings)
        .map_err(|e| McpError::execution(e.to_string()))?;
    write_text_atomic(&md_path, &md).map_err(|e| McpError::execution(e.to_string()))?;
    write_json_atomic(&sarif_path, &sarif).map_err(|e| McpError::execution(e.to_string()))?;
    write_text_atomic(&html_path, &html).map_err(|e| McpError::execution(e.to_string()))?;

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
    let in_change = findings.iter().filter(|f| f.in_change).count();

    let url = if env::var("VIBE_SURFACE").as_deref() == Ok("work") {
        None
    } else {
        ReportServer::get_or_start()
            .await
            .ok()
            .map(|srv| async move {
                srv.register_dir(run.id.as_str(), PathBuf::from(&run.dir))
                    .await
            })
    };
    let url_str = match url {
        Some(fut) => Some(fut.await),
        None => None,
    };

    let mut text = format!(
        "Potato review report generated ({} finding(s), {done}/{total} files done).\nReport: {}\nSARIF: {}\nHTML: {}",
        findings.len(),
        md_path.display(),
        sarif_path.display(),
        html_path.display(),
    );
    if let Some(u) = &url_str {
        let _ = write!(text, "\nReport page: {u}");
    }

    let mut structured = json!({
        "text": text,
        "mode": run.mode.as_str(),
        "coverage": {
            "files": total,
            "done": done,
            "in_progress": in_progress,
            "pending": pending,
            "failed": failed,
            "timeout": timeout,
            "skipped": skipped,
            "complete": complete,
        },
        "counts": counts,
        "in_change": in_change,
        "merged": 0,
        "batches": run.batches,
        "files": {
            "findings_json": findings_json_path.to_string_lossy(),
            "markdown": md_path.to_string_lossy(),
            "sarif": sarif_path.to_string_lossy(),
            "html": html_path.to_string_lossy(),
        },
        "findings": findings,
    });
    if let Some(u) = url_str {
        structured["url"] = Value::String(u);
    }

    Ok(ToolOutput::new(text, structured))
}

async fn handle_open_report(args: Value) -> Result<ToolOutput, McpError> {
    if env::var("VIBE_SURFACE").as_deref() == Ok("work") {
        return Err(McpError::execution(
            "open_report works only in local CLI/Desktop mode, on the user's machine.",
        ));
    }
    let run_dir = args.get("run").and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_arguments("open_report", "Missing required string parameter: run")
    })?;
    let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
    let findings = collect_findings(&run);
    let html_path = Path::new(&run.dir).join("report.html");
    let html = render_html(&run, &findings);
    write_text_atomic(&html_path, &html).map_err(|e| McpError::execution(e.to_string()))?;

    let server = ReportServer::get_or_start()
        .await
        .map_err(|e| McpError::execution(format!("Failed to start report server: {e}")))?;
    let url = server
        .register_dir(run.id.as_str(), PathBuf::from(&run.dir))
        .await;

    let text = format!(
        "Report: {url}\nSaved copy: {}\n{} finding(s).\nThe link works while this session is open; the saved copy opens any time.",
        html_path.display(),
        findings.len()
    );
    let structured = json!({
        "text": text,
        "url": url,
        "saved_copy": html_path.to_string_lossy(),
        "findings": findings.len(),
    });
    Ok(ToolOutput::new(text, structured))
}
