//! MCP tool workflow registering `iac_inventory` and `iac_check` with exact schemas and validation.

use std::str::FromStr;

use mcp_core::{McpError, Tool, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::engine::{CheckOptions, run_iac_check};
use crate::inventory::{build_inventory, scan_workspace};
use crate::rules::{ALL_CHECKS, Severity};

const PATH_DESC: &str = "Folder to review, relative to the workspace (the user's files; `.` for all of it), or an absolute path inside it. Paths outside the workspace and symbolic links are refused; the error names the workspace.";
const WORKSPACE_DESC: &str = "Outside Vibe Work only: the absolute path of the project folder (your working directory), the same in every call. Files in the results are relative to it. Ignored in Vibe Work, where the workspace is the user's files.";

/// Composable MCP workflow registering `iac_inventory` and `iac_check`.
#[derive(Debug, Default, Clone, Copy)]
pub struct IacWorkflow;

impl Workflow for IacWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(inventory_tool_def(), handle_iac_inventory);
        registry.register(check_tool_def(), handle_iac_check);
    }
}

/// Builds the complete [`ToolRegistry`] for the `potato-iac-hardening` MCP server.
#[must_use]
pub fn build_registry() -> ToolRegistry {
    ToolRegistry::new().with_workflow(IacWorkflow)
}

fn common_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "openWorldHint": false,
        "idempotentHint": true
    })
}

fn common_execution() -> Value {
    json!({
        "taskSupport": "forbidden"
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "static JSON Schema literal for iac_inventory"
)]
fn inventory_tool_def() -> Tool {
    Tool::new(
        "iac_inventory",
        "Lists, deterministically, what a folder holds for an IaC hardening review: Terraform files, providers, every resource and data source (address <type>.<name>, file, line, whether it uses count/for_each), module calls (local folder or remote source), count/for_each/dynamic usage per folder, Kubernetes objects from plain YAML (Kind/namespace/name, file, line, one per --- document), parse errors, and what is out of scope (other providers, Helm templates, CloudFormation). Read-only; runs nothing, no network. Returns JSON: scope, summary, files, providers, resource_types, folders, modules, kubernetes_kinds, resources, kubernetes_objects, parse_errors, out_of_scope, skipped, notes (truncated: true when lists were cut to stay under 100,000 characters; then call again on a sub-folder). Call it once at the start of a review, then iac_check.",
        json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "path": {
                    "default": ".",
                    "description": PATH_DESC,
                    "type": "string",
                    "maxLength": 1024
                },
                "workspace": {
                    "description": WORKSPACE_DESC,
                    "type": "string",
                    "maxLength": 1024
                }
            }
        }),
    )
    .with_title("Inventory infrastructure-as-code")
    .with_annotations(common_annotations())
    .with_execution(common_execution())
    .with_output_schema(json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "scope": { "type": "string" },
            "summary": { "type": "string" },
            "files": {
                "type": "object",
                "propertyNames": { "type": "string" },
                "additionalProperties": { "type": "number" }
            },
            "providers": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "resources": { "type": "number" }
                    },
                    "required": ["name", "resources"],
                    "additionalProperties": false
                }
            },
            "resource_types": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "type": { "type": "string" },
                        "count": { "type": "number" }
                    },
                    "required": ["type", "count"],
                    "additionalProperties": false
                }
            },
            "folders": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "modules": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "kubernetes_kinds": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string" },
                        "count": { "type": "number" }
                    },
                    "required": ["kind", "count"],
                    "additionalProperties": false
                }
            },
            "resources": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "kubernetes_objects": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "parse_errors": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "out_of_scope": {
                "type": "array",
                "items": { "type": "string" }
            },
            "skipped": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "notes": {
                "type": "array",
                "items": { "type": "string" }
            },
            "truncated": { "type": "boolean" }
        },
        "required": [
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
            "parse_errors",
            "out_of_scope",
            "skipped",
            "notes"
        ],
        "additionalProperties": false
    }))
}

#[expect(
    clippy::too_many_lines,
    reason = "static JSON Schema literal for iac_check"
)]
fn check_tool_def() -> Tool {
    let check_count = ALL_CHECKS.len();
    Tool::new(
        "iac_check",
        format!(
            "Runs the potato-iac-hardening checks deterministically over a folder's Terraform (AWS, GCP, kubernetes_*) and plain Kubernetes YAML, and returns candidate findings for the model to verify. It resolves literals, variable defaults and tfvars, locals, string templates, jsonencode/heredoc/file() JSON, aws_iam_policy_document and google_iam_policy data sources, count/for_each over known collections, dynamic blocks and local module calls; values it cannot resolve give status \"unresolved\" with what would settle it. Each finding: check, severity, title, file, line, resource (the resource that holds the attribute; Terraform address or Kind/namespace/name), status (confirmed or unresolved), evidence (the quoted attribute), and when relevant verify (a judgement left to the model: a \"Not a finding when\" rule), unresolved, module (the module call chain), instances. Also returns counts, coverage (every checked resource type or kind: resources, instances checked, check IDs, findings: use it as the report's coverage table), implemented_checks, not_implemented, set_aside (statements dropped by a mechanical rule such as a narrowing IAM condition or a disabled firewall rule), unread_policies (policies to open by hand) and notes. Under 100,000 characters: lower-severity findings beyond the cap are counted in omitted_findings. Read-only; runs nothing, no network. {check_count} of the reference files' check IDs are implemented (listed in implemented_checks)."
        ),
        json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "path": {
                    "default": ".",
                    "description": PATH_DESC,
                    "type": "string",
                    "maxLength": 1024
                },
                "workspace": {
                    "description": WORKSPACE_DESC,
                    "type": "string",
                    "maxLength": 1024
                },
                "checks": {
                    "description": "Check IDs or prefixes to run, such as [\"AWS-IAM\", \"K8S-POD-01\"]. Default: all.",
                    "maxItems": 80,
                    "type": "array",
                    "items": {
                        "type": "string",
                        "maxLength": 32
                    }
                },
                "severity_min": {
                    "description": "Only return findings at or above this severity (counts and coverage still cover all). Default: low.",
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low"]
                }
            }
        }),
    )
    .with_title("Check infrastructure-as-code for hardening issues")
    .with_annotations(common_annotations())
    .with_execution(common_execution())
    .with_output_schema(json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "scope": { "type": "string" },
            "summary": { "type": "string" },
            "counts": {
                "type": "object",
                "propertyNames": { "type": "string" },
                "additionalProperties": { "type": "number" }
            },
            "how_to_use": { "type": "string" },
            "implemented_checks": {
                "type": "array",
                "items": { "type": "string" }
            },
            "not_implemented": {
                "type": "array",
                "items": { "type": "string" }
            },
            "coverage": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "set_aside": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "unread_policies": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "notes": {
                "type": "array",
                "items": { "type": "string" }
            },
            "omitted_findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": {}
                }
            },
            "truncated": { "type": "boolean" }
        },
        "required": [
            "scope",
            "summary",
            "counts",
            "how_to_use",
            "implemented_checks",
            "not_implemented",
            "coverage",
            "findings",
            "set_aside",
            "unread_policies",
            "notes"
        ],
        "additionalProperties": false
    }))
}

fn json_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn parse_opt_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    max_len: usize,
    issues: &mut Vec<String>,
) -> Option<String> {
    let val = obj.get(field)?;
    if let Some(s) = val.as_str() {
        if s.chars().count() > max_len {
            issues.push(format!(
                "Too big: expected string to have <={max_len} characters at {field}"
            ));
            return None;
        }
        Some(s.to_owned())
    } else {
        issues.push(format!(
            "Invalid input: expected string, received {} at {field}",
            json_type_name(val)
        ));
        None
    }
}

async fn handle_iac_inventory(args: Value) -> Result<ToolOutput, McpError> {
    let Some(obj) = args.as_object() else {
        return Err(McpError::invalid_arguments(
            "iac_inventory",
            format!(
                "Invalid input: expected object, received {}",
                json_type_name(&args)
            ),
        ));
    };
    let mut issues = Vec::new();
    let path = parse_opt_string(obj, "path", 1024, &mut issues);
    let workspace = parse_opt_string(obj, "workspace", 1024, &mut issues);
    if !issues.is_empty() {
        return Err(McpError::invalid_arguments(
            "iac_inventory",
            issues.join("\n"),
        ));
    }

    let result = tokio::task::spawn_blocking(move || {
        let scan = scan_workspace(path.as_deref(), workspace.as_deref())?;
        Ok::<Value, crate::scanner::UserFacingError>(build_inventory(&scan))
    })
    .await
    .map_err(|err| {
        McpError::execution(format!(
            "The tool failed: {err}. Fall back to the ripgrep recipes in references/inventory.md."
        ))
    })?;

    match result {
        Ok(payload) => Ok(ToolOutput::new(payload.to_string(), payload)),
        Err(err) => Err(McpError::execution(err.0)),
    }
}

async fn handle_iac_check(args: Value) -> Result<ToolOutput, McpError> {
    let Some(obj) = args.as_object() else {
        return Err(McpError::invalid_arguments(
            "iac_check",
            format!(
                "Invalid input: expected object, received {}",
                json_type_name(&args)
            ),
        ));
    };

    let mut issues = Vec::new();
    let path = parse_opt_string(obj, "path", 1024, &mut issues);
    let workspace = parse_opt_string(obj, "workspace", 1024, &mut issues);

    let checks = if let Some(val) = obj.get("checks") {
        if let Some(arr) = val.as_array() {
            if arr.len() > 80 {
                issues.push("Too big: expected array to have <=80 items at checks".to_owned());
            }
            let mut list = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                if let Some(s) = item.as_str() {
                    if s.chars().count() > 32 {
                        issues.push(format!(
                            "Too big: expected string to have <=32 characters at checks.{i}"
                        ));
                    } else {
                        list.push(s.to_owned());
                    }
                } else {
                    issues.push(format!(
                        "Invalid input: expected string, received {} at checks.{i}",
                        json_type_name(item)
                    ));
                }
            }
            Some(list)
        } else {
            issues.push(format!(
                "Invalid input: expected array, received {} at checks",
                json_type_name(val)
            ));
            None
        }
    } else {
        None
    };

    let severity_min = if let Some(val) = obj.get("severity_min") {
        if let Some(sev) = val.as_str().and_then(|s| Severity::from_str(s).ok()) {
            Some(sev)
        } else {
            issues.push(
                "Invalid option: expected one of \"critical\"|\"high\"|\"medium\"|\"low\" at severity_min"
                    .to_owned(),
            );
            None
        }
    } else {
        None
    };

    if !issues.is_empty() {
        return Err(McpError::invalid_arguments("iac_check", issues.join("\n")));
    }

    let opts = CheckOptions {
        checks,
        severity_min,
    };
    let result = tokio::task::spawn_blocking(move || {
        let scan = scan_workspace(path.as_deref(), workspace.as_deref())?;
        run_iac_check(&scan, &opts)
    })
    .await
    .map_err(|err| {
        McpError::execution(format!(
            "The tool failed: {err}. Fall back to the ripgrep recipes in references/inventory.md."
        ))
    })?;

    match result {
        Ok(payload) => Ok(ToolOutput::new(payload.to_string(), payload)),
        Err(err) => Err(McpError::execution(err.0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use mcp_core::{ServerInfo, serve};

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[tokio::test]
    async fn tools_list_definitions_match_reference_schemas() {
        let info = ServerInfo::new("potato-iac-hardening", env!("CARGO_PKG_VERSION"));
        let registry = build_registry();
        let req = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n";
        let mut out = Vec::new();
        serve(&info, &registry, &req[..], &mut out)
            .await
            .expect("serve");
        let resp: Value = serde_json::from_slice(&out).expect("parse response");
        let got_tools = resp["result"]["tools"].as_array().expect("got tools");

        let golden_raw =
            fs::read_to_string(golden_dir().join("tools_list.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw.replace(
            "Runs the iac-hardening checks",
            "Runs the potato-iac-hardening checks",
        ))
        .expect("parse golden");
        let want_tools = golden["tools"].as_array().expect("want tools");

        assert_eq!(got_tools.len(), want_tools.len());
        for want in want_tools {
            let name = want["name"].as_str().expect("name");
            let got = got_tools
                .iter()
                .find(|t| t["name"].as_str() == Some(name))
                .expect("matching tool");
            assert_eq!(got, want, "tool schema mismatch for {name}");
            assert_eq!(
                got.to_string(),
                want.to_string(),
                "tool JSON key-order mismatch for {name}"
            );
        }
    }

    #[tokio::test]
    async fn validates_invalid_arguments_in_reference_wording() {
        let info = ServerInfo::new("potato-iac-hardening", env!("CARGO_PKG_VERSION"));
        let registry = build_registry();
        let reqs = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"iac_inventory","arguments":{"path":123}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"iac_check","arguments":{"severity_min":"bogus"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"iac_check","arguments":{"checks":"AWS"}}}"#,
            "\n",
        );
        let mut out = Vec::new();
        serve(&info, &registry, reqs.as_bytes(), &mut out)
            .await
            .expect("serve");
        let lines: Vec<Value> = String::from_utf8(out)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(
            lines[0]["result"]["content"][0]["text"],
            "MCP error -32602: Input validation error: Invalid arguments for tool iac_inventory: Invalid input: expected string, received number at path"
        );
        assert_eq!(
            lines[1]["result"]["content"][0]["text"],
            "MCP error -32602: Input validation error: Invalid arguments for tool iac_check: Invalid option: expected one of \"critical\"|\"high\"|\"medium\"|\"low\" at severity_min"
        );
        assert_eq!(
            lines[2]["result"]["content"][0]["text"],
            "MCP error -32602: Input validation error: Invalid arguments for tool iac_check: Invalid input: expected array, received string at checks"
        );
    }
}
