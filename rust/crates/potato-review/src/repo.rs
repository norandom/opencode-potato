//! Path-confined repository inspection tools (`repo_read`, `repo_list`, `repo_search`, `file_diff`).

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use grep_regex::RegexMatcherBuilder;
use grep_searcher::SearcherBuilder;
use grep_searcher::sinks::UTF8;
use ignore::WalkBuilder;
use mcp_core::{McpError, ToolOutput, ToolRegistry, Workflow};
use serde_json::{Value, json};

use crate::git;
use crate::schemas::tool_def;
use crate::spawn_blocking_tool;
use crate::state::{
    clean_canonical_path, confine_path, load_run, normalize_rel_path, strip_windows_verbatim_str,
};

/// Default maximum lines returned by `repo_read`.
const DEFAULT_READ_LINES: usize = 200;
/// Maximum lines returned by `repo_list`.
const MAX_LIST_FILES: usize = 500;
/// Default maximum matches returned by `repo_search`.
const MAX_SEARCH_MATCHES: usize = 200;

/// Output mode for `repo_search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchOutputMode {
    /// Emit matching lines (`file:line:text`).
    #[default]
    Lines,
    /// Emit unique matching file paths.
    Files,
    /// Emit per-file match counts.
    Count,
}

impl SearchOutputMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "lines" => Some(Self::Lines),
            "files" => Some(Self::Files),
            "count" => Some(Self::Count),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Lines => "lines",
            Self::Files => "files",
            Self::Count => "count",
        }
    }
}

/// Options controlling `repo_search` execution.
#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// Treat `pattern` as a literal string rather than a regular expression.
    pub fixed: bool,
    /// Case-insensitive matching.
    pub ignore_case: bool,
    /// Optional glob filter (e.g. `*.js` or `src/**/*.ts`).
    pub glob: Option<String>,
    /// Optional explicit confined file list to search instead of walking `search_root`.
    pub explicit_files: Vec<PathBuf>,
    /// Output format (`lines`, `files`, or `count`).
    pub output: SearchOutputMode,
    /// Number of surrounding context lines (`0..=5`).
    pub context: usize,
    /// Number of leading matches to skip.
    pub offset: usize,
    /// Maximum matches to return.
    pub max_results: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            fixed: false,
            ignore_case: false,
            glob: None,
            explicit_files: Vec::new(),
            output: SearchOutputMode::Lines,
            context: 0,
            offset: 0,
            max_results: MAX_SEARCH_MATCHES,
        }
    }
}

/// Workflow registering the 4 repository inspection tools.
#[derive(Debug, Default)]
pub struct RepoWorkflow;

impl Workflow for RepoWorkflow {
    fn register(self, registry: &mut ToolRegistry) {
        registry.register(tool_def("repo_read"), |args| {
            spawn_blocking_tool(args, handle_repo_read)
        });
        registry.register(tool_def("repo_list"), |args| {
            spawn_blocking_tool(args, handle_repo_list)
        });
        registry.register(tool_def("repo_search"), |args| {
            spawn_blocking_tool(args, handle_repo_search)
        });
        registry.register(tool_def("file_diff"), |args| {
            spawn_blocking_tool(args, handle_file_diff)
        });
    }
}

fn resolve_repo_root(tool: &str, args: &Value) -> Result<(String, Option<String>), McpError> {
    if let Some(run_dir) = args.get("run").and_then(Value::as_str) {
        let run = load_run(run_dir).map_err(|e| McpError::execution(e.to_string()))?;
        return Ok((run.repo, run.base));
    }
    if let Some(map_dir) = args.get("map").and_then(Value::as_str) {
        let map =
            crate::state::load_map(map_dir).map_err(|e| McpError::execution(e.to_string()))?;
        return Ok((map.repo, None));
    }
    if let Some(repo) = args.get("repo").and_then(Value::as_str) {
        return Ok((repo.to_owned(), None));
    }
    Err(McpError::invalid_arguments(
        tool,
        "Missing required run, map, or repo parameter.",
    ))
}

fn is_compact_omitted_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("import ")
        || matches!(trimmed, "}" | "};" | "}," | ")" | ");" | "]" | "];")
}

fn expand_braces(pattern: &str) -> Vec<String> {
    if let Some(open) = pattern.find('{')
        && let Some(rel_close) = pattern[open + 1..].find('}')
    {
        let close = open + 1 + rel_close;
        let prefix = &pattern[..open];
        let body = &pattern[open + 1..close];
        let suffix = &pattern[close + 1..];
        let mut expanded = Vec::new();
        for alt in body.split(',') {
            for rest in expand_braces(suffix) {
                expanded.push(format!("{prefix}{alt}{rest}"));
            }
        }
        return expanded;
    }
    vec![pattern.to_owned()]
}

enum GlobToken {
    DoubleStarSlash,
    DoubleStar,
    Star,
    Question,
    Lit(char),
}

fn tokenize_glob(pattern: &[char]) -> Vec<GlobToken> {
    let mut tokens = Vec::with_capacity(pattern.len());
    let mut i = 0;
    while i < pattern.len() {
        if i + 1 < pattern.len() && pattern[i] == '*' && pattern[i + 1] == '*' {
            i += 2;
            if i < pattern.len() && pattern[i] == '/' {
                i += 1;
                tokens.push(GlobToken::DoubleStarSlash);
            } else {
                tokens.push(GlobToken::DoubleStar);
            }
        } else if pattern[i] == '*' {
            i += 1;
            tokens.push(GlobToken::Star);
        } else if pattern[i] == '?' {
            i += 1;
            tokens.push(GlobToken::Question);
        } else {
            tokens.push(GlobToken::Lit(pattern[i]));
            i += 1;
        }
    }
    tokens
}

fn glob_match_single(pattern: &[char], text: &[char]) -> bool {
    let tokens = tokenize_glob(pattern);
    let mut curr = vec![false; text.len() + 1];
    curr[0] = true;

    for tok in &tokens {
        let mut next = vec![false; text.len() + 1];
        for (k, &reachable) in curr.iter().enumerate() {
            if !reachable {
                continue;
            }
            match tok {
                GlobToken::DoubleStarSlash => {
                    next[k] = true;
                    for j in (k + 1)..=text.len() {
                        if text[j - 1] == '/' {
                            next[j] = true;
                        }
                    }
                }
                GlobToken::DoubleStar => {
                    for slot in &mut next[k..] {
                        *slot = true;
                    }
                }
                GlobToken::Star => {
                    next[k] = true;
                    for j in k..text.len() {
                        if text[j] == '/' {
                            break;
                        }
                        next[j + 1] = true;
                    }
                }
                GlobToken::Question => {
                    if k < text.len() && text[k] != '/' {
                        next[k + 1] = true;
                    }
                }
                GlobToken::Lit(ch) => {
                    if k < text.len() && text[k] == *ch {
                        next[k + 1] = true;
                    }
                }
            }
        }
        curr = next;
    }

    curr[text.len()]
}

fn matches_glob(rel_path: &str, glob_raw: &str) -> bool {
    let cleaned = glob_raw.trim().replace('\\', "/");
    if cleaned.is_empty() {
        return true;
    }
    let has_slash = cleaned.contains('/');
    let target = if has_slash {
        rel_path
    } else {
        rel_path.rsplit('/').next().unwrap_or(rel_path)
    };
    let target_chars: Vec<char> = target.chars().collect();
    expand_braces(&cleaned).into_iter().any(|pat| {
        let pat_chars: Vec<char> = pat.chars().collect();
        glob_match_single(&pat_chars, &target_chars)
    })
}

fn strip_repo_prefix(canonical_repo: &Path, raw_line: &str) -> String {
    let normalized_repo =
        strip_windows_verbatim_str(&canonical_repo.to_string_lossy()).replace('\\', "/");
    let repo_prefix = format!("{}/", normalized_repo.trim_end_matches('/'));
    let normalized_line = strip_windows_verbatim_str(raw_line).replace('\\', "/");
    if let Some(rest) = normalized_line.strip_prefix(&repo_prefix) {
        return rest.to_owned();
    }
    // Also tolerate case-insensitive Windows drive prefix differences on the path portion.
    if let Some((path_part, rest)) = normalized_line.split_once(':') {
        let full_candidate = if path_part.len() == 1 {
            // Windows drive letter like `C:/repo/file.js:10:code`
            if let Some((path_after_drive, tail)) = rest.split_once(':') {
                let candidate = format!("{path_part}:{path_after_drive}");
                let trimmed = candidate
                    .strip_prefix(&repo_prefix)
                    .or_else(|| {
                        candidate
                            .to_ascii_lowercase()
                            .starts_with(&repo_prefix.to_ascii_lowercase())
                            .then(|| &candidate[repo_prefix.len()..])
                    })
                    .unwrap_or(&candidate);
                return format!("{trimmed}:{tail}");
            }
            None
        } else {
            Some(path_part)
        };
        if let Some(p) = full_candidate
            && let Some(stripped) = p.strip_prefix(&repo_prefix)
        {
            return format!("{stripped}:{rest}");
        }
    }
    raw_line.to_owned()
}

fn handle_repo_read(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "repo_read";
    let (repo_str, _) = resolve_repo_root(TOOL, args)?;
    let rel_raw = args.get("path").and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required string parameter: path")
    })?;
    let repo_root = Path::new(&repo_str);
    let abs_path =
        confine_path(repo_root, rel_raw).map_err(|e| McpError::execution(e.to_string()))?;
    if !abs_path.is_file() {
        return Err(McpError::execution(format!("File not found: {rel_raw}")));
    }
    let content = fs::read_to_string(&abs_path)
        .map_err(|e| McpError::execution(format!("Failed to read {rel_raw}: {e}")))?;
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    let from = args
        .get("start")
        .or_else(|| args.get("from"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1)
        .max(1);
    let to = args
        .get("end")
        .or_else(|| args.get("to"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or_else(|| from.saturating_add(DEFAULT_READ_LINES - 1))
        .min(total_lines.max(1));
    let compact = args
        .get("compact")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut rendered = String::new();
    let mut omitted = 0usize;
    if total_lines > 0 && from <= total_lines {
        for (idx, line) in lines[from - 1..to.min(total_lines)].iter().enumerate() {
            if compact && is_compact_omitted_line(line) {
                omitted += 1;
                continue;
            }
            let line_no = from + idx;
            let _ = writeln!(rendered, "{line_no:>4}: {line}");
        }
    }
    if compact && omitted > 0 {
        let _ = writeln!(
            rendered,
            "(compact: {omitted} blank, comment, import or closing-bracket lines left out)"
        );
    }
    let norm = normalize_rel_path(rel_raw);
    let text = format!("{norm} (lines {from}-{to} of {total_lines})\n{rendered}");
    let structured = json!({
        "text": text,
        "path": norm,
        "start": from,
        "end": to,
        "total_lines": total_lines,
        "compact": compact,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_repo_list(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "repo_list";
    let (repo_str, _) = resolve_repo_root(TOOL, args)?;
    let repo_root = Path::new(&repo_str);
    let subdir = args.get("path").and_then(Value::as_str).unwrap_or("");
    let glob_filter = args
        .get("glob")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let canonical_repo =
        clean_canonical_path(repo_root).map_err(|e| McpError::execution(e.to_string()))?;
    let walk_root = if subdir.is_empty() {
        canonical_repo.clone()
    } else {
        confine_path(repo_root, subdir).map_err(|e| McpError::execution(e.to_string()))?
    };

    let mut files = Vec::new();
    let walker = WalkBuilder::new(&walk_root)
        .hidden(true)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .build();

    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let entry_path =
                clean_canonical_path(entry.path()).unwrap_or_else(|_| entry.path().to_path_buf());
            if let Ok(rel) = entry_path.strip_prefix(&canonical_repo) {
                let norm = normalize_rel_path(&rel.to_string_lossy());
                if !norm.starts_with(".git/")
                    && !norm.starts_with(".potato-review/")
                    && !norm.starts_with(".potato-map/")
                    && glob_filter.is_none_or(|g| matches_glob(&norm, g))
                {
                    files.push(norm);
                }
            }
        }
    }
    files.sort();
    let truncated = files.len() > MAX_LIST_FILES;
    if truncated {
        files.truncate(MAX_LIST_FILES);
    }
    let count = files.len();
    let text = files.join("\n");
    let structured = json!({
        "text": text,
        "count": count,
        "truncated": truncated,
        "files": files,
    });
    Ok(ToolOutput::new(text, structured))
}

fn handle_repo_search(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "repo_search";
    let (repo_str, _) = resolve_repo_root(TOOL, args)?;
    let pattern = args.get("pattern").and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required string parameter: pattern")
    })?;
    let subdir = args.get("path").and_then(Value::as_str).unwrap_or("");
    let repo_root = Path::new(&repo_str);
    let canonical_repo =
        clean_canonical_path(repo_root).map_err(|e| McpError::execution(e.to_string()))?;
    let search_root = if subdir.is_empty() {
        canonical_repo.clone()
    } else {
        confine_path(repo_root, subdir).map_err(|e| McpError::execution(e.to_string()))?
    };

    let output_mode = match args.get("output").and_then(Value::as_str) {
        Some(raw) => SearchOutputMode::parse(raw).ok_or_else(|| {
            McpError::invalid_arguments(TOOL, format!("Invalid output mode: {raw}"))
        })?,
        None => SearchOutputMode::Lines,
    };

    let mut explicit_files = Vec::new();
    if let Some(files_arr) = args.get("files").and_then(Value::as_array) {
        for raw in files_arr {
            if let Some(rel) = raw.as_str() {
                let confined =
                    confine_path(repo_root, rel).map_err(|e| McpError::execution(e.to_string()))?;
                if confined.is_file() {
                    explicit_files.push(confined);
                }
            }
        }
        explicit_files.sort();
        explicit_files.dedup();
    }

    let options = SearchOptions {
        fixed: args.get("fixed").and_then(Value::as_bool).unwrap_or(false),
        ignore_case: args
            .get("ignore_case")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        glob: args
            .get("glob")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned),
        explicit_files,
        output: output_mode,
        context: args
            .get("context")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .map_or(0, |v| v.min(5)),
        offset: args
            .get("offset")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0),
        max_results: args
            .get("max_results")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .map_or(MAX_SEARCH_MATCHES, |v| v.clamp(1, 500)),
    };

    let raw_lines = search_repo_with_options(&canonical_repo, &search_root, pattern, &options)?;
    Ok(format_search_output(pattern, raw_lines, &options))
}

fn format_search_output(
    pattern: &str,
    raw_lines: Vec<String>,
    options: &SearchOptions,
) -> ToolOutput {
    match options.output {
        SearchOutputMode::Files => {
            let mut file_set: Vec<String> = Vec::new();
            for entry in &raw_lines {
                if let Some((file_part, _)) = entry.split_once(':')
                    && !file_set.contains(&file_part.to_owned())
                {
                    file_set.push(file_part.to_owned());
                }
            }
            let total = file_set.len();
            let truncated = total > options.offset.saturating_add(options.max_results);
            let paged: Vec<String> = file_set
                .into_iter()
                .skip(options.offset)
                .take(options.max_results)
                .collect();
            let text = if paged.is_empty() {
                format!("No matches for /{pattern}/.")
            } else {
                paged.join("\n")
            };
            let structured = json!({
                "text": text,
                "matches": total,
                "truncated": truncated,
                "output": options.output.as_str(),
                "files": paged,
            });
            ToolOutput::new(text, structured)
        }
        SearchOutputMode::Count => {
            let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
            for entry in &raw_lines {
                if let Some((file_part, _)) = entry.split_once(':') {
                    *per_file.entry(file_part.to_owned()).or_insert(0) += 1;
                }
            }
            let total_files = per_file.len();
            let truncated = total_files > options.offset.saturating_add(options.max_results);
            let counts: Vec<Value> = per_file
                .iter()
                .skip(options.offset)
                .take(options.max_results)
                .map(|(file, count)| json!({ "file": file, "count": count }))
                .collect();
            let text_lines: Vec<String> = per_file
                .iter()
                .skip(options.offset)
                .take(options.max_results)
                .map(|(file, count)| format!("{file}:{count}"))
                .collect();
            let text = if text_lines.is_empty() {
                format!("No matches for /{pattern}/.")
            } else {
                text_lines.join("\n")
            };
            let structured = json!({
                "text": text,
                "matches": total_files,
                "truncated": truncated,
                "output": options.output.as_str(),
                "counts": counts,
            });
            ToolOutput::new(text, structured)
        }
        SearchOutputMode::Lines => {
            let total = raw_lines.len();
            let truncated = total > options.offset.saturating_add(options.max_results);
            let paged: Vec<String> = raw_lines
                .into_iter()
                .skip(options.offset)
                .take(options.max_results)
                .collect();
            let output_text = paged.join("\n");
            let text = if output_text.is_empty() {
                format!("No matches for /{pattern}/.")
            } else {
                output_text
            };
            let structured = json!({
                "text": text,
                "matches": total,
                "truncated": truncated,
                "output": options.output.as_str(),
                "lines": paged,
            });
            ToolOutput::new(text, structured)
        }
    }
}

/// Searches `search_root` using `POTATO_RG` if set and executable, otherwise native `ignore` + `grep-searcher`.
pub fn search_repo(
    canonical_repo: &Path,
    search_root: &Path,
    pattern: &str,
) -> Result<(Vec<String>, bool), McpError> {
    let options = SearchOptions::default();
    let mut lines = search_repo_with_options(canonical_repo, search_root, pattern, &options)?;
    let truncated = lines.len() > MAX_SEARCH_MATCHES;
    if truncated {
        lines.truncate(MAX_SEARCH_MATCHES);
    }
    Ok((lines, truncated))
}

fn search_with_potato_rg(
    rg_bin: &str,
    canonical_repo: &Path,
    search_root: &Path,
    pattern: &str,
    options: &SearchOptions,
) -> Option<Vec<String>> {
    let mut cmd = Command::new(rg_bin);
    cmd.args(["--line-number", "--no-heading", "--color=never"]);
    if options.fixed {
        cmd.arg("--fixed-strings");
    }
    if options.ignore_case {
        cmd.arg("--ignore-case");
    }
    if let Some(glob) = &options.glob {
        cmd.args(["--glob", glob.as_str()]);
    }
    if options.context > 0 && options.output == SearchOutputMode::Lines {
        cmd.args(["--context", &options.context.to_string()]);
    }
    // Always terminate options with `--` so patterns starting with `-` cannot inject rg flags.
    cmd.arg("--").arg(pattern);
    if options.explicit_files.is_empty() {
        cmd.arg(search_root);
    } else {
        for file in &options.explicit_files {
            cmd.arg(file);
        }
    }
    cmd.current_dir(canonical_repo);

    let out = cmd.output().ok()?;
    if !out.status.success() && out.status.code() != Some(1) {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines: Vec<String> = stdout
        .lines()
        .filter(|l| !l.is_empty() && *l != "--")
        .map(|l| strip_repo_prefix(canonical_repo, l))
        .collect();
    lines.sort();
    Some(lines)
}

/// Searches `search_root` with full [`SearchOptions`] support.
pub fn search_repo_with_options(
    canonical_repo: &Path,
    search_root: &Path,
    pattern: &str,
    options: &SearchOptions,
) -> Result<Vec<String>, McpError> {
    if let Ok(rg_bin) = env::var("POTATO_RG")
        && !rg_bin.is_empty()
        && rg_bin != "none"
        && let Some(lines) =
            search_with_potato_rg(&rg_bin, canonical_repo, search_root, pattern, options)
    {
        return Ok(lines);
    }

    let matcher = RegexMatcherBuilder::new()
        .fixed_strings(options.fixed)
        .case_insensitive(options.ignore_case)
        .build(pattern)
        .map_err(|e| {
            McpError::invalid_arguments("repo_search", format!("Invalid search regex: {e}"))
        })?;
    let mut searcher = SearcherBuilder::new().line_number(true).build();
    let collect_cap = options
        .offset
        .saturating_add(options.max_results)
        .saturating_add(1)
        .max(MAX_SEARCH_MATCHES + 1);

    let files: Vec<PathBuf> = if options.explicit_files.is_empty() {
        let mut found = Vec::new();
        let walker = WalkBuilder::new(search_root)
            .hidden(true)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .build();
        for entry in walker.flatten() {
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                found.push(
                    clean_canonical_path(entry.path())
                        .unwrap_or_else(|_| entry.path().to_path_buf()),
                );
            }
        }
        found.sort();
        found
    } else {
        options.explicit_files.clone()
    };

    let mut results = Vec::new();
    for file_path in files {
        let rel = file_path.strip_prefix(canonical_repo).map_or_else(
            |_| normalize_rel_path(&file_path.to_string_lossy()),
            |p| normalize_rel_path(&p.to_string_lossy()),
        );
        if rel.starts_with(".git/")
            || rel.starts_with(".potato-review/")
            || rel.starts_with(".potato-map/")
        {
            continue;
        }
        if let Some(glob) = &options.glob
            && !matches_glob(&rel, glob)
        {
            continue;
        }

        let mut hit_limit = false;
        let _ = searcher.search_path(
            &matcher,
            &file_path,
            UTF8(|line_num, line| {
                if options.output == SearchOutputMode::Lines && results.len() >= collect_cap {
                    hit_limit = true;
                    return Ok(false);
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                results.push(format!("{rel}:{line_num}:{trimmed}"));
                Ok(true)
            }),
        );
        if hit_limit {
            break;
        }
    }
    Ok(results)
}

fn handle_file_diff(args: &Value) -> Result<ToolOutput, McpError> {
    const TOOL: &str = "file_diff";
    let (repo_str, base_opt) = resolve_repo_root(TOOL, args)?;
    let rel_raw = args.get("path").and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_arguments(TOOL, "Missing required string parameter: path")
    })?;
    let repo_root = Path::new(&repo_str);
    let _ = confine_path(repo_root, rel_raw).map_err(|e| McpError::execution(e.to_string()))?;
    let norm = normalize_rel_path(rel_raw);
    let base = base_opt.as_deref().unwrap_or("HEAD~1");
    let diff =
        git::diff_file(repo_root, base, &norm).map_err(|e| McpError::execution(e.to_string()))?;
    let text = if diff.is_empty() {
        format!("No diff for {norm} against {base}.")
    } else {
        diff.clone()
    };
    let structured = json!({
        "text": text,
        "path": norm,
        "base": base,
        "diff": diff,
    });
    Ok(ToolOutput::new(text, structured))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching_handles_basename_paths_and_braces() {
        assert!(matches_glob("src/app.js", "*.js"));
        assert!(!matches_glob("src/app.ts", "*.js"));
        assert!(matches_glob("lib/util.js", "lib/*.js"));
        assert!(!matches_glob("src/app.js", "lib/*.js"));
        assert!(matches_glob(
            "src/deep/nested/file.tsx",
            "src/**/*.{ts,tsx}"
        ));
        assert!(matches_glob("src/file.ts", "src/**/*.{ts,tsx}"));
        assert!(matches_glob("src/a/file.tsx", "src/**/file.tsx"));
        assert!(matches_glob("src/file.tsx", "src/**/file.tsx"));
        assert!(!matches_glob("src/abfile.tsx", "src/**/file.tsx"));
        assert!(!matches_glob(
            "src/deep/nested/file.js",
            "src/**/*.{ts,tsx}"
        ));
    }

    #[test]
    fn strip_repo_prefix_handles_unix_and_windows_paths() {
        assert_eq!(
            strip_repo_prefix(Path::new("/tmp/repo"), "/tmp/repo/src/app.js:3:foo"),
            "src/app.js:3:foo"
        );
        assert_eq!(
            strip_repo_prefix(
                Path::new(r"C:\work\repo"),
                r"\\?\C:\work\repo\src\app.js:3:foo"
            ),
            "src/app.js:3:foo"
        );
    }

    #[test]
    fn native_search_handles_leading_dash_fixed_case_and_glob() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = clean_canonical_path(tmp.path()).expect("canonical");
        fs::create_dir_all(root.join("lib")).expect("mkdir");
        fs::write(
            root.join("lib/util.js"),
            "export const flag = '--secret';\nexport function helper() { return 'Hello'; }\n",
        )
        .expect("write");

        let fixed_opts = SearchOptions {
            fixed: true,
            ..SearchOptions::default()
        };
        let fixed_hits =
            search_repo_with_options(&root, &root, "--secret", &fixed_opts).expect("fixed search");
        assert_eq!(fixed_hits.len(), 1);
        assert!(fixed_hits[0].contains("lib/util.js:1:"));

        let icase_opts = SearchOptions {
            ignore_case: true,
            glob: Some("lib/*.js".to_owned()),
            ..SearchOptions::default()
        };
        let icase_hits =
            search_repo_with_options(&root, &root, "hello", &icase_opts).expect("icase search");
        assert_eq!(icase_hits.len(), 1);
        assert!(icase_hits[0].contains("lib/util.js:2:"));
    }
}
