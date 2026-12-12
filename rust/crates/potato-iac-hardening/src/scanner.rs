//! Workspace confinement, safe file reads, and deterministic directory walking.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

/// Maximum directory entries visited during a scan.
pub const MAX_FILES: usize = 20_000;
/// Maximum size in bytes of an individual parsed `IaC` file (2 MiB).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum cumulative bytes parsed in a single scan (64 MiB).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum bytes read by Terraform `file()` / `templatefile()` calls (1 MiB).
pub const MAX_READ_FILE_BYTES: u64 = 1024 * 1024;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".terraform",
    "node_modules",
    ".vibe",
    ".venv",
    "__pycache__",
    ".terragrunt-cache",
];

/// Domain errors returned when validating workspace or target paths.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct UserFacingError(pub String);

impl UserFacingError {
    /// Creates a new user-facing error with an exact message.
    #[must_use]
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Validated, symlink-free scan target inside a canonical workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceTarget {
    /// Canonical absolute workspace root.
    pub workspace: PathBuf,
    /// Canonical absolute path of the folder being scanned.
    pub abs: PathBuf,
    /// POSIX-style relative path from `workspace` to `abs` (`"."` when equal).
    pub rel: String,
}

/// A discovered file inside the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    /// POSIX-style path relative to the scanned folder.
    pub rel: String,
    /// Absolute path on disk.
    pub abs: PathBuf,
    /// File size in bytes.
    pub size: u64,
}

/// A file or directory skipped during scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedEntry {
    /// POSIX-style path relative to the scanned folder.
    pub path: String,
    /// Reason the entry was skipped.
    pub reason: String,
}

/// Result of walking a directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WalkResult {
    /// Matching files sorted lexicographically by [`WalkedFile::rel`].
    pub files: Vec<WalkedFile>,
    /// Unreadable directories or skipped symlinks.
    pub skipped: Vec<SkippedEntry>,
    /// True if [`MAX_FILES`] was exceeded before completing the walk.
    pub truncated: bool,
}

fn workspace_hint() -> &'static str {
    if env::var("VIBE_WORKSPACE").is_ok_and(|v| !v.trim().is_empty()) {
        ""
    } else {
        " Outside Vibe Work, pass `workspace`: the absolute path of the project folder."
    }
}

fn default_workspace() -> PathBuf {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Ok(plugin_root) = env::var("PLUGIN_ROOT") else {
        return cwd;
    };
    let resolved_plugin = lexical_resolve(&cwd, Path::new(&plugin_root));
    let resolved_cwd = lexical_resolve(&cwd, &cwd);
    if resolved_plugin != resolved_cwd {
        return cwd;
    }

    let marker = format!(
        "{}.vibe{}plugins{}",
        std::path::MAIN_SEPARATOR,
        std::path::MAIN_SEPARATOR,
        std::path::MAIN_SEPARATOR
    );
    let plugin_str = resolved_plugin.to_string_lossy();
    let home = env::var("HOME").ok();
    if let Some(idx) = plugin_str.rfind(&marker)
        && idx > 0
    {
        let prefix = PathBuf::from(&plugin_str[..idx]);
        let same_as_home = home
            .as_deref()
            .is_some_and(|h| lexical_resolve(&cwd, Path::new(h)) == lexical_resolve(&cwd, &prefix));
        if !same_as_home {
            return prefix;
        }
    }
    if let Some(h) = home
        && !h.trim().is_empty()
    {
        return PathBuf::from(h);
    }
    cwd
}

fn strip_windows_verbatim_str(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    }
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(strip_windows_verbatim_str(s)),
        None => path,
    }
}

fn resolve_workspace_root(workspace: Option<&str>) -> Result<PathBuf, UserFacingError> {
    let raw = if let Ok(env_ws) = env::var("VIBE_WORKSPACE")
        && !env_ws.trim().is_empty()
    {
        PathBuf::from(env_ws)
    } else if let Some(ws) = workspace
        && !ws.trim().is_empty()
    {
        if ws.contains('\0') {
            return Err(UserFacingError::new(
                "The workspace contains a NUL character.",
            ));
        }
        let trimmed = ws.trim();
        let path = Path::new(trimmed);
        if !path.is_absolute() {
            return Err(UserFacingError::new(format!(
                "The workspace must be an absolute path (the project folder), not {ws}."
            )));
        }
        PathBuf::from(trimmed)
    } else {
        default_workspace()
    };

    fs::canonicalize(&raw)
        .map(strip_windows_verbatim)
        .map_err(|_| {
            UserFacingError::new(format!(
                "The workspace folder {} does not exist.",
                raw.display()
            ))
        })
}

/// Validates and resolves `path` inside `workspace`, rejecting traversal and symlinks.
pub fn resolve_target(
    path: Option<&str>,
    workspace: Option<&str>,
) -> Result<WorkspaceTarget, UserFacingError> {
    let ws = resolve_workspace_root(workspace)?;
    let raw_path = path.unwrap_or(".").trim();
    let display_path = if raw_path.is_empty() { "." } else { raw_path };
    if display_path.contains('\0') {
        return Err(UserFacingError::new("The path contains a NUL character."));
    }

    let cleaned_input = strip_windows_verbatim_str(display_path);
    let resolved = lexical_resolve(&ws, Path::new(&cleaned_input));
    let rel_path = match resolved.strip_prefix(&ws) {
        Ok(rel) => rel.to_path_buf(),
        Err(_) => {
            return Err(UserFacingError::new(format!(
                "The path {display_path} is outside the workspace ({}). Give a folder inside it, relative to it.{}",
                ws.display(),
                workspace_hint()
            )));
        }
    };

    let mut cur = ws.clone();
    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|_| {
            UserFacingError::new(format!(
                "The folder {display_path} does not exist in the workspace ({}).{}",
                ws.display(),
                workspace_hint()
            ))
        })?;
        if meta.file_type().is_symlink() {
            let sym_rel = cur
                .strip_prefix(&ws)
                .map_or_else(|_| cur.display().to_string(), path_to_posix);
            return Err(UserFacingError::new(format!(
                "The path {display_path} goes through a symbolic link ({sym_rel}): the tools don't follow links. Give the real folder."
            )));
        }
    }

    let target_meta = fs::metadata(&resolved).map_err(|_| {
        UserFacingError::new(format!(
            "The folder {display_path} does not exist in the workspace ({}).{}",
            ws.display(),
            workspace_hint()
        ))
    })?;
    if !target_meta.is_dir() {
        return Err(UserFacingError::new(format!(
            "{display_path} is a file: give the folder that holds it."
        )));
    }

    let rel_str = path_to_posix(&rel_path);
    Ok(WorkspaceTarget {
        workspace: ws,
        abs: resolved,
        rel: if rel_str.is_empty() {
            ".".to_owned()
        } else {
            rel_str
        },
    })
}

/// Deterministically walks `root`, skipping ignored directories and symlinks.
#[must_use]
pub fn walk_directory(root: &Path, predicate: impl Fn(&str) -> bool) -> WalkResult {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut truncated = false;
    let mut visited = 0usize;
    let mut stack = vec![String::new()];

    while let Some(rel_dir) = stack.pop() {
        let abs_dir = if rel_dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&rel_dir)
        };
        let Ok(read_dir) = fs::read_dir(&abs_dir) else {
            skipped.push(SkippedEntry {
                path: if rel_dir.is_empty() {
                    ".".to_owned()
                } else {
                    rel_dir
                },
                reason: "folder not readable".to_owned(),
            });
            continue;
        };

        let mut names: Vec<String> = read_dir
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();

        let mut subdirs = Vec::new();
        for name in names {
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let abs = abs_dir.join(&name);
            visited += 1;
            if visited > MAX_FILES {
                truncated = true;
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                skipped.push(SkippedEntry {
                    path: rel,
                    reason: "symbolic link, not followed".to_owned(),
                });
                continue;
            }
            if meta.is_dir() {
                if IGNORED_DIRS.contains(&name.as_str()) {
                    continue;
                }
                subdirs.push(rel);
                continue;
            }
            if meta.is_file() && predicate(&rel) {
                files.push(WalkedFile {
                    rel,
                    abs,
                    size: meta.len(),
                });
            }
        }
        if truncated {
            break;
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    WalkResult {
        files,
        skipped,
        truncated,
    }
}

/// Reads a UTF-8 file strictly inside `root`, rejecting escapes, symlinks, and oversized files.
pub fn read_confined_file(root: &Path, target: &Path, max_bytes: u64) -> Result<String, String> {
    let resolved = lexical_resolve(root, target);
    let Ok(rel) = resolved.strip_prefix(root) else {
        return Err("outside the folder under review".to_owned());
    };

    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return Err("not found".to_owned());
        };
        if meta.file_type().is_symlink() {
            return Err("symbolic link, not followed".to_owned());
        }
    }

    let Ok(meta) = fs::metadata(&resolved) else {
        return Err("not readable".to_owned());
    };
    if !meta.is_file() {
        return Err("not a file".to_owned());
    }
    if meta.len() > max_bytes {
        return Err(format!("larger than {} KiB", max_bytes / 1024));
    }
    fs::read_to_string(&resolved).map_err(|_| "not readable".to_owned())
}

/// Lexically resolves `path` relative to `base`, normalizing `.` and `..` without touching the filesystem.
#[must_use]
pub fn lexical_resolve(base: &Path, path: &Path) -> PathBuf {
    let combined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }
    normalized
}

/// Converts a relative path to forward-slash POSIX notation.
#[must_use]
pub fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalizes a POSIX relative module join (matching Node `path.posix.normalize(path.posix.join(dir, source))`).
#[must_use]
pub fn normalize_posix_join(dir: &str, source: &str) -> Option<String> {
    if !(source.starts_with("./") || source.starts_with("../")) {
        return None;
    }
    let joined = if dir == "." || dir.is_empty() {
        source.to_owned()
    } else {
        format!("{dir}/{source}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some(".".to_owned())
    } else {
        Some(parts.join("/"))
    }
}

/// Returns the POSIX parent directory of a relative path (matching `path.posix.dirname`).
#[must_use]
pub fn posix_dirname(rel: &str) -> String {
    match rel.rfind('/') {
        Some(0) => "/".to_owned(),
        Some(idx) => rel[..idx].to_owned(),
        None => ".".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    #[test]
    fn rejects_traversal_outside_workspace() {
        let ws = fixtures_dir();
        let err = resolve_target(Some("../outside"), Some(ws.to_str().expect("utf8")))
            .expect_err("traversal must fail");
        assert!(err.0.contains("outside the workspace"), "err: {}", err.0);
    }

    #[test]
    fn rejects_relative_workspace_path() {
        let err = resolve_target(Some("."), Some("relative/ws")).expect_err("must fail");
        assert!(err.0.contains("must be an absolute path"), "err: {}", err.0);
    }

    #[test]
    fn rejects_missing_folder_and_files() {
        let ws = fixtures_dir();
        let ws_str = ws.to_str().expect("utf8");
        let err = resolve_target(Some("does-not-exist"), Some(ws_str)).expect_err("must fail");
        assert!(err.0.contains("does not exist"), "err: {}", err.0);

        let file_err = resolve_target(Some("aws/net.tf"), Some(ws_str)).expect_err("must fail");
        assert!(file_err.0.contains("is a file"), "err: {}", file_err.0);
    }

    #[test]
    fn walks_fixtures_in_deterministic_order() {
        let ws = fixtures_dir();
        let walk = walk_directory(&ws, |rel| {
            Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tf"))
        });
        assert!(!walk.truncated);
        let rels: Vec<&str> = walk.files.iter().map(|f| f.rel.as_str()).collect();
        let mut sorted = rels.clone();
        sorted.sort_unstable();
        assert_eq!(rels, sorted);
        assert!(rels.contains(&"aws/net.tf"));
        assert!(rels.contains(&"aws/modules/sg/main.tf"));
    }

    #[test]
    fn posix_join_resolves_relative_modules_and_blocks_escapes() {
        assert_eq!(
            normalize_posix_join("aws", "./modules/sg"),
            Some("aws/modules/sg".to_owned())
        );
        assert_eq!(
            normalize_posix_join("aws/modules/sg", "../../../gcp"),
            Some("gcp".to_owned())
        );
        assert_eq!(normalize_posix_join("aws", "../../outside"), None);
        assert_eq!(normalize_posix_join("aws", "registry/mod/aws"), None);
    }

    #[test]
    fn strips_windows_verbatim_prefixes_and_resolves_absolute_subfolder() {
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\C:\work\repo"),
            r"C:\work\repo"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\UNC\server\share\repo"),
            r"\\server\share\repo"
        );
        assert_eq!(strip_windows_verbatim_str("/tmp/repo"), "/tmp/repo");

        let ws = fs::canonicalize(fixtures_dir()).expect("canonical fixtures");
        let aws_abs = ws.join("aws");
        let target = resolve_target(
            Some(aws_abs.to_str().expect("utf8")),
            Some(ws.to_str().expect("utf8")),
        )
        .expect("absolute subfolder inside workspace must resolve");
        assert_eq!(target.rel, "aws");
    }
}
