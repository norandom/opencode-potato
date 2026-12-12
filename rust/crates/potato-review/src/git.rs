//! Cross-platform `git` CLI wrapper with `/` path normalization.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::state::{clean_canonical_path, normalize_rel_path};

/// Errors returned by `git` subprocess invocations.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    /// Failed to spawn `git`.
    #[error("failed to execute git: {0}")]
    Spawn(#[from] std::io::Error),
    /// `git` exited with a non-zero status.
    #[error("git {args} failed: {stderr}")]
    CommandFailed {
        /// Arguments passed to `git`.
        args: String,
        /// Captured stderr output.
        stderr: String,
    },
}

/// Runs `git` in `repo` and returns trimmed stdout on success.
pub fn run_git(repo: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = Command::new("git").args(args).current_dir(repo).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(GitError::CommandFailed {
            args: args.join(" "),
            stderr,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Resolves the canonical repository top-level directory without Windows verbatim prefixes.
pub fn top_level(repo: &Path) -> Result<PathBuf, GitError> {
    let out = run_git(repo, &["rev-parse", "--show-toplevel"])?;
    let trimmed = out.trim();
    Ok(clean_canonical_path(Path::new(trimmed)).unwrap_or_else(|_| PathBuf::from(trimmed)))
}

/// Resolves `HEAD` commit hash (or `"WORKTREE"` if unborn).
#[must_use]
pub fn head_commit(repo: &Path) -> String {
    run_git(repo, &["rev-parse", "HEAD"])
        .map_or_else(|_| "WORKTREE".to_owned(), |s| s.trim().to_owned())
}

/// A changed file reported by `git diff --name-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFile {
    /// Git status code (`M`, `A`, `D`, `R`, etc.).
    pub status: String,
    /// Normalized repo-relative path.
    pub path: String,
}

/// Lists changed files between `base` and working tree/HEAD, deterministically sorted.
pub fn diff_name_status(repo: &Path, base: &str) -> Result<Vec<ChangedFile>, GitError> {
    let out = run_git(repo, &["diff", "--name-status", base])?;
    let mut files = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let Some(status) = parts.next() else {
            continue;
        };
        // For renames (`R100\told\tnew`), take the destination path.
        let path_raw = if status.starts_with('R') || status.starts_with('C') {
            parts.nth(1)
        } else {
            parts.next()
        };
        if let Some(p) = path_raw {
            files.push(ChangedFile {
                status: status
                    .chars()
                    .next()
                    .map_or_else(String::new, |c| c.to_string()),
                path: normalize_rel_path(p),
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files.dedup_by(|a, b| a.path == b.path);
    Ok(files)
}

/// Returns the unified diff for a single file against `base`.
pub fn diff_file(repo: &Path, base: &str, rel_path: &str) -> Result<String, GitError> {
    run_git(repo, &["diff", "--unified=3", base, "--", rel_path])
}

/// Lists tracked files in the repository, deterministically sorted.
pub fn ls_files(repo: &Path) -> Result<Vec<String>, GitError> {
    let out = run_git(repo, &["ls-files"])?;
    let mut files: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(normalize_rel_path)
        .collect();
    files.sort();
    files.dedup();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_temp_repo() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("tempdir");
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .args(args)
                .current_dir(tmp.path())
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git");
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        std::fs::write(tmp.path().join("a.txt"), "one\n").expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);
        std::fs::write(tmp.path().join("a.txt"), "one\ntwo\n").expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "second"]);
        tmp
    }

    #[test]
    fn diff_and_ls_files_work() {
        let tmp = init_temp_repo();
        let files = ls_files(tmp.path()).expect("ls_files");
        assert_eq!(files, vec!["a.txt"]);

        let changed = diff_name_status(tmp.path(), "HEAD~1").expect("diff");
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].path, "a.txt");
        assert_eq!(changed[0].status, "M");

        let patch = diff_file(tmp.path(), "HEAD~1", "a.txt").expect("diff_file");
        assert!(patch.contains("+two"));
    }
}
