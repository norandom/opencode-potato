//! Shared primitive types for `potato-iac-hardening`.

use serde::Serialize;

/// Inclusive 1-based line span within a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
pub struct LineRange {
    /// 1-based starting line number.
    pub start: usize,
    /// 1-based ending line number.
    pub end: usize,
}

impl LineRange {
    /// Creates a line range from 1-based start and end line numbers.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Creates a single-line range at a 1-based line number.
    #[must_use]
    pub const fn single(line: usize) -> Self {
        Self {
            start: line,
            end: line,
        }
    }
}

/// A non-fatal parser diagnostic attached to a 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParseDiagnostic {
    /// 1-based line where the error was reported.
    pub line: usize,
    /// Human-readable error message.
    pub message: String,
}

impl ParseDiagnostic {
    /// Creates a diagnostic for the given 1-based line and message.
    #[must_use]
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}
