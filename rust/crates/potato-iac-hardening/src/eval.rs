//! HCL expression evaluator and value model.
//!
//! Evaluates literals, string/heredoc templates, collections, conditionals,
//! `for` comprehensions, splats, references, and Terraform built-in functions
//! into [`EvalValue`], preserving unresolved reasons and partial template
//! strings for downstream hardening rules.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value as JsonValue;

use crate::hcl_parser::{Expr, ExprKind, ForExpr, ForKind, LiteralValue, SplatStep, TemplatePart};
use crate::k8s_parser::parse_yaml_to_json;

/// Maximum collection length produced by `for`, `range`, or `setproduct`.
pub const MAX_COLLECTION_LEN: usize = 5_000;
/// Maximum expression evaluation recursion depth.
pub const MAX_EVAL_DEPTH: usize = 64;

static RE_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"__IAC_U\d+__").expect("valid regex"));
static RE_FORMAT_SPEC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%(-?\d*)?(\.\d+)?([sdvqft%])").expect("valid regex"));
static RE_REPLACE_GROUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{?(\d+)\}?").expect("valid regex"));
static RE_PROVIDER_FN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^provider::[^:]+::").expect("valid regex"));

/// Three-valued evaluation result used by hardening checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriState {
    /// Condition definitely holds.
    True,
    /// Condition definitely does not hold.
    False,
    /// Value could not be fully resolved; condition may hold.
    Maybe,
}

impl TriState {
    /// Logical OR across three-valued states (`True` dominates `Maybe` dominates `False`).
    #[must_use]
    pub fn any(states: &[Self]) -> Self {
        if states.contains(&Self::True) {
            Self::True
        } else if states.contains(&Self::Maybe) {
            Self::Maybe
        } else {
            Self::False
        }
    }

    /// Logical AND across three-valued states (`False` dominates `Maybe` dominates `True`).
    #[must_use]
    pub fn all(states: &[Self]) -> Self {
        if states.contains(&Self::False) {
            Self::False
        } else if states.iter().all(|s| *s == Self::True) {
            Self::True
        } else {
            Self::Maybe
        }
    }
}

/// Symbolic reference to a Terraform resource or data source inside a module instance.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceRef {
    /// Resource address (`"aws_vpc.main"` or `"data.aws_iam_policy_document.doc"`).
    pub addr: String,
    /// Trailing attribute path segments (e.g. `["id"]` or `["json"]`).
    pub path: Vec<String>,
    /// Index of the owning module instance inside the Terraform model.
    pub mod_id: usize,
    /// Optional index key when indexing a `count`/`for_each` resource.
    pub index: Option<Box<EvalValue>>,
}

impl ResourceRef {
    /// Formats the dotted reference expression (`addr.attr...`).
    #[must_use]
    pub fn text(&self) -> String {
        if self.path.is_empty() {
            self.addr.clone()
        } else {
            format!("{}.{}", self.addr, self.path.join("."))
        }
    }
}

/// Details attached to an unresolved expression value.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownValue {
    /// Human-readable reason the expression could not be resolved.
    pub why: String,
    /// Source text of the expression.
    pub text: String,
    /// Partial string result with `__IAC_U<n>__` placeholders, when available.
    pub partial: Option<String>,
    /// Possible branch values (for example from a conditional or conflicting tfvars).
    pub options: Option<Vec<EvalValue>>,
    /// Raw unresolved value passed to `jsonencode()`.
    pub json: Option<EvalValue>,
    /// True when evaluation encountered a Terraform error catchable by `try()`/`can()`.
    pub is_error: bool,
}

impl UnknownValue {
    /// Creates an unresolved value without an evaluation error flag.
    #[must_use]
    pub fn unresolved(why: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            text: text.into(),
            partial: None,
            options: None,
            json: None,
            is_error: false,
        }
    }

    /// Creates an evaluation error value catchable by `try()` and `can()`.
    #[must_use]
    pub fn error(why: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            text: text.into(),
            partial: None,
            options: None,
            json: None,
            is_error: true,
        }
    }

    /// Attaches a partial string with placeholder markers.
    #[must_use]
    pub fn with_partial(mut self, partial: impl Into<String>) -> Self {
        self.partial = Some(partial.into());
        self
    }

    /// Attaches candidate option values.
    #[must_use]
    pub fn with_options(mut self, options: Vec<EvalValue>) -> Self {
        self.options = Some(options);
        self
    }

    /// Attaches the underlying value passed to `jsonencode()`.
    #[must_use]
    pub fn with_json(mut self, json: EvalValue) -> Self {
        self.json = Some(json);
        self
    }
}

/// Evaluated HCL value.
#[derive(Debug, Clone, PartialEq)]
pub enum EvalValue {
    /// Terraform `null`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Numeric value.
    Number(f64),
    /// String value.
    String(String),
    /// Ordered list/tuple value.
    List(Vec<EvalValue>),
    /// Insertion-ordered map/object value.
    Map(IndexMap<String, EvalValue>),
    /// Reference to a resource or data source.
    Ref(ResourceRef),
    /// Unresolved expression or evaluation error.
    Unknown(Box<UnknownValue>),
}

impl EvalValue {
    /// Constructs an [`EvalValue::Unknown`] without the error flag.
    #[must_use]
    pub fn unknown(why: impl Into<String>, text: impl Into<String>) -> Self {
        Self::Unknown(Box::new(UnknownValue::unresolved(why, text)))
    }

    /// Constructs an [`EvalValue::Unknown`] marked as catchable by `try()`/`can()`.
    #[must_use]
    pub fn eval_error(why: impl Into<String>, text: impl Into<String>) -> Self {
        Self::Unknown(Box::new(UnknownValue::error(why, text)))
    }

    /// Returns true if this value is [`EvalValue::Unknown`].
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }

    /// Returns true if this value is [`EvalValue::Ref`].
    #[must_use]
    pub fn is_ref(&self) -> bool {
        matches!(self, Self::Ref(_))
    }

    /// Returns the inner [`UnknownValue`] if present.
    #[must_use]
    pub fn as_unknown(&self) -> Option<&UnknownValue> {
        match self {
            Self::Unknown(u) => Some(u),
            _ => None,
        }
    }

    /// Returns the inner [`ResourceRef`] if present.
    #[must_use]
    pub fn as_ref_val(&self) -> Option<&ResourceRef> {
        match self {
            Self::Ref(r) => Some(r),
            _ => None,
        }
    }

    /// Returns the inner string slice if this is a concrete [`EvalValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the concrete string or partial template string (matching JS `Fe`).
    #[must_use]
    pub fn as_str_or_partial(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            Self::Unknown(u) => u.partial.as_deref(),
            _ => None,
        }
    }

    /// Returns a scalar coerced to string (`String`, `Number`, `Bool` -> `Some`; matching JS `W`/`mS`).
    #[must_use]
    pub fn as_scalar_string(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::Number(n) => Some(format_number(*n)),
            Self::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// Returns a concrete boolean or `"true"`/`"false"` string (matching JS `Kh`).
    #[must_use]
    pub fn as_bool_loose(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::String(s) if s == "true" => Some(true),
            Self::String(s) if s == "false" => Some(false),
            _ => None,
        }
    }

    /// Returns a concrete number or numeric string (matching JS `dC`).
    #[must_use]
    pub fn as_number_loose(&self) -> Option<f64> {
        match self {
            Self::Number(n) if !n.is_nan() => Some(*n),
            Self::String(s) if !s.trim().is_empty() => {
                s.trim().parse::<f64>().ok().filter(|n| !n.is_nan())
            }
            _ => None,
        }
    }

    /// Returns the inner map if this is an [`EvalValue::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&IndexMap<String, EvalValue>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// Returns the inner list if this is an [`EvalValue::List`].
    #[must_use]
    pub fn as_list(&self) -> Option<&[EvalValue]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }
}

/// Evaluation scope carrying local bindings (loop variables, `count`, `each`, dynamic iterator).
#[derive(Debug, Clone, Default)]
pub struct EvalScope {
    /// Local variable bindings active in this scope.
    pub vars: IndexMap<String, EvalValue>,
    /// True inside `templatefile()`, where unknown names do not fall back to module refs.
    pub is_template: bool,
}

impl EvalScope {
    /// Returns a copy of this scope with one extra binding.
    #[must_use]
    pub fn with_var(&self, name: impl Into<String>, value: EvalValue) -> Self {
        let mut next = self.clone();
        next.vars.insert(name.into(), value);
        next
    }
}

/// Module-level lookup callbacks provided to [`eval_expr`].
pub trait ModuleResolver {
    /// Module path returned by `path.module`.
    fn path_module(&self) -> &str;
    /// Root module path returned by `path.root` / `path.cwd`.
    fn path_root(&self) -> &str;
    /// Resolves `var.<name>`.
    fn variable(&mut self, name: &str, expr_text: &str) -> EvalValue;
    /// Resolves `local.<name>`.
    fn local(&mut self, name: &str, expr_text: &str) -> EvalValue;
    /// Resolves a resource or data reference (`mode` is `"resource"` or `"data"`).
    fn resource_ref(&self, mode: &str, res_type: &str, res_name: &str) -> Option<ResourceRef>;
    /// Resolves `module.<name>[index].<output>`.
    fn module_output(
        &mut self,
        mod_name: &str,
        index: Option<&EvalValue>,
        output: Option<&str>,
        expr_text: &str,
    ) -> EvalValue;
    /// Attempts to read an attribute directly off a resolved resource reference.
    fn ref_attr(&mut self, r: &ResourceRef, attr: &str) -> Option<EvalValue>;
    /// Reads a confined file for `file()`, `fileexists()`, and `templatefile()`.
    fn read_file(&self, path: &str, expr_text: &str) -> EvalValue;
    /// Parses a `templatefile()` body into a template [`Expr`].
    fn parse_template(&self, content: &str) -> Option<Expr>;
    /// Returns the next placeholder counter value (`0..999`).
    fn next_placeholder_id(&mut self) -> usize;
    /// Increments recursion depth; returns false if [`MAX_EVAL_DEPTH`] would be exceeded.
    fn enter_depth(&mut self) -> bool;
    /// Decrements recursion depth.
    fn exit_depth(&mut self);
}

/// Replaces `__IAC_U<n>__` placeholders with `${…}` (matching JS `HC`).
#[must_use]
pub fn replace_placeholders(text: &str) -> String {
    RE_PLACEHOLDER
        .replace_all(text, regex::NoExpand("${\u{2026}}"))
        .into_owned()
}

/// Checks whether a string contains any `__IAC_U<n>__` placeholder.
#[must_use]
pub fn has_placeholder(text: &str) -> bool {
    RE_PLACEHOLDER.is_match(text)
}

/// Returns true if `val` is or contains any [`EvalValue::Unknown`] or [`EvalValue::Ref`].
#[must_use]
pub fn has_unresolved(val: &EvalValue) -> bool {
    match val {
        EvalValue::Unknown(_) | EvalValue::Ref(_) => true,
        EvalValue::List(items) => items.iter().any(has_unresolved),
        EvalValue::Map(map) => map.values().any(has_unresolved),
        _ => false,
    }
}

/// Formats a number matching JavaScript `String(n)`.
#[must_use]
pub fn format_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_owned();
    }
    if n == 0.0 {
        return "0".to_owned();
    }
    if n.fract() == 0.0 && n.abs() < 1e15 {
        #[expect(clippy::cast_possible_truncation, reason = "bounded integral float")]
        let i = n as i64;
        i.to_string()
    } else {
        n.to_string()
    }
}

/// Formats an [`EvalValue`] for evidence strings, truncated to `max_len` chars (matching JS `io`).
#[must_use]
pub fn format_eval_value(val: &EvalValue, max_len: usize) -> String {
    let rendered = format_value_inner(val, 0);
    truncate_chars(&rendered, max_len)
}

fn format_value_inner(val: &EvalValue, depth: usize) -> String {
    if depth > 4 {
        return "\u{2026}".to_owned();
    }
    match val {
        EvalValue::Null => "null".to_owned(),
        EvalValue::Bool(b) => b.to_string(),
        EvalValue::Number(n) => format_number(*n),
        EvalValue::String(s) => serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")),
        EvalValue::Ref(r) => r.text(),
        EvalValue::Unknown(u) => {
            if let Some(options) = &u.options {
                let parts: Vec<String> = options
                    .iter()
                    .map(|o| format_value_inner(o, depth + 1))
                    .collect();
                format!("(one of {})", parts.join(" | "))
            } else {
                format!("({})", u.text)
            }
        }
        EvalValue::List(items) => {
            let parts: Vec<String> = items
                .iter()
                .map(|i| format_value_inner(i, depth + 1))
                .collect();
            format!("[{}]", parts.join(", "))
        }
        EvalValue::Map(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k} = {}", format_value_inner(v, depth + 1)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

/// Deep structural equality matching JS `Ur`.
#[must_use]
#[expect(
    clippy::float_cmp,
    reason = "HCL/JS numeric equality compares exact IEEE-754 values"
)]
pub fn values_equal(a: &EvalValue, b: &EvalValue) -> bool {
    match (a, b) {
        (EvalValue::Null, EvalValue::Null) => true,
        (EvalValue::Bool(x), EvalValue::Bool(y)) => x == y,
        (EvalValue::Number(x), EvalValue::Number(y)) => x == y,
        (EvalValue::String(x), EvalValue::String(y)) => x == y,
        (EvalValue::Ref(x), EvalValue::Ref(y)) => x.text() == y.text() && x.mod_id == y.mod_id,
        (EvalValue::List(x), EvalValue::List(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(l, r)| values_equal(l, r))
        }
        (EvalValue::Map(x), EvalValue::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|yv| values_equal(v, yv)))
        }
        _ => false,
    }
}

/// Evaluates a predicate over a value, propagating [`EvalValue::Unknown`] and `options` (matching JS `ia`).
#[must_use]
pub fn eval_tri(val: &EvalValue, pred: &dyn Fn(&EvalValue) -> bool) -> TriState {
    if let EvalValue::Unknown(u) = val {
        if let Some(options) = &u.options {
            let results: Vec<TriState> = options.iter().map(|opt| eval_tri(opt, pred)).collect();
            if results.iter().all(|r| *r == TriState::True) {
                return TriState::True;
            }
            if results.iter().any(|r| *r != TriState::False) {
                return TriState::Maybe;
            }
            return TriState::False;
        }
        return TriState::Maybe;
    }
    if pred(val) {
        TriState::True
    } else {
        TriState::False
    }
}

/// Recursively flattens a value into a list of non-list elements (matching JS `qe`).
#[must_use]
pub fn flatten_value(val: &EvalValue) -> Vec<&EvalValue> {
    match val {
        EvalValue::Null => Vec::new(),
        EvalValue::List(items) => items.iter().flat_map(flatten_value).collect(),
        other => vec![other],
    }
}

/// Converts an [`EvalValue`] into a [`serde_json::Value`] (matching JS `Vr`).
#[must_use]
pub fn eval_to_json(val: &EvalValue) -> JsonValue {
    match val {
        EvalValue::Null => JsonValue::Null,
        EvalValue::Bool(b) => JsonValue::Bool(*b),
        EvalValue::Number(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                #[expect(clippy::cast_possible_truncation, reason = "bounded integral float")]
                let i = *n as i64;
                JsonValue::Number(i.into())
            } else {
                serde_json::Number::from_f64(*n).map_or(JsonValue::Null, JsonValue::Number)
            }
        }
        EvalValue::String(s) => JsonValue::String(s.clone()),
        EvalValue::Ref(r) => JsonValue::String(format!("${{{}}}", r.text())),
        EvalValue::Unknown(u) => JsonValue::String(
            u.partial
                .clone()
                .unwrap_or_else(|| format!("${{{}}}", u.text)),
        ),
        EvalValue::List(items) => JsonValue::Array(items.iter().map(eval_to_json).collect()),
        EvalValue::Map(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                obj.insert(k.clone(), eval_to_json(v));
            }
            JsonValue::Object(obj)
        }
    }
}

/// Converts a [`serde_json::Value`] into an [`EvalValue`] (matching JS `Gh`).
#[must_use]
pub fn json_to_eval(val: &JsonValue) -> EvalValue {
    match val {
        JsonValue::Null => EvalValue::Null,
        JsonValue::Bool(b) => EvalValue::Bool(*b),
        JsonValue::Number(n) => EvalValue::Number(n.as_f64().unwrap_or(0.0)),
        JsonValue::String(s) => EvalValue::String(s.clone()),
        JsonValue::Array(items) => EvalValue::List(items.iter().map(json_to_eval).collect()),
        JsonValue::Object(map) => {
            let mut out = IndexMap::new();
            for (k, v) in map {
                out.insert(k.clone(), json_to_eval(v));
            }
            EvalValue::Map(out)
        }
    }
}

/// Extracts an explanation string if `val` is (or contains) an [`EvalValue::Unknown`] (matching JS `Oe`).
#[must_use]
pub fn unresolved_reason(val: Option<&EvalValue>) -> Option<String> {
    let v = val?;
    match v {
        EvalValue::Unknown(u) => Some(format!("{}: {}", u.text, u.why)),
        EvalValue::List(items) => items
            .iter()
            .find_map(|item| item.as_unknown().map(|u| format!("{}: {}", u.text, u.why))),
        _ => None,
    }
}

/// Evaluates an HCL [`Expr`] within `scope` using `resolver`.
pub fn eval_expr(expr: &Expr, scope: &EvalScope, resolver: &mut dyn ModuleResolver) -> EvalValue {
    if !resolver.enter_depth() {
        return EvalValue::unknown("expression too deep", &expr.text);
    }
    let result = eval_expr_inner(expr, scope, resolver);
    resolver.exit_depth();
    result
}

fn eval_expr_inner(expr: &Expr, scope: &EvalScope, resolver: &mut dyn ModuleResolver) -> EvalValue {
    match &expr.kind {
        ExprKind::Literal(lit) => match lit {
            LiteralValue::Null => EvalValue::Null,
            LiteralValue::Bool(b) => EvalValue::Bool(*b),
            LiteralValue::Number(n) => EvalValue::Number(*n),
            LiteralValue::String(s) => EvalValue::String(s.clone()),
        },
        ExprKind::Template {
            parts,
            has_directives,
        } => eval_template(parts, *has_directives, expr, scope, resolver),
        ExprKind::Tuple(items) => EvalValue::List(
            items
                .iter()
                .map(|item| eval_expr(item, scope, resolver))
                .collect(),
        ),
        ExprKind::Object(items) => {
            let mut map = IndexMap::new();
            for item in items {
                let key_val = if let ExprKind::Literal(LiteralValue::String(s)) = &item.key.kind {
                    EvalValue::String(s.clone())
                } else {
                    eval_expr(&item.key, scope, resolver)
                };
                let Some(key_str) = key_val.as_scalar_string() else {
                    return EvalValue::unknown("object key not resolvable", &expr.text);
                };
                let val = eval_expr(&item.val, scope, resolver);
                map.insert(key_str, val);
            }
            EvalValue::Map(map)
        }
        ExprKind::Var(_) | ExprKind::Attr { .. } | ExprKind::Index { .. } => {
            eval_traversal(expr, scope, resolver)
        }
        ExprKind::Splat { obj, rest } => eval_splat(obj, rest, expr, scope, resolver),
        ExprKind::Call { name, args, expand } => {
            eval_call(name, args, *expand, expr, scope, resolver)
        }
        ExprKind::Cond {
            cond,
            then_expr,
            else_expr,
        } => {
            let cv = eval_expr(cond, scope, resolver);
            if matches!(cv, EvalValue::Bool(true))
                || matches!(&cv, EvalValue::String(s) if s == "true")
            {
                return eval_expr(then_expr, scope, resolver);
            }
            if matches!(cv, EvalValue::Bool(false))
                || matches!(&cv, EvalValue::String(s) if s == "false")
            {
                return eval_expr(else_expr, scope, resolver);
            }
            let tv = eval_expr(then_expr, scope, resolver);
            let fv = eval_expr(else_expr, scope, resolver);
            if values_equal(&tv, &fv) {
                tv
            } else {
                EvalValue::Unknown(Box::new(
                    UnknownValue::unresolved(
                        format!("condition {} not resolvable", cond.text),
                        &expr.text,
                    )
                    .with_options(vec![tv, fv]),
                ))
            }
        }
        ExprKind::Unary { op, expr: inner } => eval_unary(op, inner, expr, scope, resolver),
        ExprKind::Binary { op, left, right } => eval_binary(op, left, right, expr, scope, resolver),
        ExprKind::For(for_expr) => eval_for(for_expr, expr, scope, resolver),
        ExprKind::Bad { why } => {
            EvalValue::unknown(format!("unsupported syntax ({why})"), &expr.text)
        }
    }
}

fn eval_unary(
    op: &str,
    inner: &Expr,
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let v = eval_expr(inner, scope, resolver);
    if v.is_unknown() || v.is_ref() {
        return EvalValue::unknown("operand not resolvable", &expr.text);
    }
    match op {
        "!" => match v {
            EvalValue::Bool(b) => EvalValue::Bool(!b),
            _ => EvalValue::eval_error("bad operand", &expr.text),
        },
        "-" => match v {
            EvalValue::Number(n) => EvalValue::Number(-n),
            _ => EvalValue::eval_error("bad operand", &expr.text),
        },
        other => EvalValue::unknown(format!("operator {other}"), &expr.text),
    }
}

fn eval_binary(
    op: &str,
    left: &Expr,
    right: &Expr,
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let lv = eval_expr(left, scope, resolver);
    if op == "&&" && matches!(lv, EvalValue::Bool(false)) {
        return EvalValue::Bool(false);
    }
    if op == "||" && matches!(lv, EvalValue::Bool(true)) {
        return EvalValue::Bool(true);
    }
    let rv = eval_expr(right, scope, resolver);
    if op == "==" || op == "!=" {
        if has_unresolved(&lv) || has_unresolved(&rv) {
            return EvalValue::unknown("operand not resolvable", &expr.text);
        }
        let eq = values_equal(&lv, &rv)
            || (std::mem::discriminant(&lv) != std::mem::discriminant(&rv)
                && !matches!(lv, EvalValue::Null)
                && !matches!(rv, EvalValue::Null)
                && lv.as_scalar_string().is_some()
                && lv.as_scalar_string() == rv.as_scalar_string());
        return EvalValue::Bool(if op == "==" { eq } else { !eq });
    }
    if lv.is_unknown() || rv.is_unknown() || lv.is_ref() || rv.is_ref() {
        if op == "&&" && matches!(rv, EvalValue::Bool(false)) {
            return EvalValue::Bool(false);
        }
        if op == "||" && matches!(rv, EvalValue::Bool(true)) {
            return EvalValue::Bool(true);
        }
        return EvalValue::unknown("operand not resolvable", &expr.text);
    }
    if op == "&&" || op == "||" {
        return match (lv, rv) {
            (EvalValue::Bool(a), EvalValue::Bool(b)) => {
                EvalValue::Bool(if op == "&&" { a && b } else { a || b })
            }
            _ => EvalValue::eval_error("bad operand", &expr.text),
        };
    }
    let (Some(ln), Some(rn)) = (lv.as_number_loose(), rv.as_number_loose()) else {
        return EvalValue::eval_error("bad operand", &expr.text);
    };
    match op {
        "+" => EvalValue::Number(ln + rn),
        "-" => EvalValue::Number(ln - rn),
        "*" => EvalValue::Number(ln * rn),
        "/" => {
            if rn == 0.0 {
                EvalValue::eval_error("division by zero", &expr.text)
            } else {
                EvalValue::Number(ln / rn)
            }
        }
        "%" => {
            if rn == 0.0 {
                EvalValue::eval_error("division by zero", &expr.text)
            } else {
                EvalValue::Number(ln % rn)
            }
        }
        "<" => EvalValue::Bool(ln < rn),
        ">" => EvalValue::Bool(ln > rn),
        "<=" => EvalValue::Bool(ln <= rn),
        ">=" => EvalValue::Bool(ln >= rn),
        other => EvalValue::unknown(format!("operator {other}"), &expr.text),
    }
}

fn eval_for(
    f: &ForExpr,
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let coll = eval_expr(&f.coll, scope, resolver);
    if coll.is_unknown() || coll.is_ref() {
        return EvalValue::unknown(
            format!("for over {}, not resolvable", f.coll.text),
            &expr.text,
        );
    }
    let pairs: Vec<(EvalValue, EvalValue)> = match coll {
        EvalValue::List(items) => items
            .into_iter()
            .enumerate()
            .map(|(i, v)| {
                #[expect(clippy::cast_precision_loss, reason = "list index fits in f64")]
                let idx = i as f64;
                (EvalValue::Number(idx), v)
            })
            .collect(),
        EvalValue::Map(map) => {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort();
            keys.into_iter()
                .filter_map(|k| map.get(&k).cloned().map(|v| (EvalValue::String(k), v)))
                .collect()
        }
        _ => Vec::new(),
    };
    if pairs.len() > MAX_COLLECTION_LEN {
        return EvalValue::unknown("collection too large", &expr.text);
    }

    let mut tuple_out = Vec::new();
    let mut obj_out: IndexMap<String, EvalValue> = IndexMap::new();
    let mut grp_out: IndexMap<String, Vec<EvalValue>> = IndexMap::new();

    for (k, v) in pairs {
        let mut iter_scope = scope.with_var(&f.val_var, v);
        if let Some(key_var) = &f.key_var {
            iter_scope.vars.insert(key_var.clone(), k);
        }
        if let Some(cond_expr) = &f.cond {
            let cv = eval_expr(cond_expr, &iter_scope, resolver);
            if matches!(cv, EvalValue::Bool(false)) {
                continue;
            }
            if !matches!(cv, EvalValue::Bool(true)) {
                return EvalValue::unknown(
                    format!("for condition {} not resolvable", cond_expr.text),
                    &expr.text,
                );
            }
        }
        match f.kind {
            ForKind::Tuple => tuple_out.push(eval_expr(&f.val, &iter_scope, resolver)),
            ForKind::Object | ForKind::ObjectGroup => {
                let Some(key_expr) = &f.key else {
                    return EvalValue::unknown("for key not resolvable", &expr.text);
                };
                let kv = eval_expr(key_expr, &iter_scope, resolver);
                let key_str = match kv {
                    EvalValue::String(s) => s,
                    EvalValue::Number(n) => format_number(n),
                    _ => return EvalValue::unknown("for key not resolvable", &expr.text),
                };
                let val = eval_expr(&f.val, &iter_scope, resolver);
                if f.kind == ForKind::ObjectGroup {
                    grp_out.entry(key_str).or_default().push(val);
                } else {
                    obj_out.insert(key_str, val);
                }
            }
        }
    }

    match f.kind {
        ForKind::Tuple => EvalValue::List(tuple_out),
        ForKind::Object => EvalValue::Map(obj_out),
        ForKind::ObjectGroup => EvalValue::Map(
            grp_out
                .into_iter()
                .map(|(k, v)| (k, EvalValue::List(v)))
                .collect(),
        ),
    }
}

fn eval_template(
    parts: &[TemplatePart],
    has_directives: bool,
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let mut all_resolved = true;
    let mut readable = String::new();
    let mut partial = String::new();

    for part in parts {
        match part {
            TemplatePart::Literal(s) => {
                readable.push_str(s);
                partial.push_str(s);
            }
            TemplatePart::Interpolation(sub) => {
                let v = eval_expr(sub, scope, resolver);
                if let Some(scalar) = v.as_scalar_string() {
                    readable.push_str(&scalar);
                    partial.push_str(&scalar);
                } else if let Some(u) = v.as_unknown()
                    && let Some(p) = &u.partial
                {
                    all_resolved = false;
                    let _ = write!(readable, "${{{}}}", sub.text);
                    partial.push_str(p);
                } else {
                    all_resolved = false;
                    let id = resolver.next_placeholder_id() % 1_000;
                    let _ = write!(readable, "${{{}}}", sub.text);
                    let _ = write!(partial, "__IAC_U{id}__");
                }
            }
        }
    }

    if has_directives {
        return EvalValue::Unknown(Box::new(
            UnknownValue::unresolved("template directives (%{ }) not evaluated", &expr.text)
                .with_partial(partial),
        ));
    }
    if all_resolved {
        EvalValue::String(readable)
    } else {
        EvalValue::Unknown(Box::new(
            UnknownValue::unresolved(
                "string template with unresolved parts",
                truncate_chars(&readable, 300),
            )
            .with_partial(partial),
        ))
    }
}

enum RawStep<'a> {
    Attr(&'a str),
    Idx(&'a Expr),
}

enum EvalStep {
    Attr(String),
    Idx(EvalValue),
}

fn split_var_chain(mut expr: &Expr) -> Option<(&str, Vec<RawStep<'_>>)> {
    let mut steps = Vec::new();
    loop {
        match &expr.kind {
            ExprKind::Attr { obj, name } => {
                steps.push(RawStep::Attr(name));
                expr = obj;
            }
            ExprKind::Index { obj, idx } => {
                steps.push(RawStep::Idx(idx));
                expr = obj;
            }
            ExprKind::Var(root) => {
                steps.reverse();
                return Some((root, steps));
            }
            _ => return None,
        }
    }
}

fn eval_steps(
    steps: &[RawStep<'_>],
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> Vec<EvalStep> {
    steps
        .iter()
        .map(|s| match s {
            RawStep::Attr(name) => EvalStep::Attr((*name).to_owned()),
            RawStep::Idx(idx_expr) => EvalStep::Idx(eval_expr(idx_expr, scope, resolver)),
        })
        .collect()
}

fn apply_steps(
    mut current: EvalValue,
    steps: Vec<EvalStep>,
    expr: &Expr,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    for step in steps {
        if let EvalValue::Unknown(u) = current {
            let next = if u.is_error {
                UnknownValue::error(u.why, &expr.text)
            } else {
                UnknownValue::unresolved(u.why, &expr.text)
            };
            return EvalValue::Unknown(Box::new(next));
        }
        if let EvalValue::Ref(r) = current {
            match step {
                EvalStep::Attr(attr_name) => {
                    if r.path.is_empty()
                        && let Some(resolved_attr) = resolver.ref_attr(&r, &attr_name)
                    {
                        current = resolved_attr;
                        continue;
                    }
                    let mut next_path = r.path;
                    next_path.push(attr_name);
                    current = EvalValue::Ref(ResourceRef {
                        addr: r.addr,
                        path: next_path,
                        mod_id: r.mod_id,
                        index: r.index,
                    });
                }
                EvalStep::Idx(idx_val) => {
                    let index = if r.path.is_empty() {
                        Some(Box::new(idx_val))
                    } else {
                        r.index
                    };
                    current = EvalValue::Ref(ResourceRef {
                        addr: r.addr,
                        path: r.path,
                        mod_id: r.mod_id,
                        index,
                    });
                }
            }
            continue;
        }

        let key_val = match step {
            EvalStep::Attr(name) => EvalValue::String(name),
            EvalStep::Idx(idx_val) => idx_val,
        };
        if key_val.is_unknown() || key_val.is_ref() {
            return EvalValue::unknown(
                format!("index {} not resolvable", format_eval_value(&key_val, 160)),
                &expr.text,
            );
        }
        match current {
            EvalValue::List(items) => {
                let idx_num = key_val.as_number_loose();
                let valid = idx_num.and_then(|n| {
                    if n.fract() == 0.0 && n >= 0.0 {
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "checked non-negative integer"
                        )]
                        let u = n as usize;
                        items.get(u).cloned()
                    } else {
                        None
                    }
                });
                match valid {
                    Some(v) => current = v,
                    None => {
                        return EvalValue::eval_error(
                            format!("no element {}", format_eval_value(&key_val, 160)),
                            &expr.text,
                        );
                    }
                }
            }
            EvalValue::Map(map) => {
                let key_str = key_val.as_scalar_string().unwrap_or_default();
                match map.get(&key_str) {
                    Some(v) => current = v.clone(),
                    None => {
                        return EvalValue::eval_error(format!("no key {key_str}"), &expr.text);
                    }
                }
            }
            other => {
                return EvalValue::eval_error(
                    format!("cannot index {}", format_eval_value(&other, 160)),
                    &expr.text,
                );
            }
        }
    }
    current
}

#[expect(
    clippy::too_many_lines,
    reason = "single match over Terraform root namespaces"
)]
fn eval_traversal(expr: &Expr, scope: &EvalScope, resolver: &mut dyn ModuleResolver) -> EvalValue {
    let Some((root, steps)) = split_var_chain(expr) else {
        return match &expr.kind {
            ExprKind::Index { obj, idx } => {
                let base = eval_expr(obj, scope, resolver);
                let idx_val = eval_expr(idx, scope, resolver);
                apply_steps(base, vec![EvalStep::Idx(idx_val)], expr, resolver)
            }
            ExprKind::Attr { obj, name } => {
                let base = eval_expr(obj, scope, resolver);
                apply_steps(base, vec![EvalStep::Attr(name.clone())], expr, resolver)
            }
            _ => EvalValue::unknown("invalid traversal", &expr.text),
        };
    };

    if let Some(bound) = scope.vars.get(root) {
        let evaluated = eval_steps(&steps, scope, resolver);
        return apply_steps(bound.clone(), evaluated, expr, resolver);
    }
    if scope.is_template {
        return EvalValue::eval_error(format!("{root} is not a template variable"), &expr.text);
    }

    let first_attr = steps.first().and_then(|s| match s {
        RawStep::Attr(a) => Some(*a),
        RawStep::Idx(_) => None,
    });
    let rest = if steps.is_empty() {
        &[][..]
    } else {
        &steps[1..]
    };

    match root {
        "var" => match first_attr {
            Some(name) => {
                let base = resolver.variable(name, &expr.text);
                let tail = eval_steps(rest, scope, resolver);
                apply_steps(base, tail, expr, resolver)
            }
            None => EvalValue::unknown("bad variable reference", &expr.text),
        },
        "local" => match first_attr {
            Some(name) => {
                let base = resolver.local(name, &expr.text);
                let tail = eval_steps(rest, scope, resolver);
                apply_steps(base, tail, expr, resolver)
            }
            None => EvalValue::unknown("bad local reference", &expr.text),
        },
        "path" => match first_attr {
            Some("module") => {
                let base = EvalValue::String(resolver.path_module().to_owned());
                let tail = eval_steps(rest, scope, resolver);
                apply_steps(base, tail, expr, resolver)
            }
            Some("root" | "cwd") => {
                let base = EvalValue::String(resolver.path_root().to_owned());
                let tail = eval_steps(rest, scope, resolver);
                apply_steps(base, tail, expr, resolver)
            }
            _ => EvalValue::unknown("path", &expr.text),
        },
        "terraform" => EvalValue::unknown("terraform.workspace is chosen at run time", &expr.text),
        "self" => EvalValue::unknown("self reference", &expr.text),
        "each" | "count" => {
            EvalValue::unknown(format!("{root} outside count/for_each"), &expr.text)
        }
        "data" => {
            let second_attr = rest.first().and_then(|s| match s {
                RawStep::Attr(a) => Some(*a),
                RawStep::Idx(_) => None,
            });
            let (Some(dtype), Some(dname)) = (first_attr, second_attr) else {
                return EvalValue::unknown("bad data reference", &expr.text);
            };
            match resolver.resource_ref("data", dtype, dname) {
                Some(r) => {
                    let tail = eval_steps(&rest[1..], scope, resolver);
                    apply_steps(EvalValue::Ref(r), tail, expr, resolver)
                }
                None => EvalValue::unknown(
                    format!("data source data.{dtype}.{dname} not in this module"),
                    &expr.text,
                ),
            }
        }
        "module" => {
            let Some(mod_name) = first_attr else {
                return EvalValue::unknown("bad module reference", &expr.text);
            };
            let mut cursor = rest;
            let idx_val = if let Some(RawStep::Idx(idx_expr)) = cursor.first() {
                cursor = &cursor[1..];
                Some(eval_expr(idx_expr, scope, resolver))
            } else {
                None
            };
            let output_name = cursor.first().and_then(|s| match s {
                RawStep::Attr(a) => Some(*a),
                RawStep::Idx(_) => None,
            });
            let remaining = if output_name.is_some() {
                &cursor[1..]
            } else {
                cursor
            };
            let base = resolver.module_output(mod_name, idx_val.as_ref(), output_name, &expr.text);
            let tail = eval_steps(remaining, scope, resolver);
            apply_steps(base, tail, expr, resolver)
        }
        other => {
            let Some(rname) = first_attr else {
                return EvalValue::unknown(format!("{other} is not defined"), &expr.text);
            };
            match resolver.resource_ref("resource", other, rname) {
                Some(r) => {
                    let tail = eval_steps(rest, scope, resolver);
                    apply_steps(EvalValue::Ref(r), tail, expr, resolver)
                }
                None => {
                    EvalValue::unknown(format!("{other}.{rname} is not defined here"), &expr.text)
                }
            }
        }
    }
}

fn eval_splat(
    obj: &Expr,
    rest: &[SplatStep],
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let base = eval_expr(obj, scope, resolver);
    if let EvalValue::Unknown(u) = base {
        return EvalValue::unknown(u.why, &expr.text);
    }
    if let EvalValue::Ref(r) = base {
        let mut path = r.path;
        for step in rest {
            match step {
                SplatStep::Attr(a) => path.push(a.clone()),
                SplatStep::Index(_) => path.push("[]".to_owned()),
            }
        }
        return EvalValue::Ref(ResourceRef {
            addr: r.addr,
            path,
            mod_id: r.mod_id,
            index: r.index,
        });
    }
    let items: Vec<EvalValue> = match base {
        EvalValue::Null => Vec::new(),
        EvalValue::List(l) => l,
        other => vec![other],
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let steps: Vec<EvalStep> = rest
            .iter()
            .map(|s| match s {
                SplatStep::Attr(a) => EvalStep::Attr(a.clone()),
                SplatStep::Index(ie) => EvalStep::Idx(eval_expr(ie, scope, resolver)),
            })
            .collect();
        out.push(apply_steps(item, steps, expr, resolver));
    }
    EvalValue::List(out)
}

fn format_tf_string(
    fmt_str: &str,
    args: &[EvalValue],
    expr: &Expr,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let mut arg_idx = 0usize;
    let mut unresolved = false;
    let mut out = String::with_capacity(fmt_str.len());
    let mut last = 0usize;

    for caps in RE_FORMAT_SPEC.captures_iter(fmt_str) {
        let m = caps.get(0).expect("match 0");
        out.push_str(&fmt_str[last..m.start()]);
        last = m.end();
        let spec = caps.get(3).map_or("", |g| g.as_str());
        if spec == "%" {
            out.push('%');
            continue;
        }
        let arg = args.get(arg_idx);
        arg_idx += 1;
        let Some(val) = arg else {
            continue;
        };
        if val.is_unknown() || val.is_ref() {
            unresolved = true;
            if let Some(u) = val.as_unknown()
                && let Some(p) = &u.partial
            {
                out.push_str(p);
            } else {
                let id = resolver.next_placeholder_id() % 1_000;
                let _ = write!(out, "__IAC_U{id}__");
            }
            continue;
        }
        if spec == "q" {
            let s = val.as_scalar_string().unwrap_or_default();
            out.push_str(&serde_json::to_string(&s).unwrap_or_else(|_| format!("\"{s}\"")));
        } else if spec == "v" && matches!(val, EvalValue::List(_) | EvalValue::Map(_)) {
            out.push_str(&eval_to_json(val).to_string());
        } else if let Some(s) = val.as_scalar_string() {
            out.push_str(&s);
        } else {
            out.push_str(&eval_to_json(val).to_string());
        }
    }
    out.push_str(&fmt_str[last..]);

    if unresolved {
        EvalValue::Unknown(Box::new(
            UnknownValue::unresolved("format() with unresolved arguments", &expr.text)
                .with_partial(out),
        ))
    } else {
        EvalValue::String(out)
    }
}

fn eval_call(
    raw_name: &str,
    arg_exprs: &[Expr],
    expand: bool,
    expr: &Expr,
    scope: &EvalScope,
    resolver: &mut dyn ModuleResolver,
) -> EvalValue {
    let name = RE_PROVIDER_FN.replace(raw_name, "");
    if name == "try" {
        let mut last_err = EvalValue::unknown("try(): no argument resolved", &expr.text);
        for arg in arg_exprs {
            let v = eval_expr(arg, scope, resolver);
            if !v.as_unknown().is_some_and(|u| u.is_error) {
                return v;
            }
            last_err = v;
        }
        return last_err;
    }
    if name == "can" {
        let v = arg_exprs
            .first()
            .map_or(EvalValue::Null, |a| eval_expr(a, scope, resolver));
        return match v {
            EvalValue::Unknown(u) if u.is_error => EvalValue::Bool(false),
            EvalValue::Unknown(_) => {
                EvalValue::unknown("can(): argument not resolvable", &expr.text)
            }
            _ => EvalValue::Bool(true),
        };
    }

    let mut args: Vec<EvalValue> = arg_exprs
        .iter()
        .map(|a| eval_expr(a, scope, resolver))
        .collect();
    if expand && !args.is_empty() {
        let last = args.pop().expect("non-empty");
        if let EvalValue::List(items) = last {
            args.extend(items);
        } else {
            return EvalValue::unknown("argument expansion over an unresolved list", &expr.text);
        }
    }

    if let Some(res) = eval_builtin_io_encoding(&name, &args, expr, resolver) {
        return res;
    }
    if let Some(res) = eval_builtin_collections(&name, &args, expr) {
        return res;
    }
    if let Some(res) = eval_builtin_strings_math(&name, &args, expr, resolver) {
        return res;
    }

    if args.iter().any(|a| a.is_unknown() || a.is_ref()) {
        EvalValue::unknown(format!("{name}() of unresolved values"), &expr.text)
    } else {
        EvalValue::unknown(format!("{name}() is not evaluated by the tool"), &expr.text)
    }
}

fn eval_builtin_io_encoding(
    name: &str,
    args: &[EvalValue],
    expr: &Expr,
    resolver: &mut dyn ModuleResolver,
) -> Option<EvalValue> {
    let first = args.first().unwrap_or(&EvalValue::Null);
    let second = args.get(1).unwrap_or(&EvalValue::Null);
    match name {
        "jsonencode" => {
            let encoded = eval_to_json(first).to_string();
            if has_unresolved(first) {
                Some(EvalValue::Unknown(Box::new(
                    UnknownValue::unresolved("jsonencode() of unresolved values", &expr.text)
                        .with_json(first.clone())
                        .with_partial(encoded),
                )))
            } else {
                Some(EvalValue::String(encoded))
            }
        }
        "jsondecode" => {
            let Some(s) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "jsondecode() of an unresolved string",
                    &expr.text,
                ));
            };
            match serde_json::from_str::<JsonValue>(s) {
                Ok(v) => Some(json_to_eval(&v)),
                Err(_) => Some(EvalValue::eval_error("jsondecode(): not JSON", &expr.text)),
            }
        }
        "yamldecode" => {
            let Some(s) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "yamldecode() of an unresolved string",
                    &expr.text,
                ));
            };
            match parse_yaml_to_json(s) {
                Ok(v) => Some(json_to_eval(&v)),
                Err(_) => Some(EvalValue::eval_error("yamldecode(): not YAML", &expr.text)),
            }
        }
        "file" => {
            let Some(p) = first.as_str() else {
                return Some(EvalValue::unknown("file() path not resolvable", &expr.text));
            };
            Some(resolver.read_file(p, &expr.text))
        }
        "fileexists" => {
            let Some(p) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "fileexists() path not resolvable",
                    &expr.text,
                ));
            };
            Some(EvalValue::Bool(
                !resolver.read_file(p, &expr.text).is_unknown(),
            ))
        }
        "templatefile" => {
            let Some(p) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "templatefile() path not resolvable",
                    &expr.text,
                ));
            };
            let content = resolver.read_file(p, &expr.text);
            let EvalValue::String(src) = content else {
                return Some(content);
            };
            let Some(tpl_expr) = resolver.parse_template(&src) else {
                return Some(EvalValue::unknown(
                    "templatefile(): template not parsed",
                    &expr.text,
                ));
            };
            if second.is_unknown() {
                return Some(EvalValue::unknown(
                    "templatefile() variables not resolvable",
                    &expr.text,
                ));
            }
            let vars = second.as_map().cloned().unwrap_or_default();
            let tpl_scope = EvalScope {
                vars,
                is_template: true,
            };
            let out = eval_expr(&tpl_expr, &tpl_scope, resolver);
            Some(match out {
                EvalValue::Unknown(u) => {
                    let mut wrapped = UnknownValue::unresolved(u.why, &expr.text);
                    wrapped.partial = u.partial;
                    EvalValue::Unknown(Box::new(wrapped))
                }
                other => other,
            })
        }
        _ => None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatch table for Terraform collection builtins"
)]
fn eval_builtin_collections(name: &str, args: &[EvalValue], expr: &Expr) -> Option<EvalValue> {
    let first = args.first().unwrap_or(&EvalValue::Null);
    let second = args.get(1).unwrap_or(&EvalValue::Null);
    match name {
        "concat" => {
            if args.iter().any(|a| !matches!(a, EvalValue::List(_))) {
                return Some(EvalValue::unknown(
                    "concat() of unresolved lists",
                    &expr.text,
                ));
            }
            let mut out = Vec::new();
            for a in args {
                if let EvalValue::List(items) = a {
                    out.extend(items.iter().cloned());
                }
            }
            Some(EvalValue::List(out))
        }
        "flatten" => match first {
            EvalValue::List(items) => {
                let mut out = Vec::new();
                flatten_into(items, &mut out);
                Some(EvalValue::List(out))
            }
            _ => Some(EvalValue::unknown(
                "flatten() of an unresolved list",
                &expr.text,
            )),
        },
        "merge" => {
            let mut out = IndexMap::new();
            for a in args {
                if matches!(a, EvalValue::Null) {
                    continue;
                }
                let Some(m) = a.as_map() else {
                    return Some(EvalValue::unknown("merge() of unresolved maps", &expr.text));
                };
                for (k, v) in m {
                    out.insert(k.clone(), v.clone());
                }
            }
            Some(EvalValue::Map(out))
        }
        "toset" | "distinct" => match first {
            EvalValue::List(items) => Some(EvalValue::List(dedup_values(items))),
            EvalValue::Unknown(_) => Some(EvalValue::unknown(
                format!("{name}() of an unresolved list"),
                &expr.text,
            )),
            _ => Some(EvalValue::eval_error("bad argument", &expr.text)),
        },
        "tolist" | "tomap" | "sensitive" | "nonsensitive" | "tostring" => {
            if name == "tostring"
                && matches!(first, EvalValue::Number(_) | EvalValue::Bool(_))
                && let Some(s) = first.as_scalar_string()
            {
                Some(EvalValue::String(s))
            } else {
                Some(first.clone())
            }
        }
        "tonumber" => match first {
            EvalValue::String(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|n| !n.is_nan())
                .map_or_else(|| first.clone(), EvalValue::Number)
                .into(),
            _ => Some(first.clone()),
        },
        "tobool" => Some(match first {
            EvalValue::String(s) if s == "true" => EvalValue::Bool(true),
            EvalValue::String(s) if s == "false" => EvalValue::Bool(false),
            _ => first.clone(),
        }),
        "compact" => match first {
            EvalValue::List(items) => Some(EvalValue::List(
                items
                    .iter()
                    .filter(|v| {
                        !matches!(v, EvalValue::Null)
                            && !matches!(v, EvalValue::String(s) if s.is_empty())
                    })
                    .cloned()
                    .collect(),
            )),
            _ => Some(EvalValue::unknown(
                "compact() of an unresolved list",
                &expr.text,
            )),
        },
        "keys" => match first.as_map() {
            Some(m) => {
                let mut keys: Vec<String> = m.keys().cloned().collect();
                keys.sort();
                Some(EvalValue::List(
                    keys.into_iter().map(EvalValue::String).collect(),
                ))
            }
            None => Some(EvalValue::unknown(
                "keys() of an unresolved map",
                &expr.text,
            )),
        },
        "values" => match first.as_map() {
            Some(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                Some(EvalValue::List(
                    keys.into_iter().filter_map(|k| m.get(k).cloned()).collect(),
                ))
            }
            None => Some(EvalValue::unknown(
                "values() of an unresolved map",
                &expr.text,
            )),
        },
        "length" => match first {
            EvalValue::List(items) => {
                #[expect(clippy::cast_precision_loss, reason = "length fits in f64")]
                let n = items.len() as f64;
                Some(EvalValue::Number(n))
            }
            EvalValue::Map(m) => {
                #[expect(clippy::cast_precision_loss, reason = "length fits in f64")]
                let n = m.len() as f64;
                Some(EvalValue::Number(n))
            }
            EvalValue::String(s) => {
                #[expect(clippy::cast_precision_loss, reason = "length fits in f64")]
                let n = s.chars().count() as f64;
                Some(EvalValue::Number(n))
            }
            _ => Some(EvalValue::unknown(
                "length() of an unresolved value",
                &expr.text,
            )),
        },
        "element" => {
            let (Some(items), EvalValue::Number(idx)) = (first.as_list(), second) else {
                return Some(EvalValue::unknown("element() not resolvable", &expr.text));
            };
            if items.is_empty() {
                return Some(EvalValue::eval_error(
                    "element() of an empty list",
                    &expr.text,
                ));
            }
            #[expect(clippy::cast_possible_truncation, reason = "modulo index")]
            let raw = *idx as isize;
            #[expect(clippy::cast_possible_wrap, reason = "list length fits isize")]
            let len = items.len() as isize;
            let pos = ((raw % len) + len) % len;
            #[expect(clippy::cast_sign_loss, reason = "non-negative after modulo")]
            let u = pos as usize;
            Some(items[u].clone())
        }
        "one" => match first.as_list() {
            Some([]) => Some(EvalValue::Null),
            Some([single]) => Some(single.clone()),
            Some(_) => Some(EvalValue::eval_error(
                "one(): more than one element",
                &expr.text,
            )),
            None => Some(EvalValue::unknown(
                "one() of an unresolved list",
                &expr.text,
            )),
        },
        "contains" => {
            let Some(items) = first.as_list() else {
                return Some(EvalValue::unknown("contains() not resolvable", &expr.text));
            };
            if has_unresolved(second) || items.iter().any(EvalValue::is_unknown) {
                return Some(EvalValue::unknown("contains() not resolvable", &expr.text));
            }
            Some(EvalValue::Bool(
                items.iter().any(|item| values_equal(item, second)),
            ))
        }
        "lookup" => {
            let (Some(m), Some(k)) = (first.as_map(), second.as_str()) else {
                return Some(EvalValue::unknown("lookup() not resolvable", &expr.text));
            };
            if let Some(v) = m.get(k) {
                Some(v.clone())
            } else if let Some(default) = args.get(2) {
                Some(default.clone())
            } else {
                Some(EvalValue::eval_error(
                    format!("lookup(): no key {k}"),
                    &expr.text,
                ))
            }
        }
        "zipmap" => {
            let (Some(keys), Some(vals)) = (first.as_list(), second.as_list()) else {
                return Some(EvalValue::unknown("zipmap() not resolvable", &expr.text));
            };
            let mut out = IndexMap::new();
            for (i, k) in keys.iter().enumerate() {
                if let Some(ks) = k.as_str() {
                    out.insert(
                        ks.to_owned(),
                        vals.get(i).cloned().unwrap_or(EvalValue::Null),
                    );
                }
            }
            Some(EvalValue::Map(out))
        }
        "coalesce" => {
            for a in args {
                if a.is_unknown()
                    || a.is_ref()
                    || (!matches!(a, EvalValue::Null)
                        && !matches!(a, EvalValue::String(s) if s.is_empty()))
                {
                    return Some(a.clone());
                }
            }
            Some(EvalValue::eval_error("coalesce(): all empty", &expr.text))
        }
        "coalescelist" => {
            for a in args {
                let Some(items) = a.as_list() else {
                    return Some(EvalValue::unknown(
                        "coalescelist() not resolvable",
                        &expr.text,
                    ));
                };
                if !items.is_empty() {
                    return Some(a.clone());
                }
            }
            Some(EvalValue::List(Vec::new()))
        }
        "setunion" | "setintersection" | "setsubtract" | "setproduct" | "sort" | "reverse"
        | "slice" | "chunklist" | "transpose" => eval_builtin_set_list_ops(name, args, expr),
        _ => None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatch table for Terraform set/list builtins"
)]
fn eval_builtin_set_list_ops(name: &str, args: &[EvalValue], expr: &Expr) -> Option<EvalValue> {
    let first = args.first().unwrap_or(&EvalValue::Null);
    let second = args.get(1).unwrap_or(&EvalValue::Null);
    match name {
        "setunion" => {
            if args.iter().any(|a| a.as_list().is_none()) {
                return Some(EvalValue::unknown("setunion() not resolvable", &expr.text));
            }
            let flat: Vec<EvalValue> = args
                .iter()
                .filter_map(EvalValue::as_list)
                .flatten()
                .cloned()
                .collect();
            Some(EvalValue::List(dedup_values(&flat)))
        }
        "setintersection" => {
            if args
                .iter()
                .any(|a| a.as_list().is_none() || has_unresolved(a))
            {
                return Some(EvalValue::unknown(
                    "setintersection() not resolvable",
                    &expr.text,
                ));
            }
            let Some(head) = args.first().and_then(EvalValue::as_list) else {
                return Some(EvalValue::List(Vec::new()));
            };
            let rest = &args[1..];
            let kept: Vec<EvalValue> = head
                .iter()
                .filter(|item| {
                    rest.iter().all(|other| {
                        other
                            .as_list()
                            .is_some_and(|l| l.iter().any(|o| values_equal(item, o)))
                    })
                })
                .cloned()
                .collect();
            Some(EvalValue::List(dedup_values(&kept)))
        }
        "setsubtract" => {
            let (Some(a), Some(b)) = (first.as_list(), second.as_list()) else {
                return Some(EvalValue::unknown(
                    "setsubtract() not resolvable",
                    &expr.text,
                ));
            };
            if has_unresolved(second) {
                return Some(EvalValue::unknown(
                    "setsubtract() not resolvable",
                    &expr.text,
                ));
            }
            let kept: Vec<EvalValue> = a
                .iter()
                .filter(|item| !b.iter().any(|o| values_equal(item, o)))
                .cloned()
                .collect();
            Some(EvalValue::List(dedup_values(&kept)))
        }
        "setproduct" => {
            if args.iter().any(|a| a.as_list().is_none()) {
                return Some(EvalValue::unknown(
                    "setproduct() not resolvable",
                    &expr.text,
                ));
            }
            let mut acc: Vec<Vec<EvalValue>> = vec![Vec::new()];
            for a in args {
                let items = a.as_list().expect("checked");
                let mut next = Vec::new();
                for prefix in &acc {
                    for item in items {
                        let mut row = prefix.clone();
                        row.push(item.clone());
                        next.push(row);
                        if next.len() > MAX_COLLECTION_LEN {
                            return Some(EvalValue::unknown("setproduct() too large", &expr.text));
                        }
                    }
                }
                acc = next;
            }
            Some(EvalValue::List(
                acc.into_iter().map(EvalValue::List).collect(),
            ))
        }
        "sort" => {
            let Some(items) = first.as_list() else {
                return Some(EvalValue::unknown("sort() not resolvable", &expr.text));
            };
            if items.iter().any(|v| v.as_str().is_none()) {
                return Some(EvalValue::unknown("sort() not resolvable", &expr.text));
            }
            let mut strings: Vec<String> = items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            strings.sort();
            Some(EvalValue::List(
                strings.into_iter().map(EvalValue::String).collect(),
            ))
        }
        "reverse" => match first.as_list() {
            Some(items) => {
                let mut rev = items.to_vec();
                rev.reverse();
                Some(EvalValue::List(rev))
            }
            None => Some(EvalValue::unknown("reverse() not resolvable", &expr.text)),
        },
        "slice" => {
            let (Some(items), EvalValue::Number(start), Some(EvalValue::Number(end))) =
                (first.as_list(), second, args.get(2))
            else {
                return Some(EvalValue::unknown("slice() not resolvable", &expr.text));
            };
            let s = js_slice_index(*start, items.len());
            let e = js_slice_index(*end, items.len());
            Some(EvalValue::List(if s < e {
                items[s..e].to_vec()
            } else {
                Vec::new()
            }))
        }
        "chunklist" => {
            let (Some(items), EvalValue::Number(size)) = (first.as_list(), second) else {
                return Some(EvalValue::unknown("chunklist() not resolvable", &expr.text));
            };
            if *size <= 0.0 || size.fract() != 0.0 {
                return Some(EvalValue::unknown("chunklist() not resolvable", &expr.text));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked positive integer"
            )]
            let chunk = *size as usize;
            Some(EvalValue::List(
                items
                    .chunks(chunk)
                    .map(|c| EvalValue::List(c.to_vec()))
                    .collect(),
            ))
        }
        "transpose" => {
            let Some(m) = first.as_map() else {
                return Some(EvalValue::unknown("transpose() not resolvable", &expr.text));
            };
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out: IndexMap<String, Vec<EvalValue>> = IndexMap::new();
            for k in keys {
                if let Some(v) = m.get(k) {
                    for elem in flatten_value(v) {
                        if let Some(s) = elem.as_str() {
                            out.entry(s.to_owned())
                                .or_default()
                                .push(EvalValue::String(k.clone()));
                        }
                    }
                }
            }
            Some(EvalValue::Map(
                out.into_iter()
                    .map(|(k, v)| (k, EvalValue::List(v)))
                    .collect(),
            ))
        }
        _ => None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatch table for Terraform string/math builtins"
)]
fn eval_builtin_strings_math(
    name: &str,
    args: &[EvalValue],
    expr: &Expr,
    resolver: &mut dyn ModuleResolver,
) -> Option<EvalValue> {
    let first = args.first().unwrap_or(&EvalValue::Null);
    let second = args.get(1).unwrap_or(&EvalValue::Null);
    match name {
        "format" => {
            let Some(fmt) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "format string not resolvable",
                    &expr.text,
                ));
            };
            Some(format_tf_string(fmt, &args[1..], expr, resolver))
        }
        "formatlist" => {
            let Some(fmt) = first.as_str() else {
                return Some(EvalValue::unknown(
                    "format string not resolvable",
                    &expr.text,
                ));
            };
            let rest = &args[1..];
            if rest.iter().any(EvalValue::is_unknown) {
                return Some(EvalValue::unknown(
                    "formatlist() arguments not resolvable",
                    &expr.text,
                ));
            }
            let count = rest
                .iter()
                .map(|a| a.as_list().map_or(1, <[EvalValue]>::len))
                .max()
                .unwrap_or(1)
                .max(1);
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let row: Vec<EvalValue> = rest
                    .iter()
                    .map(|a| match a.as_list() {
                        Some(l) => l.get(i).cloned().unwrap_or(EvalValue::Null),
                        None => a.clone(),
                    })
                    .collect();
                out.push(format_tf_string(fmt, &row, expr, resolver));
            }
            Some(EvalValue::List(out))
        }
        "join" => {
            let (Some(sep), Some(items)) = (first.as_str(), second.as_list()) else {
                return Some(EvalValue::unknown("join() not resolvable", &expr.text));
            };
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_scalar_string() else {
                    return Some(EvalValue::unknown(
                        "join() of unresolved values",
                        &expr.text,
                    ));
                };
                parts.push(s);
            }
            Some(EvalValue::String(parts.join(sep)))
        }
        "split" => {
            let (Some(sep), Some(s)) = (first.as_str(), second.as_str()) else {
                return Some(EvalValue::unknown("split() not resolvable", &expr.text));
            };
            Some(EvalValue::List(
                s.split(sep)
                    .map(|part| EvalValue::String(part.to_owned()))
                    .collect(),
            ))
        }
        "lower" | "upper" | "trimspace" | "title" => {
            let Some(s) = first.as_str() else {
                return Some(EvalValue::unknown(
                    format!("{name}() not resolvable"),
                    &expr.text,
                ));
            };
            let out = match name {
                "lower" => s.to_lowercase(),
                "upper" => s.to_uppercase(),
                "trimspace" => s.trim().to_owned(),
                _ => s.to_owned(),
            };
            Some(EvalValue::String(out))
        }
        "trimprefix" | "trimsuffix" | "startswith" | "endswith" => {
            let (Some(s), Some(affix)) = (first.as_str(), second.as_str()) else {
                return Some(EvalValue::unknown(
                    format!("{name}() not resolvable"),
                    &expr.text,
                ));
            };
            Some(match name {
                "trimprefix" => EvalValue::String(s.strip_prefix(affix).unwrap_or(s).to_owned()),
                "trimsuffix" => EvalValue::String(s.strip_suffix(affix).unwrap_or(s).to_owned()),
                "startswith" => EvalValue::Bool(s.starts_with(affix)),
                _ => EvalValue::Bool(s.ends_with(affix)),
            })
        }
        "replace" => {
            let (Some(s), Some(sub), Some(rep)) = (
                first.as_str(),
                second.as_str(),
                args.get(2).and_then(EvalValue::as_str),
            ) else {
                return Some(EvalValue::unknown("replace() not resolvable", &expr.text));
            };
            if sub.len() > 1 && sub.starts_with('/') && sub.ends_with('/') {
                let pat = &sub[1..sub.len() - 1];
                let Ok(re) = Regex::new(pat) else {
                    return Some(EvalValue::unknown(
                        "replace(): regular expression not supported",
                        &expr.text,
                    ));
                };
                let rust_rep = RE_REPLACE_GROUP.replace_all(rep, "${$1}");
                Some(EvalValue::String(
                    re.replace_all(s, rust_rep.as_ref()).into_owned(),
                ))
            } else {
                Some(EvalValue::String(s.replace(sub, rep)))
            }
        }
        "substr" => {
            let (Some(s), EvalValue::Number(off), Some(EvalValue::Number(len))) =
                (first.as_str(), second, args.get(2))
            else {
                return Some(EvalValue::unknown("substr() not resolvable", &expr.text));
            };
            let chars: Vec<char> = s.chars().collect();
            let start = js_slice_index(*off, chars.len());
            if *len < 0.0 {
                Some(EvalValue::String(chars[start..].iter().collect()))
            } else {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "non-negative length"
                )]
                let take = *len as usize;
                let end = (start.saturating_add(take)).min(chars.len());
                Some(EvalValue::String(chars[start..end].iter().collect()))
            }
        }
        "range" => Some(eval_range(args, expr)),
        "min" | "max" => {
            let mut nums = Vec::with_capacity(args.len());
            for a in args {
                if let EvalValue::Number(n) = a
                    && !n.is_nan()
                {
                    nums.push(*n);
                } else {
                    return Some(EvalValue::unknown(
                        format!("{name}() not resolvable"),
                        &expr.text,
                    ));
                }
            }
            let out = if name == "min" {
                nums.into_iter().fold(f64::INFINITY, f64::min)
            } else {
                nums.into_iter().fold(f64::NEG_INFINITY, f64::max)
            };
            Some(EvalValue::Number(out))
        }
        "abs" => match first {
            EvalValue::Number(n) => Some(EvalValue::Number(n.abs())),
            _ => Some(EvalValue::unknown("abs() not resolvable", &expr.text)),
        },
        "alltrue" | "anytrue" => {
            let Some(items) = first.as_list() else {
                return Some(EvalValue::unknown(
                    format!("{name}() not resolvable"),
                    &expr.text,
                ));
            };
            if items.iter().any(|v| !matches!(v, EvalValue::Bool(_))) {
                return Some(EvalValue::unknown(
                    format!("{name}() not resolvable"),
                    &expr.text,
                ));
            }
            let res = if name == "alltrue" {
                items.iter().all(|v| matches!(v, EvalValue::Bool(true)))
            } else {
                items.iter().any(|v| matches!(v, EvalValue::Bool(true)))
            };
            Some(EvalValue::Bool(res))
        }
        _ => None,
    }
}

fn eval_range(args: &[EvalValue], expr: &Expr) -> EvalValue {
    let mut nums = Vec::with_capacity(args.len());
    for a in args {
        if let EvalValue::Number(n) = a
            && !n.is_nan()
        {
            nums.push(*n);
        } else {
            return EvalValue::unknown("range() not resolvable", &expr.text);
        }
    }
    let (start, limit, step) = match nums.as_slice() {
        [limit] => (0.0, *limit, 1.0),
        [start, limit] => (*start, *limit, 1.0),
        [start, limit, step, ..] => (*start, *limit, *step),
        [] => return EvalValue::unknown("range() not resolvable", &expr.text),
    };
    #[expect(clippy::cast_precision_loss, reason = "constant 5000 fits in f64")]
    let max_len = MAX_COLLECTION_LEN as f64;
    if step == 0.0 || ((limit - start) / step).abs() > max_len {
        return EvalValue::unknown("range() too large", &expr.text);
    }
    let mut out = Vec::new();
    let mut cur = start;
    while if step > 0.0 { cur < limit } else { cur > limit } {
        out.push(EvalValue::Number(cur));
        cur += step;
        if out.len() > MAX_COLLECTION_LEN {
            return EvalValue::unknown("range() too large", &expr.text);
        }
    }
    EvalValue::List(out)
}

fn flatten_into(items: &[EvalValue], out: &mut Vec<EvalValue>) {
    for item in items {
        match item {
            EvalValue::List(nested) => flatten_into(nested, out),
            other => out.push(other.clone()),
        }
    }
}

fn dedup_values(items: &[EvalValue]) -> Vec<EvalValue> {
    let mut out: Vec<EvalValue> = Vec::new();
    for item in items {
        if !out.iter().any(|existing| values_equal(existing, item)) {
            out.push(item.clone());
        }
    }
    if out.iter().all(|v| v.as_str().is_some()) {
        let sorted: BTreeSet<String> = out
            .into_iter()
            .filter_map(|v| match v {
                EvalValue::String(s) => Some(s),
                _ => None,
            })
            .collect();
        sorted.into_iter().map(EvalValue::String).collect()
    } else {
        out
    }
}

fn js_slice_index(idx: f64, len: usize) -> usize {
    #[expect(clippy::cast_possible_truncation, reason = "slice index")]
    let raw = idx as isize;
    #[expect(clippy::cast_possible_wrap, reason = "len fits isize")]
    let len_i = len as isize;
    let clamped = if raw < 0 {
        (len_i + raw).max(0)
    } else {
        raw.min(len_i)
    };
    #[expect(clippy::cast_sign_loss, reason = "clamped >= 0")]
    let u = clamped as usize;
    u
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}\u{2026}", &text[..idx]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcl_parser::parse_hcl;

    struct MockResolver {
        vars: IndexMap<String, EvalValue>,
        depth: usize,
        counter: usize,
    }

    impl MockResolver {
        fn new() -> Self {
            Self {
                vars: IndexMap::new(),
                depth: 0,
                counter: 0,
            }
        }
    }

    impl ModuleResolver for MockResolver {
        fn path_module(&self) -> &'static str {
            "/mod"
        }
        fn path_root(&self) -> &'static str {
            "/root"
        }
        fn variable(&mut self, name: &str, expr_text: &str) -> EvalValue {
            self.vars
                .get(name)
                .cloned()
                .unwrap_or_else(|| EvalValue::unknown(format!("var.{name} unset"), expr_text))
        }
        fn local(&mut self, name: &str, expr_text: &str) -> EvalValue {
            EvalValue::unknown(format!("local.{name} unset"), expr_text)
        }
        fn resource_ref(
            &self,
            _mode: &str,
            _res_type: &str,
            _res_name: &str,
        ) -> Option<ResourceRef> {
            None
        }
        fn module_output(
            &mut self,
            mod_name: &str,
            _index: Option<&EvalValue>,
            _output: Option<&str>,
            expr_text: &str,
        ) -> EvalValue {
            EvalValue::unknown(format!("module.{mod_name}"), expr_text)
        }
        fn ref_attr(&mut self, _r: &ResourceRef, _attr: &str) -> Option<EvalValue> {
            None
        }
        fn read_file(&self, _path: &str, expr_text: &str) -> EvalValue {
            EvalValue::unknown("no fs", expr_text)
        }
        fn parse_template(&self, content: &str) -> Option<Expr> {
            parse_hcl(&format!("__t = <<__T__\n{content}\n__T__\n"))
                .body
                .attrs
                .into_iter()
                .next()
                .map(|a| a.expr)
        }
        fn next_placeholder_id(&mut self) -> usize {
            let id = self.counter;
            self.counter += 1;
            id
        }
        fn enter_depth(&mut self) -> bool {
            if self.depth > MAX_EVAL_DEPTH {
                return false;
            }
            self.depth += 1;
            true
        }
        fn exit_depth(&mut self) {
            self.depth = self.depth.saturating_sub(1);
        }
    }

    #[test]
    fn evaluates_collections_builtins_and_for_comprehensions() {
        let src = r#"
a = concat(["10.0.0.0/8"], ["0.0.0.0/0"])
b = [for x in a : upper(x) if x != "10.0.0.0/8"]
c = jsonencode({ Effect = "Allow", Action = "*" })
d = try(lookup({ k = "v" }, "missing"), "fallback")
e = can(lookup({ k = "v" }, "missing"))
f = format("arn:aws:s3:::%s/*", var.bucket)
"#;
        let parsed = parse_hcl(src);
        let mut resolver = MockResolver::new();
        resolver.vars.insert(
            "bucket".to_owned(),
            EvalValue::String("demo-bucket".to_owned()),
        );
        let scope = EvalScope::default();

        let val_a = eval_expr(
            &parsed.body.attr("a").expect("a").expr,
            &scope,
            &mut resolver,
        );
        let scope_with_a = scope.with_var("a", val_a.clone());
        assert_eq!(
            val_a,
            EvalValue::List(vec![
                EvalValue::String("10.0.0.0/8".to_owned()),
                EvalValue::String("0.0.0.0/0".to_owned()),
            ])
        );
        let val_b = eval_expr(
            &parsed.body.attr("b").expect("b").expr,
            &scope_with_a,
            &mut resolver,
        );
        assert_eq!(
            val_b,
            EvalValue::List(vec![EvalValue::String("0.0.0.0/0".to_owned())])
        );

        let val_c = eval_expr(
            &parsed.body.attr("c").expect("c").expr,
            &scope,
            &mut resolver,
        );
        assert_eq!(
            val_c,
            EvalValue::String(r#"{"Effect":"Allow","Action":"*"}"#.to_owned())
        );

        let val_d = eval_expr(
            &parsed.body.attr("d").expect("d").expr,
            &scope,
            &mut resolver,
        );
        assert_eq!(val_d, EvalValue::String("fallback".to_owned()));

        let val_e = eval_expr(
            &parsed.body.attr("e").expect("e").expr,
            &scope,
            &mut resolver,
        );
        assert_eq!(val_e, EvalValue::Bool(false));

        let val_f = eval_expr(
            &parsed.body.attr("f").expect("f").expr,
            &scope,
            &mut resolver,
        );
        assert_eq!(
            val_f,
            EvalValue::String("arn:aws:s3:::demo-bucket/*".to_owned())
        );
    }

    #[test]
    fn tracks_unresolved_conditional_options_and_partial_templates() {
        let src = r#"
cond = var.flag ? "0.0.0.0/0" : "10.0.0.0/8"
tpl  = "arn:aws:iam::${var.acct}:root"
"#;
        let parsed = parse_hcl(src);
        let mut resolver = MockResolver::new();
        let scope = EvalScope::default();

        let cond = eval_expr(
            &parsed.body.attr("cond").expect("cond").expr,
            &scope,
            &mut resolver,
        );
        let u = cond.as_unknown().expect("unknown cond");
        assert_eq!(u.options.as_ref().map(Vec::len), Some(2));
        assert_eq!(
            eval_tri(&cond, &|v| v.as_str() == Some("0.0.0.0/0")),
            TriState::Maybe
        );

        let tpl = eval_expr(
            &parsed.body.attr("tpl").expect("tpl").expr,
            &scope,
            &mut resolver,
        );
        let partial = tpl.as_str_or_partial().expect("partial template");
        assert!(partial.starts_with("arn:aws:iam::__IAC_U"));
        assert!(partial.ends_with(":root"));
        assert_eq!(
            replace_placeholders(partial),
            "arn:aws:iam::${\u{2026}}:root"
        );
    }
}
