//! Native Tree-sitter HCL parser and `.tf.json` loader.
//!
//! Uses statically linked `tree-sitter` and `tree-sitter-hcl` (zero `.wasm`
//! dependencies, zero `unsafe`) to build an owned AST with 1-based
//! [`LineRange`] locations and up to 20 syntax diagnostics.

use std::fmt::Write as _;

use serde_json::Value as JsonValue;
use tree_sitter::{Node, Parser};

use crate::types::{LineRange, ParseDiagnostic};

/// Maximum number of characters preserved in [`Expr::text`] before appending `…`.
pub const MAX_EXPR_TEXT: usize = 300;

/// Maximum number of syntax diagnostics collected per HCL file.
pub const MAX_PARSE_ERRORS: usize = 20;

/// Result of parsing an HCL or `.tf.json` document.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedHcl {
    /// Top-level attributes and blocks.
    pub body: Body,
    /// Non-fatal syntax diagnostics collected during parsing.
    pub errors: Vec<ParseDiagnostic>,
}

/// Sequence of attributes and nested blocks inside a file or HCL block.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Body {
    /// Attribute assignments in declaration order.
    pub attrs: Vec<Attribute>,
    /// Nested blocks in declaration order.
    pub blocks: Vec<Block>,
}

impl Body {
    /// Finds the first attribute with the given name.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&Attribute> {
        self.attrs.iter().find(|attr| attr.name == name)
    }
}

/// A single `name = expr` attribute assignment.
#[derive(Debug, Clone, PartialEq)]
pub struct Attribute {
    /// Attribute identifier.
    pub name: String,
    /// Right-hand expression AST.
    pub expr: Expr,
    /// 1-based source line span.
    pub range: LineRange,
}

/// Semantic category for a Terraform/HCL block type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlockKind {
    /// `resource "<type>" "<name>" { ... }`
    Resource,
    /// `data "<type>" "<name>" { ... }`
    Data,
    /// `module "<name>" { ... }`
    Module,
    /// `provider "<name>" { ... }`
    Provider,
    /// `variable "<name>" { ... }`
    Variable,
    /// `locals { ... }`
    Locals,
    /// `output "<name>" { ... }`
    Output,
    /// `terraform { ... }`
    Terraform,
    /// `dynamic "<label>" { ... }`
    Dynamic,
    /// Any nested or provider-specific block type (for example `ingress`).
    Nested(String),
}

impl BlockKind {
    /// Classifies a raw block type identifier.
    #[must_use]
    pub fn from_block_type(block_type: &str) -> Self {
        match block_type {
            "resource" => Self::Resource,
            "data" => Self::Data,
            "module" => Self::Module,
            "provider" => Self::Provider,
            "variable" => Self::Variable,
            "locals" => Self::Locals,
            "output" => Self::Output,
            "terraform" => Self::Terraform,
            "dynamic" => Self::Dynamic,
            other => Self::Nested(other.to_owned()),
        }
    }
}

/// An HCL block with its type, labels, body, and 1-based line span.
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    /// Raw block type identifier (for example `"resource"` or `"ingress"`).
    pub block_type: String,
    /// Typed block classification.
    pub kind: BlockKind,
    /// Unescaped string or identifier labels on the block header.
    pub labels: Vec<String>,
    /// Nested attributes and blocks.
    pub body: Body,
    /// 1-based source line span.
    pub range: LineRange,
}

/// An HCL expression with its source span and truncated source text.
#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    /// Expression variant.
    pub kind: ExprKind,
    /// 1-based source line span.
    pub range: LineRange,
    /// Source slice truncated to [`MAX_EXPR_TEXT`] characters.
    pub text: String,
}

/// Primitive literal values in HCL.
#[derive(Debug, Clone, PartialEq)]
pub enum LiteralValue {
    /// `null`
    Null,
    /// `true` or `false`
    Bool(bool),
    /// Numeric literal (stored as `f64` to match HCL/JS semantics).
    Number(f64),
    /// Unescaped string literal.
    String(String),
}

/// One piece of a string or heredoc template.
#[derive(Debug, Clone, PartialEq)]
pub enum TemplatePart {
    /// Literal text segment.
    Literal(String),
    /// `${ ... }` interpolated expression.
    Interpolation(Expr),
}

/// One key/value entry in an HCL object expression.
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectItem {
    /// Key expression (bare identifier keys become string literals).
    pub key: Expr,
    /// Value expression.
    pub val: Expr,
}

/// One trailing step after a `[*]` / `.*` splat operator.
#[derive(Debug, Clone, PartialEq)]
pub enum SplatStep {
    /// `.attr`
    Attr(String),
    /// `[idx]`
    Index(Expr),
}

/// Output shape of an HCL `for` expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForKind {
    /// `[for ... : val]`
    Tuple,
    /// `{for ... : key => val}`
    Object,
    /// `{for ... : key => val...}`
    ObjectGroup,
}

/// An HCL `for` expression.
#[derive(Debug, Clone, PartialEq)]
pub struct ForExpr {
    /// Whether the expression yields a tuple, object, or grouped object.
    pub kind: ForKind,
    /// Optional key/index loop variable.
    pub key_var: Option<String>,
    /// Value loop variable.
    pub val_var: String,
    /// Collection expression iterated over.
    pub coll: Expr,
    /// Key expression (present for object `for` expressions).
    pub key: Option<Expr>,
    /// Value expression.
    pub val: Expr,
    /// Optional `if` filter expression.
    pub cond: Option<Expr>,
}

/// All HCL expression variants modeled by the parser.
#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    /// Scalar literal.
    Literal(LiteralValue),
    /// Template string or heredoc with interpolations/directives.
    Template {
        /// Merged literal and interpolation segments.
        parts: Vec<TemplatePart>,
        /// True when `%{ ... }` directives were present.
        has_directives: bool,
    },
    /// Tuple literal `[a, b]`.
    Tuple(Vec<Expr>),
    /// Object literal `{ a = 1 }`.
    Object(Vec<ObjectItem>),
    /// Variable reference identifier.
    Var(String),
    /// Attribute access `obj.name`.
    Attr {
        /// Base expression.
        obj: Box<Expr>,
        /// Accessed attribute identifier.
        name: String,
    },
    /// Index access `obj[idx]` or legacy `obj.0`.
    Index {
        /// Base expression.
        obj: Box<Expr>,
        /// Index expression.
        idx: Box<Expr>,
    },
    /// Splat access `obj[*].a[0]`.
    Splat {
        /// Base expression.
        obj: Box<Expr>,
        /// Postfix steps applied to each splatted element.
        rest: Vec<SplatStep>,
    },
    /// Function call `fn(a, b...)`.
    Call {
        /// Function name (including `provider::...::fn` if present).
        name: String,
        /// Positional argument expressions.
        args: Vec<Expr>,
        /// Whether the final argument carries `...` expansion.
        expand: bool,
    },
    /// Ternary conditional `cond ? then_expr : else_expr`.
    Cond {
        /// Condition expression.
        cond: Box<Expr>,
        /// True branch.
        then_expr: Box<Expr>,
        /// False branch.
        else_expr: Box<Expr>,
    },
    /// Unary operation (`!` or `-`).
    Unary {
        /// Operator token text.
        op: String,
        /// Operand expression.
        expr: Box<Expr>,
    },
    /// Binary operation (`+`, `==`, `&&`, etc.).
    Binary {
        /// Operator token text.
        op: String,
        /// Left operand.
        left: Box<Expr>,
        /// Right operand.
        right: Box<Expr>,
    },
    /// `for` comprehension expression.
    For(Box<ForExpr>),
    /// Unsupported or malformed expression node.
    Bad {
        /// Short reason describing the parse issue.
        why: String,
    },
}

/// Parses an HCL document (`.tf` or `.tfvars`) using native `tree-sitter-hcl`.
#[must_use]
pub fn parse_hcl(source: &str) -> ParsedHcl {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_hcl::LANGUAGE.into())
        .is_err()
    {
        return ParsedHcl {
            body: Body::default(),
            errors: vec![ParseDiagnostic::new(1, "HCL parser not initialised")],
        };
    }

    let Some(tree) = parser.parse(source, None) else {
        return ParsedHcl {
            body: Body::default(),
            errors: vec![ParseDiagnostic::new(1, "the parser returned nothing")],
        };
    };

    let root = tree.root_node();
    let mut extractor = AstExtractor::new(source);
    let body = named_non_comments(root)
        .into_iter()
        .find(|child| child.kind() == "body")
        .map_or_else(Body::default, |body_node| extractor.body(body_node));

    if root.has_error() {
        collect_syntax_errors(root, source, &mut extractor.errors);
    }

    ParsedHcl {
        body,
        errors: extractor.errors,
    }
}

/// Parses a Terraform JSON file (`.tf.json`) into the same [`ParsedHcl`] AST.
#[must_use]
pub fn parse_tf_json(source: &str) -> ParsedHcl {
    let parsed: JsonValue = match serde_json::from_str(source) {
        Ok(value) => value,
        Err(err) => {
            return ParsedHcl {
                body: Body::default(),
                errors: vec![ParseDiagnostic::new(err.line().max(1), err.to_string())],
            };
        }
    };

    let Some(root_obj) = parsed.as_object() else {
        return ParsedHcl {
            body: Body::default(),
            errors: vec![ParseDiagnostic::new(
                1,
                "Terraform JSON root must be a JSON object",
            )],
        };
    };

    let mut body = Body::default();
    let range = LineRange::single(1);
    for (key, value) in root_obj {
        match key.as_str() {
            "resource" | "data" => {
                if let Some(types) = value.as_object() {
                    for (res_type, instances) in types {
                        if let Some(names) = instances.as_object() {
                            for (res_name, cfg) in names {
                                if let Some(cfg_obj) = cfg.as_object() {
                                    body.blocks.push(Block {
                                        block_type: key.clone(),
                                        kind: BlockKind::from_block_type(key),
                                        labels: vec![res_type.clone(), res_name.clone()],
                                        body: json_object_to_body(cfg_obj, range),
                                        range,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "module" | "variable" | "output" | "provider" => {
                if let Some(entries) = value.as_object() {
                    for (label, cfg) in entries {
                        let items: Vec<&JsonValue> = if let Some(arr) = cfg.as_array() {
                            arr.iter().collect()
                        } else {
                            vec![cfg]
                        };
                        for item in items {
                            if let Some(cfg_obj) = item.as_object() {
                                body.blocks.push(Block {
                                    block_type: key.clone(),
                                    kind: BlockKind::from_block_type(key),
                                    labels: vec![label.clone()],
                                    body: json_object_to_body(cfg_obj, range),
                                    range,
                                });
                            }
                        }
                    }
                }
            }
            "locals" | "terraform" => {
                let items: Vec<&JsonValue> = if let Some(arr) = value.as_array() {
                    arr.iter().collect()
                } else {
                    vec![value]
                };
                for item in items {
                    if let Some(cfg_obj) = item.as_object() {
                        body.blocks.push(Block {
                            block_type: key.clone(),
                            kind: BlockKind::from_block_type(key),
                            labels: Vec::new(),
                            body: json_object_to_body(cfg_obj, range),
                            range,
                        });
                    }
                }
            }
            _ => {
                body.attrs.push(Attribute {
                    name: key.clone(),
                    expr: json_value_to_expr(value, range),
                    range,
                });
            }
        }
    }

    ParsedHcl {
        body,
        errors: Vec::new(),
    }
}

fn json_object_to_body(map: &serde_json::Map<String, JsonValue>, range: LineRange) -> Body {
    let mut body = Body::default();
    for (key, value) in map {
        body.attrs.push(Attribute {
            name: key.clone(),
            expr: json_value_to_expr(value, range),
            range,
        });
    }
    body
}

fn json_value_to_expr(value: &JsonValue, range: LineRange) -> Expr {
    let text = truncate_chars(&value.to_string(), MAX_EXPR_TEXT);
    let kind = match value {
        JsonValue::Null => ExprKind::Literal(LiteralValue::Null),
        JsonValue::Bool(b) => ExprKind::Literal(LiteralValue::Bool(*b)),
        JsonValue::Number(n) => ExprKind::Literal(LiteralValue::Number(n.as_f64().unwrap_or(0.0))),
        JsonValue::String(s) => ExprKind::Literal(LiteralValue::String(s.clone())),
        JsonValue::Array(items) => ExprKind::Tuple(
            items
                .iter()
                .map(|item| json_value_to_expr(item, range))
                .collect(),
        ),
        JsonValue::Object(map) => ExprKind::Object(
            map.iter()
                .map(|(k, v)| ObjectItem {
                    key: Expr {
                        kind: ExprKind::Literal(LiteralValue::String(k.clone())),
                        range,
                        text: format!("\"{k}\""),
                    },
                    val: json_value_to_expr(v, range),
                })
                .collect(),
        ),
    };
    Expr { kind, range, text }
}

fn collect_syntax_errors(node: Node<'_>, src: &str, errors: &mut Vec<ParseDiagnostic>) {
    if errors.len() >= MAX_PARSE_ERRORS {
        return;
    }
    if node.kind() == "ERROR" || node.is_missing() {
        let line = node.start_position().row + 1;
        let message = if node.is_missing() {
            format!("missing {}", node.kind())
        } else {
            let snippet = node_text(node, src);
            let short = take_first_chars(snippet, 40);
            let collapsed = collapse_whitespace(short);
            format!("syntax error near \"{collapsed}\"")
        };
        errors.push(ParseDiagnostic::new(line, message));
        return;
    }
    if node.has_error() {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            collect_syntax_errors(child, src, errors);
            if errors.len() >= MAX_PARSE_ERRORS {
                break;
            }
        }
    }
}

fn named_non_comments(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .collect()
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn take_first_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => {
            let mut out = String::with_capacity(idx + 3);
            out.push_str(&text[..idx]);
            out.push('\u{2026}');
            out
        }
        None => text.to_owned(),
    }
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_ws = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

/// Unescapes HCL quoted string escape sequences plus `$${` and `%%{`.
fn unescape_hcl_string(raw: &str) -> String {
    let mut step1 = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    step1.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    step1.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    step1.push('\t');
                    i += 2;
                    continue;
                }
                b'"' => {
                    step1.push('"');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    step1.push('\\');
                    i += 2;
                    continue;
                }
                b'u' if i + 6 <= bytes.len() => {
                    if let Some(hex) = raw.get(i + 2..i + 6)
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        step1.push(ch);
                        i += 6;
                        continue;
                    }
                }
                b'U' if i + 10 <= bytes.len() => {
                    if let Some(hex) = raw.get(i + 2..i + 10)
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        step1.push(ch);
                        i += 10;
                        continue;
                    }
                }
                _ => {}
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            step1.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    unescape_template_markers(&step1)
}

fn unescape_template_markers(text: &str) -> String {
    text.replace("$${", "${").replace("%%{", "%{")
}

struct AstExtractor<'src> {
    src: &'src str,
    errors: Vec<ParseDiagnostic>,
}

impl<'src> AstExtractor<'src> {
    fn new(src: &'src str) -> Self {
        Self {
            src,
            errors: Vec::new(),
        }
    }

    fn span(&self, node: Node<'_>) -> (LineRange, String) {
        let range = LineRange::new(node.start_position().row + 1, node.end_position().row + 1);
        let text = truncate_chars(node_text(node, self.src), MAX_EXPR_TEXT);
        (range, text)
    }

    fn body(&mut self, node: Node<'_>) -> Body {
        let mut body = Body::default();
        for child in named_non_comments(node) {
            match child.kind() {
                "attribute" => {
                    let children = named_non_comments(child);
                    let Some(id_node) = children.iter().find(|n| n.kind() == "identifier") else {
                        continue;
                    };
                    let expr_node = children.iter().find(|n| n.kind() == "expression").copied();
                    let (range, text) = self.span(child);
                    let expr = expr_node.map_or_else(
                        || Expr {
                            kind: ExprKind::Bad {
                                why: "no value".to_owned(),
                            },
                            range,
                            text,
                        },
                        |expr_n| self.expr(expr_n),
                    );
                    body.attrs.push(Attribute {
                        name: node_text(*id_node, self.src).to_owned(),
                        expr,
                        range,
                    });
                }
                "block" => {
                    let children = named_non_comments(child);
                    let Some(type_node) = children.iter().find(|n| n.kind() == "identifier") else {
                        continue;
                    };
                    let mut labels = Vec::new();
                    for item in &children {
                        if item.kind() == "string_lit" {
                            labels.push(self.string_lit(*item));
                        } else if item.kind() == "identifier" && item.id() != type_node.id() {
                            labels.push(node_text(*item, self.src).to_owned());
                        }
                    }
                    let block_body = children
                        .iter()
                        .find(|n| n.kind() == "body")
                        .map_or_else(Body::default, |body_node| self.body(*body_node));
                    let block_type = node_text(*type_node, self.src).to_owned();
                    let kind = BlockKind::from_block_type(&block_type);
                    let range = LineRange::new(
                        child.start_position().row + 1,
                        child.end_position().row + 1,
                    );
                    body.blocks.push(Block {
                        block_type,
                        kind,
                        labels,
                        body: block_body,
                        range,
                    });
                }
                _ => {}
            }
        }
        body
    }

    fn string_lit(&self, node: Node<'_>) -> String {
        let mut cursor = node.walk();
        let mut raw = String::new();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "template_literal" {
                raw.push_str(node_text(child, self.src));
            }
        }
        unescape_hcl_string(&raw)
    }

    fn expr(&mut self, node: Node<'_>) -> Expr {
        let (range, text) = self.span(node);
        match node.kind() {
            "expression" => self.expression_node(node, range, text),
            "literal_value" => self.literal_expr(node, range, text),
            "template_expr" => self.template_expr(node, range, text),
            "collection_value" | "operation" => self.unwrap_first_child(node, range, text),
            "tuple" => self.tuple_expr(node, range, text),
            "object" => self.object_expr(node, range, text),
            "variable_expr" => Expr {
                kind: ExprKind::Var(node_text(node, self.src).to_owned()),
                range,
                text,
            },
            "function_call" => self.function_call_expr(node, range, text),
            "conditional" => self.conditional_expr(node, range, text),
            "unary_operation" => self.unary_expr(node, range, text),
            "binary_operation" => self.binary_expr(node, range, text),
            "for_expr" => self.for_wrapper(node, range, text),
            other => self.fallback_expr(node, other, range, text),
        }
    }

    fn expression_node(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        if children.is_empty() {
            return bad_expr("empty expression", range, text);
        }
        let mut current = self.expr(children[0]);
        for suffix in &children[1..] {
            current = self.postfix(current, *suffix, range, &text);
        }
        current
    }

    fn literal_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        let Some(&child) = children.first() else {
            return bad_expr("empty literal", range, text);
        };
        match child.kind() {
            "numeric_lit" => {
                let num = node_text(child, self.src)
                    .parse::<f64>()
                    .unwrap_or(f64::NAN);
                Expr {
                    kind: ExprKind::Literal(LiteralValue::Number(num)),
                    range,
                    text,
                }
            }
            "bool_lit" => Expr {
                kind: ExprKind::Literal(LiteralValue::Bool(node_text(child, self.src) == "true")),
                range,
                text,
            },
            "null_lit" => Expr {
                kind: ExprKind::Literal(LiteralValue::Null),
                range,
                text,
            },
            "string_lit" => self.quoted_template(child, range, text),
            other => bad_expr(other, range, text),
        }
    }

    fn template_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        let Some(&child) = children.first() else {
            return bad_expr("empty template", range, text);
        };
        if child.kind() == "heredoc_template" {
            self.heredoc_template(child, range, text)
        } else {
            self.quoted_template(child, range, text)
        }
    }

    fn unwrap_first_child(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        if let Some(&inner) = children.first() {
            self.expr(inner)
        } else {
            bad_expr(node.kind(), range, text)
        }
    }

    fn tuple_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let items = named_non_comments(node)
            .into_iter()
            .filter(|child| child.kind() == "expression")
            .map(|child| self.expr(child))
            .collect();
        Expr {
            kind: ExprKind::Tuple(items),
            range,
            text,
        }
    }

    fn object_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let mut items = Vec::new();
        for child in named_non_comments(node) {
            if child.kind() != "object_elem" {
                continue;
            }
            let exprs: Vec<Node<'_>> = named_non_comments(child)
                .into_iter()
                .filter(|n| n.kind() == "expression")
                .collect();
            if exprs.len() < 2 {
                continue;
            }
            let mut key = self.expr(exprs[0]);
            if let ExprKind::Var(name) = key.kind {
                key.kind = ExprKind::Literal(LiteralValue::String(name));
            }
            let val = self.expr(exprs[1]);
            items.push(ObjectItem { key, val });
        }
        Expr {
            kind: ExprKind::Object(items),
            range,
            text,
        }
    }

    fn function_call_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        let name = children
            .iter()
            .find(|n| n.kind() == "identifier")
            .map_or_else(String::new, |n| node_text(*n, self.src).to_owned());
        let args_node = children
            .iter()
            .find(|n| n.kind() == "function_arguments")
            .copied();
        let (args, expand) = if let Some(an) = args_node {
            let args = named_non_comments(an)
                .into_iter()
                .filter(|n| n.kind() == "expression")
                .map(|n| self.expr(n))
                .collect();
            let mut cursor = an.walk();
            let expand = an
                .children(&mut cursor)
                .any(|c| c.kind() == "ellipsis" || c.kind() == "...");
            (args, expand)
        } else {
            (Vec::new(), false)
        };
        Expr {
            kind: ExprKind::Call { name, args, expand },
            range,
            text,
        }
    }

    fn conditional_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let exprs: Vec<Node<'_>> = named_non_comments(node)
            .into_iter()
            .filter(|n| n.kind() == "expression")
            .collect();
        if exprs.len() < 3 {
            return bad_expr("conditional", range, text);
        }
        Expr {
            kind: ExprKind::Cond {
                cond: Box::new(self.expr(exprs[0])),
                then_expr: Box::new(self.expr(exprs[1])),
                else_expr: Box::new(self.expr(exprs[2])),
            },
            range,
            text,
        }
    }

    fn unary_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let mut cursor = node.walk();
        let op = node
            .children(&mut cursor)
            .find(|c| !c.is_named())
            .map_or_else(String::new, |c| c.kind().to_owned());
        let children = named_non_comments(node);
        if let Some(&operand) = children.first() {
            Expr {
                kind: ExprKind::Unary {
                    op,
                    expr: Box::new(self.expr(operand)),
                },
                range,
                text,
            }
        } else {
            bad_expr("unary", range, text)
        }
    }

    fn binary_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        let mut cursor = node.walk();
        let op = node
            .children(&mut cursor)
            .find(|c| !c.is_named())
            .map_or_else(String::new, |c| c.kind().to_owned());
        if children.len() < 2 {
            return bad_expr("binary", range, text);
        }
        Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(self.expr(children[0])),
                right: Box::new(self.expr(children[1])),
            },
            range,
            text,
        }
    }

    fn for_wrapper(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        if let Some(&inner) = children.first() {
            self.for_expr(inner, range, text)
        } else {
            bad_expr("for", range, text)
        }
    }

    fn fallback_expr(
        &mut self,
        node: Node<'_>,
        kind: &str,
        range: LineRange,
        text: String,
    ) -> Expr {
        if kind != "ERROR"
            && let Some(inner) = named_non_comments(node)
                .into_iter()
                .find(|n| n.kind() == "expression")
        {
            return self.expr(inner);
        }
        bad_expr(kind, range, text)
    }

    fn postfix(
        &mut self,
        base: Expr,
        suffix: Node<'_>,
        parent_range: LineRange,
        text: &str,
    ) -> Expr {
        let range = LineRange::new(base.range.start, parent_range.end);
        let text = text.to_owned();
        match suffix.kind() {
            "get_attr" => {
                let name = named_non_comments(suffix)
                    .into_iter()
                    .find(|n| n.kind() == "identifier")
                    .map_or_else(String::new, |n| node_text(n, self.src).to_owned());
                Expr {
                    kind: ExprKind::Attr {
                        obj: Box::new(base),
                        name,
                    },
                    range,
                    text,
                }
            }
            "index" => self.postfix_index(base, suffix, range, text),
            "splat" => self.postfix_splat(base, suffix, range, text),
            other => bad_expr(other, range, text),
        }
    }

    fn postfix_index(
        &mut self,
        base: Expr,
        suffix: Node<'_>,
        range: LineRange,
        text: String,
    ) -> Expr {
        let children = named_non_comments(suffix);
        let Some(&inner) = children.first() else {
            return bad_expr("index", range, text);
        };
        if inner.kind() == "legacy_index" {
            let raw = node_text(inner, self.src);
            let num = raw
                .strip_prefix('.')
                .unwrap_or(raw)
                .parse::<f64>()
                .unwrap_or(f64::NAN);
            let (idx_range, idx_text) = self.span(inner);
            return Expr {
                kind: ExprKind::Index {
                    obj: Box::new(base),
                    idx: Box::new(Expr {
                        kind: ExprKind::Literal(LiteralValue::Number(num)),
                        range: idx_range,
                        text: idx_text,
                    }),
                },
                range,
                text,
            };
        }
        let Some(idx_node) = named_non_comments(inner)
            .into_iter()
            .find(|n| n.kind() == "expression")
        else {
            return bad_expr("index", range, text);
        };
        Expr {
            kind: ExprKind::Index {
                obj: Box::new(base),
                idx: Box::new(self.expr(idx_node)),
            },
            range,
            text,
        }
    }

    fn postfix_splat(
        &mut self,
        base: Expr,
        suffix: Node<'_>,
        range: LineRange,
        text: String,
    ) -> Expr {
        let inner = named_non_comments(suffix).into_iter().next();
        let mut rest = Vec::new();
        if let Some(splat_node) = inner {
            for step in named_non_comments(splat_node) {
                if step.kind() == "get_attr" {
                    let name = named_non_comments(step)
                        .into_iter()
                        .find(|n| n.kind() == "identifier")
                        .map_or_else(String::new, |n| node_text(n, self.src).to_owned());
                    rest.push(SplatStep::Attr(name));
                } else if step.kind() == "index"
                    && let Some(idx_inner) = named_non_comments(step).into_iter().next()
                    && let Some(expr_n) = named_non_comments(idx_inner)
                        .into_iter()
                        .find(|n| n.kind() == "expression")
                {
                    rest.push(SplatStep::Index(self.expr(expr_n)));
                }
            }
        }
        Expr {
            kind: ExprKind::Splat {
                obj: Box::new(base),
                rest,
            },
            range,
            text,
        }
    }

    fn for_expr(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let children = named_non_comments(node);
        let Some(&intro) = children.iter().find(|n| n.kind() == "for_intro") else {
            return bad_expr("for", range, text);
        };
        let exprs: Vec<Node<'_>> = children
            .iter()
            .copied()
            .filter(|n| n.kind() == "expression")
            .collect();
        let cond = children
            .iter()
            .find(|n| n.kind() == "for_cond")
            .and_then(|cn| {
                named_non_comments(*cn)
                    .into_iter()
                    .find(|n| n.kind() == "expression")
                    .map(|en| self.expr(en))
            });

        let intro_children = named_non_comments(intro);
        let idents: Vec<String> = intro_children
            .iter()
            .filter(|n| n.kind() == "identifier")
            .map(|n| node_text(*n, self.src).to_owned())
            .collect();
        let Some(&coll_node) = intro_children.iter().find(|n| n.kind() == "expression") else {
            return bad_expr("for", range, text);
        };

        let is_tuple = node.kind() == "for_tuple_expr";
        let mut cursor = node.walk();
        let is_group = node
            .children(&mut cursor)
            .any(|c| c.kind() == "ellipsis" || c.kind() == "...");
        let (key_var, val_var) = if idents.len() > 1 {
            (Some(idents[0].clone()), idents[1].clone())
        } else {
            (None, idents.into_iter().next().unwrap_or_default())
        };
        let coll = self.expr(coll_node);

        let (kind, key, val) = if is_tuple {
            let Some(&val_node) = exprs.first() else {
                return bad_expr("for", range, text);
            };
            (ForKind::Tuple, None, self.expr(val_node))
        } else {
            if exprs.len() < 2 {
                return bad_expr("for", range, text);
            }
            let kind = if is_group {
                ForKind::ObjectGroup
            } else {
                ForKind::Object
            };
            (kind, Some(self.expr(exprs[0])), self.expr(exprs[1]))
        };

        Expr {
            kind: ExprKind::For(Box::new(ForExpr {
                kind,
                key_var,
                val_var,
                coll,
                key,
                val,
                cond,
            })),
            range,
            text,
        }
    }

    fn interpolation_expr(&mut self, child: Node<'_>) -> Expr {
        if let Some(en) = named_non_comments(child)
            .into_iter()
            .find(|n| n.kind() == "expression")
        {
            self.expr(en)
        } else {
            let (ir, it) = self.span(child);
            bad_expr("interpolation", ir, it)
        }
    }

    fn heredoc_template(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        let ids: Vec<Node<'_>> = children
            .iter()
            .copied()
            .filter(|c| c.kind() == "heredoc_identifier")
            .collect();
        let start_marker = children.iter().find(|c| c.kind() == "heredoc_start");
        let (Some(&open), true) = (ids.first(), ids.len() >= 2) else {
            return bad_expr("heredoc", range, text);
        };
        let close = ids[ids.len() - 1];
        let indented = start_marker.is_some_and(|m| node_text(*m, self.src) == "<<-");

        let body_start = self.src[open.end_byte()..]
            .find('\n')
            .map_or(open.end_byte(), |rel| open.end_byte() + rel + 1);
        let body_end = self.src[..close.start_byte()]
            .rfind('\n')
            .map_or(body_start, |pos| {
                if pos < body_start {
                    body_start
                } else {
                    pos + 1
                }
            });

        let mut parts = Vec::new();
        let mut has_directives = false;
        let mut pos = body_start;
        for child in &children {
            if child.start_byte() < body_start || child.end_byte() > body_end {
                continue;
            }
            if child.kind() != "template_interpolation" && child.kind() != "template_directive" {
                continue;
            }
            if child.start_byte() > pos
                && let Some(slice) = self.src.get(pos..child.start_byte())
            {
                parts.push(TemplatePart::Literal(unescape_template_markers(slice)));
            }
            if child.kind() == "template_directive" {
                has_directives = true;
            } else {
                parts.push(TemplatePart::Interpolation(self.interpolation_expr(*child)));
            }
            pos = child.end_byte();
        }
        if body_end > pos
            && let Some(slice) = self.src.get(pos..body_end)
        {
            parts.push(TemplatePart::Literal(unescape_template_markers(slice)));
        }
        if indented {
            strip_heredoc_indent(&mut parts);
        }
        Expr {
            kind: ExprKind::Template {
                parts: merge_template_parts(parts),
                has_directives,
            },
            range,
            text,
        }
    }

    fn quoted_template(&mut self, node: Node<'_>, range: LineRange, text: String) -> Expr {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        let start_byte = children
            .iter()
            .find(|c| c.kind() == "quoted_template_start")
            .map_or_else(|| node.start_byte(), Node::end_byte);
        let end_byte = children
            .iter()
            .find(|c| c.kind() == "quoted_template_end")
            .map_or_else(|| node.end_byte(), Node::start_byte);

        let mut parts = Vec::new();
        let mut has_directives = false;
        let mut pos = start_byte;
        for child in &children {
            if child.kind() != "template_interpolation" && child.kind() != "template_directive" {
                continue;
            }
            if child.start_byte() > pos
                && let Some(slice) = self.src.get(pos..child.start_byte())
            {
                parts.push(TemplatePart::Literal(unescape_hcl_string(slice)));
            }
            if child.kind() == "template_directive" {
                has_directives = true;
            } else {
                parts.push(TemplatePart::Interpolation(self.interpolation_expr(*child)));
            }
            pos = child.end_byte();
        }
        if end_byte > pos
            && let Some(slice) = self.src.get(pos..end_byte)
        {
            parts.push(TemplatePart::Literal(unescape_hcl_string(slice)));
        }

        let merged = merge_template_parts(parts);
        let kind = if merged.is_empty() {
            ExprKind::Literal(LiteralValue::String(String::new()))
        } else if merged.len() == 1
            && !has_directives
            && let TemplatePart::Literal(s) = &merged[0]
        {
            ExprKind::Literal(LiteralValue::String(s.clone()))
        } else {
            ExprKind::Template {
                parts: merged,
                has_directives,
            }
        };
        Expr { kind, range, text }
    }
}

fn bad_expr(why: &str, range: LineRange, text: String) -> Expr {
    Expr {
        kind: ExprKind::Bad {
            why: why.to_owned(),
        },
        range,
        text,
    }
}

fn merge_template_parts(parts: Vec<TemplatePart>) -> Vec<TemplatePart> {
    let mut merged: Vec<TemplatePart> = Vec::with_capacity(parts.len());
    for part in parts {
        match (merged.last_mut(), part) {
            (Some(TemplatePart::Literal(prev)), TemplatePart::Literal(next)) => {
                prev.push_str(&next);
            }
            (_, other) => merged.push(other),
        }
    }
    merged
}

fn strip_heredoc_indent(parts: &mut [TemplatePart]) {
    let mut joined = String::new();
    for part in parts.iter() {
        match part {
            TemplatePart::Literal(s) => joined.push_str(s),
            TemplatePart::Interpolation(_) => joined.push('\0'),
        }
    }
    let mut min_indent = usize::MAX;
    for line in joined.split('\n') {
        if line.trim().is_empty() {
            continue;
        }
        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        min_indent = min_indent.min(indent);
    }
    if min_indent == usize::MAX || min_indent == 0 {
        return;
    }

    let mut at_line_start = true;
    for part in parts.iter_mut() {
        let TemplatePart::Literal(s) = part else {
            at_line_start = false;
            continue;
        };
        let ends_with_nl = s.ends_with('\n');
        let mut rebuilt = String::with_capacity(s.len());
        for (idx, line) in s.split('\n').enumerate() {
            if idx > 0 {
                rebuilt.push('\n');
            }
            if idx == 0 && !at_line_start {
                rebuilt.push_str(line);
            } else {
                let mut strip = 0;
                for b in line.bytes() {
                    if strip < min_indent && (b == b' ' || b == b'\t') {
                        strip += 1;
                    } else {
                        break;
                    }
                }
                let _ = write!(rebuilt, "{}", &line[strip..]);
            }
        }
        *s = rebuilt;
        at_line_start = ends_with_nl;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    #[test]
    fn parses_top_level_terraform_blocks_and_line_ranges() {
        let src = r#"
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "cidr" {
  default = "0.0.0.0/0"
}

locals {
  port = 22
}

data "aws_iam_policy_document" "trust" {
  statement {
    effect = "Allow"
  }
}

resource "aws_security_group" "ssh" {
  name = "ssh"
  ingress {
    from_port   = local.port
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}

module "sg" {
  source = "./modules/sg"
}

output "id" {
  value = aws_security_group.ssh.id
}
"#;
        let parsed = parse_hcl(src);
        assert!(parsed.errors.is_empty(), "errors: {:?}", parsed.errors);
        assert_eq!(parsed.body.blocks.len(), 8);
        assert_eq!(parsed.body.blocks[0].kind, BlockKind::Terraform);
        assert_eq!(parsed.body.blocks[1].kind, BlockKind::Provider);
        assert_eq!(parsed.body.blocks[1].labels, vec!["aws"]);
        assert_eq!(parsed.body.blocks[2].kind, BlockKind::Variable);
        assert_eq!(parsed.body.blocks[3].kind, BlockKind::Locals);
        assert_eq!(parsed.body.blocks[4].kind, BlockKind::Data);
        assert_eq!(
            parsed.body.blocks[4].labels,
            vec!["aws_iam_policy_document", "trust"]
        );
        let res = &parsed.body.blocks[5];
        assert_eq!(res.kind, BlockKind::Resource);
        assert_eq!(res.labels, vec!["aws_security_group", "ssh"]);
        assert_eq!(res.range, LineRange::new(26, 34));
        assert_eq!(parsed.body.blocks[6].kind, BlockKind::Module);
        assert_eq!(parsed.body.blocks[7].kind, BlockKind::Output);
    }

    #[test]
    fn parses_literals_templates_and_indented_heredocs() {
        let src = r#"
a = "hello\n\t\"world\" $${escaped} %%{dir}"
b = "prefix-${var.x}-suffix"
c = <<-EOF
    line 1
      line 2 ${var.y}
  EOF
d = <<RAW
  keep indent
RAW
e = true
f = null
g = 42
"#;
        let parsed = parse_hcl(src);
        assert!(parsed.errors.is_empty(), "errors: {:?}", parsed.errors);
        let a = parsed.body.attr("a").expect("attr a");
        assert_eq!(
            a.expr.kind,
            ExprKind::Literal(LiteralValue::String(
                "hello\n\t\"world\" ${escaped} %{dir}".to_owned()
            ))
        );
        let b = parsed.body.attr("b").expect("attr b");
        match &b.expr.kind {
            ExprKind::Template {
                parts,
                has_directives,
            } => {
                assert!(!has_directives);
                assert_eq!(parts.len(), 3);
                assert_eq!(parts[0], TemplatePart::Literal("prefix-".to_owned()));
                assert_eq!(parts[2], TemplatePart::Literal("-suffix".to_owned()));
            }
            other => panic!("expected template, got {other:?}"),
        }
        let c = parsed.body.attr("c").expect("attr c");
        match &c.expr.kind {
            ExprKind::Template { parts, .. } => {
                assert_eq!(
                    parts[0],
                    TemplatePart::Literal("line 1\n  line 2 ".to_owned())
                );
            }
            other => panic!("expected heredoc template, got {other:?}"),
        }
        let d = parsed.body.attr("d").expect("attr d");
        match &d.expr.kind {
            ExprKind::Template { parts, .. } => {
                assert_eq!(
                    parts,
                    &[TemplatePart::Literal("  keep indent\n".to_owned())]
                );
            }
            other => panic!("expected raw heredoc template, got {other:?}"),
        }
        assert_eq!(
            parsed.body.attr("e").expect("e").expr.kind,
            ExprKind::Literal(LiteralValue::Bool(true))
        );
        assert_eq!(
            parsed.body.attr("f").expect("f").expr.kind,
            ExprKind::Literal(LiteralValue::Null)
        );
        assert_eq!(
            parsed.body.attr("g").expect("g").expr.kind,
            ExprKind::Literal(LiteralValue::Number(42.0))
        );
    }

    #[test]
    fn parses_expressions_calls_splats_for_and_objects() {
        let src = r#"
obj = { plain = 1, "quoted" = 2, (var.k) = 3 }
call_expand = concat(var.a, var.b...)
cond = !var.flag ? 1 + 2 : -3
splat = aws_subnet.all[*].id
legacy = aws_subnet.all.0.id
for_tuple = [for x in var.list : x if x != ""]
for_group = { for k, v in var.map : k => v... }
"#;
        let parsed = parse_hcl(src);
        assert!(parsed.errors.is_empty(), "errors: {:?}", parsed.errors);

        let obj = parsed.body.attr("obj").expect("obj");
        match &obj.expr.kind {
            ExprKind::Object(items) => {
                assert_eq!(items.len(), 3);
                assert_eq!(
                    items[0].key.kind,
                    ExprKind::Literal(LiteralValue::String("plain".to_owned()))
                );
                assert_eq!(
                    items[1].key.kind,
                    ExprKind::Literal(LiteralValue::String("quoted".to_owned()))
                );
                assert!(matches!(items[2].key.kind, ExprKind::Attr { .. }));
            }
            other => panic!("expected object, got {other:?}"),
        }

        let call = parsed.body.attr("call_expand").expect("call_expand");
        assert!(matches!(
            call.expr.kind,
            ExprKind::Call {
                ref name,
                expand: true,
                ..
            } if name == "concat"
        ));

        let splat = parsed.body.attr("splat").expect("splat");
        assert!(matches!(
            splat.expr.kind,
            ExprKind::Splat { ref rest, .. } if rest.len() == 1
        ));

        let for_group = parsed.body.attr("for_group").expect("for_group");
        assert!(matches!(
            for_group.expr.kind,
            ExprKind::For(ref f) if f.kind == ForKind::ObjectGroup
        ));
    }

    #[test]
    fn collects_malformed_hcl_diagnostics_matching_reference() {
        let malformed = fs::read_to_string(fixtures_dir().join("edge_cases/malformed.tf"))
            .expect("read malformed.tf");
        let parsed = parse_hcl(&malformed);
        assert_eq!(
            parsed.errors,
            vec![
                ParseDiagnostic::new(4, "missing quoted_template_end"),
                ParseDiagnostic::new(4, "missing }"),
            ]
        );
    }

    #[test]
    fn parses_tf_json_fixture() {
        let json_src = fs::read_to_string(fixtures_dir().join("edge_cases/legacy.tf.json"))
            .expect("read legacy.tf.json");
        let parsed = parse_tf_json(&json_src);
        assert!(parsed.errors.is_empty(), "errors: {:?}", parsed.errors);
        assert_eq!(parsed.body.blocks.len(), 1);
        let blk = &parsed.body.blocks[0];
        assert_eq!(blk.kind, BlockKind::Resource);
        assert_eq!(blk.labels, vec!["aws_s3_bucket", "json_bucket"]);
        let bucket = blk.body.attr("bucket").expect("bucket attr");
        assert_eq!(
            bucket.expr.kind,
            ExprKind::Literal(LiteralValue::String("from-json".to_owned()))
        );
    }

    #[test]
    fn parses_all_valid_tf_fixtures_without_errors() {
        for rel in [
            "aws/net.tf",
            "aws/s3_db_enc.tf",
            "aws/iam.tf",
            "aws/compute_ops.tf",
            "aws/dynamic_eval.tf",
            "aws/modules/sg/main.tf",
            "aws/terraform.tfvars",
            "gcp/net_storage.tf",
            "gcp/iam_gke_ops.tf",
            "k8s/tf_k8s.tf",
        ] {
            let src = fs::read_to_string(fixtures_dir().join(rel)).expect(rel);
            let parsed = parse_hcl(&src);
            assert!(
                parsed.errors.is_empty(),
                "unexpected errors in {rel}: {:?}",
                parsed.errors
            );
            assert!(
                !parsed.body.blocks.is_empty() || !parsed.body.attrs.is_empty(),
                "empty parse result for {rel}"
            );
        }
    }
}
