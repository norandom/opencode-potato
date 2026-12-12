//! Terraform directory graph, `tfvars` loader, module expansion, and `BodyView` query API.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Instant;

use indexmap::IndexMap;
use regex::Regex;

use crate::eval::{
    EvalScope, EvalValue, MAX_EVAL_DEPTH, ModuleResolver, ResourceRef, UnknownValue, eval_expr,
    format_eval_value, values_equal,
};
use crate::hcl_parser::{
    Attribute, Block, BlockKind, Body, Expr, ExprKind, LiteralValue, parse_hcl,
};
use crate::scanner::{
    MAX_READ_FILE_BYTES, WalkedFile, normalize_posix_join, path_to_posix, posix_dirname,
    read_confined_file,
};
use crate::types::{LineRange, ParseDiagnostic};

/// Maximum `count`/`for_each`/`dynamic` items expanded per block or resource.
pub const MAX_ITER_ITEMS: usize = 100;
/// Maximum total module instances expanded per scan.
pub const MAX_MODULE_INSTANCES: usize = 600;
/// Maximum module call nesting depth.
pub const MAX_MODULE_DEPTH: usize = 12;

static RE_IN_SCOPE_RES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(aws|google|kubernetes)_").expect("valid regex"));
static RE_FAST_RES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*(resource|data)[ \t]+"([^"]+)"[ \t]+"([^"]+)""#).expect("valid regex")
});
static RE_FAST_MOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*module[ \t]+"([^"]+)"[ \t]*\{"#).expect("valid regex")
});
static RE_FAST_MOD_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\}").expect("valid regex"));
static RE_FAST_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*source[ \t]*=[ \t]*"([^"]*)""#).expect("valid regex")
});
static RE_FAST_COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*count[ \t]*=").expect("valid regex"));
static RE_FAST_FOR_EACH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*for_each[ \t]*=").expect("valid regex"));
static RE_FAST_DYNAMIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^[ \t]*dynamic[ \t]+""#).expect("valid regex"));
static RE_INTERP_OR_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{|var\.|local\.").expect("valid regex"));

/// Kind of Terraform file parsed during scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TfFileKind {
    /// `.tf` configuration file.
    Terraform,
    /// `.tfvars` variable definitions file.
    Tfvars,
}

/// Record of a parsed Terraform or tfvars file and its syntax errors.
#[derive(Debug, Clone, PartialEq)]
pub struct TfFileRecord {
    /// Relative path inside the scanned folder.
    pub rel: String,
    /// File kind.
    pub kind: TfFileKind,
    /// Syntax diagnostics collected while parsing.
    pub errors: Vec<ParseDiagnostic>,
}

/// Resource declaration mode (`resource` vs `data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceMode {
    /// Managed `resource` block.
    Resource,
    /// Read-only `data` source block.
    Data,
}

/// Counts of meta-argument usage in a Terraform directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IterUsage {
    /// Number of `count` meta-arguments.
    pub count: usize,
    /// Number of `for_each` meta-arguments.
    pub for_each: usize,
    /// Number of `dynamic` blocks.
    pub dynamic: usize,
}

/// A declared Terraform `resource` or `data` block.
#[derive(Debug, Clone, PartialEq)]
pub struct TfResource {
    /// `resource` or `data`.
    pub mode: ResourceMode,
    /// Provider resource type (e.g. `"aws_s3_bucket"`).
    pub res_type: String,
    /// Local block name.
    pub name: String,
    /// Full address (`"<type>.<name>"` or `"data.<type>.<name>"`).
    pub addr: String,
    /// Relative `.tf` path.
    pub file: String,
    /// 1-based line range.
    pub range: LineRange,
    /// Parsed HCL block body.
    pub body: Body,
    /// Relative directory containing this file.
    pub dir: String,
}

impl TfResource {
    /// Returns the map key used for coverage/type indexing (`"data.<type>"` or `"<type>"`).
    #[must_use]
    pub fn type_key(&self) -> String {
        match self.mode {
            ResourceMode::Data => format!("data.{}", self.res_type),
            ResourceMode::Resource => self.res_type.clone(),
        }
    }
}

/// Resolution status of a `module "..."` block's `source`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleCallKind {
    /// Local module resolved to a directory inside the scanned root.
    Local(String),
    /// Remote registry / git / URL module source.
    Remote,
    /// Relative path escaping the scanned folder.
    Outside,
    /// Relative path inside the scanned folder with no `.tf` directory found.
    Missing,
    /// Non-literal or absent `source` attribute.
    Unresolved,
}

impl ModuleCallKind {
    /// Wire label matching the reference inventory schema.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Local(_) => "local",
            Self::Remote => "remote",
            Self::Outside => "outside",
            Self::Missing => "missing",
            Self::Unresolved => "unresolved",
        }
    }

    /// Local target folder if [`Self::Local`].
    #[must_use]
    pub fn local_dir(&self) -> Option<&str> {
        match self {
            Self::Local(d) => Some(d),
            _ => None,
        }
    }
}

/// A declared `module "<name>"` call block.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleCall {
    /// Local module call name.
    pub name: String,
    /// Relative `.tf` path.
    pub file: String,
    /// 1-based starting line.
    pub line: usize,
    /// Module call block body.
    pub body: Body,
    /// Literal `source` string, if present.
    pub source: Option<String>,
    /// Classified target kind.
    pub kind: ModuleCallKind,
}

/// A declared `variable "<name>"` block.
#[derive(Debug, Clone, PartialEq)]
pub struct TfVariable {
    /// Relative `.tf` path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Optional `default` expression.
    pub default: Option<Expr>,
}

/// A declared `locals` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct TfLocal {
    /// Expression assigned to the local.
    pub expr: Expr,
    /// Relative `.tf` path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
}

/// Aggregated declarations from all `.tf` files inside one directory.
#[derive(Debug, Clone, PartialEq)]
pub struct TfDir {
    /// Relative directory path (`"."` for root).
    pub dir: String,
    /// Absolute directory path.
    pub abs: PathBuf,
    /// Relative `.tf` file paths in this folder.
    pub files: Vec<String>,
    /// Declared resources and data sources.
    pub resources: Vec<TfResource>,
    /// Declared `module` calls.
    pub calls: Vec<ModuleCall>,
    /// Declared variables by name.
    pub variables: IndexMap<String, TfVariable>,
    /// Declared locals by name.
    pub locals: IndexMap<String, TfLocal>,
    /// Declared outputs by name.
    pub outputs: IndexMap<String, Expr>,
    /// Discovered provider names.
    pub providers: BTreeSet<String>,
    /// True if a `terraform { backend ... }` or `terraform { cloud ... }` block exists.
    pub has_backend: bool,
    /// Meta-argument usage totals.
    pub usage: IterUsage,
    /// True if only fast-scanned (out-of-scope provider folder).
    pub shallow: bool,
}

/// One instantiated module call node in [`TfModel::modules`].
#[derive(Debug, Clone)]
pub struct ModuleInstance {
    /// Module instance chain ID (`""` for roots, `"module.foo[\"a\"]"` for children).
    pub id: String,
    /// Key into [`TfModel::dirs`].
    pub dir: String,
    /// Parent module index inside [`TfModel::modules`].
    pub parent: Option<usize>,
    /// Caller directory and index into `TfDir::calls`, if this is a child module.
    pub call_site: Option<(String, usize)>,
    /// Caller scope used to evaluate module arguments.
    pub call_scope: Option<EvalScope>,
    /// Disabled reason if `count = 0` or empty `for_each` disabled this module or an ancestor.
    pub disabled: Option<String>,
    /// Instantiated child modules grouped by call name.
    pub children: IndexMap<String, Vec<usize>>,
}

/// One expanded resource/data instance inside a [`ModuleInstance`].
#[derive(Debug, Clone)]
pub struct ResourceInstance {
    /// Directory key in [`TfModel::dirs`].
    pub dir: String,
    /// Index into `TfDir::resources`.
    pub res_idx: usize,
    /// Index into [`TfModel::modules`].
    pub mod_id: usize,
    /// Optional instance key (`"[0]"` or `"[\"a\"]"`).
    pub key: Option<String>,
    /// Evaluation scope carrying `count`/`each` bindings.
    pub scope: EvalScope,
    /// Disabled reason if `count = 0` or empty `for_each` applies.
    pub disabled: Option<String>,
    /// Reason if `count`/`for_each` could not be resolved.
    pub iter_unknown: Option<String>,
}

/// Mutable evaluation caches and recursion guards shared during expression evaluation.
#[derive(Debug, Default)]
pub struct EvalState {
    var_cache: BTreeMap<(usize, String), EvalValue>,
    local_cache: BTreeMap<(usize, String), EvalValue>,
    busy: BTreeSet<(usize, String)>,
    depth: usize,
    placeholder_counter: usize,
    for_each_depth: usize,
}

/// Complete parsed and expanded Terraform model for a scanned folder.
#[derive(Debug)]
pub struct TfModel {
    /// Canonical absolute path of the scanned folder.
    pub root: PathBuf,
    /// Parsed Terraform directories keyed by POSIX relative directory path.
    pub dirs: BTreeMap<String, TfDir>,
    /// All parsed `.tf` and `.tfvars` file records.
    pub files: Vec<TfFileRecord>,
    /// Evaluated `tfvars` maps per directory.
    pub tfvars: BTreeMap<String, IndexMap<String, EvalValue>>,
    /// Relative paths of loaded `.tfvars` files.
    pub tfvars_files: Vec<String>,
    /// Expanded module instances arena.
    pub modules: Vec<ModuleInstance>,
    /// Expanded resource/data instances arena.
    pub res_instances: Vec<ResourceInstance>,
    /// Indices into `res_instances` grouped by `type_key()`.
    pub by_type: BTreeMap<String, Vec<usize>>,
    /// Indices into `res_instances` grouped by `(mod_id, res.addr)`.
    pub by_mod_addr: BTreeMap<(usize, String), Vec<usize>>,
    /// Informational notes recorded during parsing/expansion.
    pub notes: Vec<String>,
}

impl TfModel {
    /// Returns all declared resources grouped by `type_key()`.
    #[must_use]
    pub fn declared(&self) -> BTreeMap<String, Vec<&TfResource>> {
        let mut map: BTreeMap<String, Vec<&TfResource>> = BTreeMap::new();
        for dir in self.dirs.values() {
            for res in &dir.resources {
                map.entry(res.type_key()).or_default().push(res);
            }
        }
        map
    }

    /// Returns the backing [`TfResource`] for a [`ResourceInstance`].
    #[must_use]
    pub fn resource_of(&self, ri: &ResourceInstance) -> &TfResource {
        &self.dirs[&ri.dir].resources[ri.res_idx]
    }

    /// Returns all resource instance indices of a given `type_key`.
    #[must_use]
    pub fn instances_of(&self, type_key: &str) -> &[usize] {
        self.by_type.get(type_key).map_or(&[], Vec::as_slice)
    }

    /// Resolves a [`ResourceRef`] to matching resource instance indices.
    #[must_use]
    pub fn resolve_ref(&self, r: &ResourceRef) -> Vec<usize> {
        let list = self
            .by_mod_addr
            .get(&(r.mod_id, r.addr.clone()))
            .map_or(&[][..], Vec::as_slice);
        let Some(idx_val) = r.index.as_deref() else {
            return list.to_vec();
        };
        if idx_val.is_unknown() {
            return list.to_vec();
        }
        let target_key = format_instance_key(idx_val);
        let filtered: Vec<usize> = list
            .iter()
            .copied()
            .filter(|&id| self.res_instances[id].key.as_deref() == Some(target_key.as_str()))
            .collect();
        if filtered.is_empty() {
            list.to_vec()
        } else {
            filtered
        }
    }

    /// Formats the full instance address (`[module.x.]<addr>[<key>]`, matching JS `Xh`).
    #[must_use]
    pub fn instance_addr(&self, ri_idx: usize) -> String {
        let ri = &self.res_instances[ri_idx];
        let res = self.resource_of(ri);
        let mod_id = &self.modules[ri.mod_id].id;
        let key = ri.key.as_deref().unwrap_or("");
        if mod_id.is_empty() {
            format!("{}{key}", res.addr)
        } else {
            format!("{mod_id}.{}{key}", res.addr)
        }
    }

    /// Formats the module call chain string (`module "a" (file:line) → ...`, matching `su::chain`).
    #[must_use]
    pub fn module_chain(&self, mod_id: usize) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(mod_id);
        while let Some(idx) = cur {
            let m = &self.modules[idx];
            if let Some((ref call_dir, call_idx)) = m.call_site {
                let call = &self.dirs[call_dir].calls[call_idx];
                parts.push(format!(
                    "module \"{}\" ({}:{})",
                    call.name, call.file, call.line
                ));
            }
            cur = m.parent;
        }
        parts.reverse();
        parts.join(" \u{2192} ")
    }

    /// Creates a root [`BodyView`] for resource instance `ri_idx`.
    #[must_use]
    pub fn view_of(&self, ri_idx: usize) -> BodyView<'_> {
        let ri = &self.res_instances[ri_idx];
        let res = self.resource_of(ri);
        BodyView {
            backing: BodyBacking::Ast(&res.body),
            mod_id: ri.mod_id,
            scope: ri.scope.clone(),
            file: res.file.clone(),
            line: res.range.start,
            dynamic_unknown: None,
        }
    }

    /// Root module absolute path for a module instance.
    #[must_use]
    pub fn path_root_of(&self, mut mod_id: usize) -> &Path {
        while let Some(parent) = self.modules[mod_id].parent {
            mod_id = parent;
        }
        &self.dirs[&self.modules[mod_id].dir].abs
    }

    fn add_instance(&mut self, ri: ResourceInstance) {
        let res = &self.dirs[&ri.dir].resources[ri.res_idx];
        let type_key = res.type_key();
        let mod_addr = (ri.mod_id, res.addr.clone());
        let idx = self.res_instances.len();
        self.res_instances.push(ri);
        self.by_type.entry(type_key).or_default().push(idx);
        self.by_mod_addr.entry(mod_addr).or_default().push(idx);
    }
}

/// Backing representation of a [`BodyView`]: either an HCL AST block or an evaluated object map.
#[derive(Debug, Clone)]
pub enum BodyBacking<'a> {
    /// Static HCL AST body.
    Ast(&'a Body),
    /// Evaluated map value (from a map attribute or nested dynamic object).
    Map(IndexMap<String, EvalValue>),
}

/// Query view over an HCL resource/nested block with `dynamic` expansion and evidence formatting.
#[derive(Debug, Clone)]
pub struct BodyView<'a> {
    /// Underlying AST body or evaluated map.
    pub backing: BodyBacking<'a>,
    /// Owning module instance index.
    pub mod_id: usize,
    /// Active evaluation scope.
    pub scope: EvalScope,
    /// Relative file path.
    pub file: String,
    /// 1-based starting line of this block.
    pub line: usize,
    /// Reason if this block came from an unresolvable `dynamic` loop.
    pub dynamic_unknown: Option<String>,
}

impl<'a> BodyView<'a> {
    /// Finds a static AST attribute by name.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&'a Attribute> {
        match &self.backing {
            BodyBacking::Ast(body) => body.attr(name),
            BodyBacking::Map(_) => None,
        }
    }

    /// Returns true if the attribute is present and not a literal `null`.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        match &self.backing {
            BodyBacking::Map(map) => map.get(name).is_some_and(|v| !matches!(v, EvalValue::Null)),
            BodyBacking::Ast(body) => body
                .attr(name)
                .is_some_and(|a| !matches!(a.expr.kind, ExprKind::Literal(LiteralValue::Null))),
        }
    }

    /// Evaluates attribute `name`, mapping `null` to `None`.
    pub fn get(&self, name: &str, model: &TfModel, state: &mut EvalState) -> Option<EvalValue> {
        match &self.backing {
            BodyBacking::Map(map) => match map.get(name) {
                Some(EvalValue::Null) | None => None,
                Some(v) => Some(v.clone()),
            },
            BodyBacking::Ast(body) => {
                let attr = body.attr(name)?;
                let mut resolver = ModelResolver {
                    model,
                    mod_id: self.mod_id,
                    state,
                };
                let val = eval_expr(&attr.expr, &self.scope, &mut resolver);
                if matches!(val, EvalValue::Null) {
                    None
                } else {
                    Some(val)
                }
            }
        }
    }

    /// Returns the 1-based line of attribute or nested block `name`, falling back to `self.line`.
    #[must_use]
    pub fn line_of(&self, name: &str) -> usize {
        if let Some(attr) = self.attr(name) {
            return attr.range.start;
        }
        if let BodyBacking::Ast(body) = &self.backing
            && let Some(blk) = body.blocks.iter().find(|b| b.block_type == name)
        {
            return blk.range.start;
        }
        self.line
    }

    /// Formats quoted attribute evidence (matching JS `zS::ev`).
    pub fn ev(
        &self,
        name: &str,
        override_val: Option<&EvalValue>,
        model: &TfModel,
        state: &mut EvalState,
    ) -> String {
        let computed;
        let val = if let Some(v) = override_val {
            Some(v)
        } else {
            computed = self.get(name, model, state);
            computed.as_ref()
        };
        let Some(attr) = self.attr(name) else {
            return match val {
                None => format!("{name} absent"),
                Some(v) => format!("{name} = {}", format_eval_value(v, 160)),
            };
        };
        let src_text = collapse_trim(&attr.expr.text, 200);
        let Some(v) = val else {
            return format!("{name} = {src_text}");
        };
        if v.is_unknown() {
            return format!("{name} = {src_text}");
        }
        let formatted = format_eval_value(v, 160);
        let skip_resolved = matches!(attr.expr.kind, ExprKind::Literal(_) | ExprKind::Tuple(_))
            || (matches!(attr.expr.kind, ExprKind::Object(_))
                && !RE_INTERP_OR_REF.is_match(&src_text))
            || formatted == src_text
            || format!("\"{src_text}\"") == formatted
            || strip_ws(&src_text) == strip_ws(&formatted);
        if skip_resolved {
            format!("{name} = {src_text}")
        } else {
            format!("{name} = {src_text} (resolves to {formatted})")
        }
    }

    /// Returns all nested blocks of `block_type` (static, expanded `dynamic`, or map attributes).
    pub fn blocks(
        &self,
        block_type: &str,
        model: &TfModel,
        state: &mut EvalState,
    ) -> Vec<BodyView<'a>> {
        let mut out = Vec::new();
        match &self.backing {
            BodyBacking::Map(map) => {
                if let Some(val) = map.get(block_type) {
                    let items: Vec<&EvalValue> = match val {
                        EvalValue::Null => Vec::new(),
                        EvalValue::List(l) => l.iter().collect(),
                        other => vec![other],
                    };
                    for item in items {
                        if let Some(m) = item.as_map() {
                            out.push(BodyView {
                                backing: BodyBacking::Map(m.clone()),
                                mod_id: self.mod_id,
                                scope: self.scope.clone(),
                                file: self.file.clone(),
                                line: self.line,
                                dynamic_unknown: None,
                            });
                        }
                    }
                }
            }
            BodyBacking::Ast(body) => {
                for blk in &body.blocks {
                    if blk.block_type == block_type {
                        out.push(BodyView {
                            backing: BodyBacking::Ast(&blk.body),
                            mod_id: self.mod_id,
                            scope: self.scope.clone(),
                            file: self.file.clone(),
                            line: blk.range.start,
                            dynamic_unknown: self.dynamic_unknown.clone(),
                        });
                    } else if blk.block_type == "dynamic"
                        && blk.labels.first().map(String::as_str) == Some(block_type)
                    {
                        out.extend(self.expand_dynamic(blk, block_type, model, state));
                    }
                }
                if let Some(attr) = body.attr(block_type) {
                    let mut resolver = ModelResolver {
                        model,
                        mod_id: self.mod_id,
                        state,
                    };
                    let val = eval_expr(&attr.expr, &self.scope, &mut resolver);
                    let items: Vec<&EvalValue> = match &val {
                        EvalValue::List(l) => l.iter().collect(),
                        other => vec![other],
                    };
                    for item in items {
                        if let Some(m) = item.as_map() {
                            out.push(BodyView {
                                backing: BodyBacking::Map(m.clone()),
                                mod_id: self.mod_id,
                                scope: self.scope.clone(),
                                file: self.file.clone(),
                                line: attr.range.start,
                                dynamic_unknown: None,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// Returns the first nested block of `block_type`.
    pub fn block(
        &self,
        block_type: &str,
        model: &TfModel,
        state: &mut EvalState,
    ) -> Option<BodyView<'a>> {
        self.blocks(block_type, model, state).into_iter().next()
    }

    /// Follows a chain of nested block types.
    pub fn path(&self, segs: &[&str], model: &TfModel, state: &mut EvalState) -> Vec<BodyView<'a>> {
        let mut current = vec![self.clone()];
        for seg in segs {
            current = current
                .into_iter()
                .flat_map(|view| view.blocks(seg, model, state))
                .collect();
        }
        current
    }

    /// Returns attribute names declared on this block or map.
    #[must_use]
    pub fn attr_names(&self) -> Vec<String> {
        match &self.backing {
            BodyBacking::Map(m) => m.keys().cloned().collect(),
            BodyBacking::Ast(b) => b.attrs.iter().map(|a| a.name.clone()).collect(),
        }
    }

    /// Returns unique nested block types declared on this AST block (including `dynamic` labels).
    #[must_use]
    pub fn block_types(&self) -> Vec<String> {
        let BodyBacking::Ast(body) = &self.backing else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for blk in &body.blocks {
            let name = if blk.block_type == "dynamic" {
                blk.labels.first().map(String::as_str)
            } else {
                Some(blk.block_type.as_str())
            };
            if let Some(n) = name
                && !out.iter().any(|existing| existing == n)
            {
                out.push(n.to_owned());
            }
        }
        out
    }

    fn expand_dynamic(
        &self,
        blk: &'a Block,
        block_type: &str,
        model: &TfModel,
        state: &mut EvalState,
    ) -> Vec<BodyView<'a>> {
        let Some(for_each_attr) = blk.body.attr("for_each") else {
            return Vec::new();
        };
        let Some(content_blk) = blk.body.blocks.iter().find(|b| b.block_type == "content") else {
            return Vec::new();
        };
        let iter_name = blk
            .body
            .attr("iterator")
            .and_then(|a| match &a.expr.kind {
                ExprKind::Var(v) => Some(v.as_str()),
                _ => None,
            })
            .unwrap_or(block_type);

        let mut resolver = ModelResolver {
            model,
            mod_id: self.mod_id,
            state,
        };
        let coll = eval_expr(&for_each_attr.expr, &self.scope, &mut resolver);

        let make_view = |k: EvalValue, v: EvalValue, dyn_unk: Option<String>| {
            let mut iter_obj = IndexMap::new();
            iter_obj.insert("key".to_owned(), k);
            iter_obj.insert("value".to_owned(), v);
            let scope = self.scope.with_var(iter_name, EvalValue::Map(iter_obj));
            BodyView {
                backing: BodyBacking::Ast(&content_blk.body),
                mod_id: self.mod_id,
                scope,
                file: self.file.clone(),
                line: content_blk.range.start,
                dynamic_unknown: dyn_unk.or_else(|| self.dynamic_unknown.clone()),
            }
        };

        if coll.is_unknown() || coll.is_ref() {
            let why = format!(
                "dynamic \"{block_type}\" over {}, not resolvable",
                collapse_trim(&for_each_attr.expr.text, 80)
            );
            let k = EvalValue::unknown(&why, format!("{iter_name}.key"));
            let v = EvalValue::unknown(&why, format!("{iter_name}.value"));
            return vec![make_view(k, v, Some(why))];
        }

        match coll {
            EvalValue::List(items) => items
                .into_iter()
                .take(MAX_ITER_ITEMS)
                .enumerate()
                .map(|(i, v)| {
                    #[expect(clippy::cast_precision_loss, reason = "bounded by 100")]
                    let idx = i as f64;
                    make_view(EvalValue::Number(idx), v, None)
                })
                .collect(),
            EvalValue::Map(map) => {
                let mut keys: Vec<String> = map.keys().cloned().collect();
                keys.sort();
                keys.into_iter()
                    .take(MAX_ITER_ITEMS)
                    .filter_map(|k| {
                        map.get(&k)
                            .cloned()
                            .map(|v| make_view(EvalValue::String(k), v, None))
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }
}

/// Builds the complete [`TfModel`] for a set of `.tf` and `.tfvars` files.
#[must_use]
pub fn build_tf_model(
    root: &Path,
    tf_files: &[WalkedFile],
    tfvars_files: &[WalkedFile],
    deadline: Instant,
) -> TfModel {
    let mut model = TfModel {
        root: root.to_path_buf(),
        dirs: BTreeMap::new(),
        files: Vec::new(),
        tfvars: BTreeMap::new(),
        tfvars_files: Vec::new(),
        modules: Vec::new(),
        res_instances: Vec::new(),
        by_type: BTreeMap::new(),
        by_mod_addr: BTreeMap::new(),
        notes: Vec::new(),
    };

    let mut contents: BTreeMap<String, String> = BTreeMap::new();
    let mut fast_scans: BTreeMap<String, FastScan> = BTreeMap::new();
    let mut by_dir: BTreeMap<String, Vec<&WalkedFile>> = BTreeMap::new();

    for file in tf_files {
        let Ok(src) = fs::read_to_string(&file.abs) else {
            model.files.push(TfFileRecord {
                rel: file.rel.clone(),
                kind: TfFileKind::Terraform,
                errors: vec![ParseDiagnostic::new(1, "not readable")],
            });
            continue;
        };
        fast_scans.insert(file.rel.clone(), fast_scan_tf(&src));
        contents.insert(file.rel.clone(), src);
        by_dir
            .entry(posix_dirname(&file.rel))
            .or_default()
            .push(file);
    }

    let in_scope_dirs = compute_in_scope_dirs(&by_dir, &fast_scans);
    let mut shallow_count = 0usize;

    for (dir_rel, files_in_dir) in &by_dir {
        let tf_dir = model
            .dirs
            .entry(dir_rel.clone())
            .or_insert_with(|| empty_tf_dir(root, dir_rel));
        if !in_scope_dirs.contains(dir_rel) {
            shallow_count += 1;
            tf_dir.shallow = true;
            for f in files_in_dir {
                populate_shallow_dir(tf_dir, dir_rel, &f.rel, &fast_scans[&f.rel]);
            }
            continue;
        }
        for f in files_in_dir {
            if Instant::now() > deadline {
                model.notes.push(
                    "Time budget reached while parsing: some Terraform files were not parsed."
                        .to_owned(),
                );
                break;
            }
            let parsed = parse_hcl(&contents[&f.rel]);
            model.files.push(TfFileRecord {
                rel: f.rel.clone(),
                kind: TfFileKind::Terraform,
                errors: parsed.errors,
            });
            tf_dir.files.push(f.rel.clone());
            ingest_body(&parsed.body, &f.rel, tf_dir);
        }
    }

    if shallow_count > 0 {
        model.notes.push(format!(
            "{shallow_count} Terraform folder(s) hold only other providers' resources and don't feed AWS, GCP or Kubernetes ones: listed from a fast scan, not parsed (no parse errors reported for them)."
        ));
    }

    let mut active_tfvars: Vec<&WalkedFile> = Vec::new();
    for vf in tfvars_files {
        if !in_scope_dirs.contains(&posix_dirname(&vf.rel)) {
            continue;
        }
        let Ok(src) = fs::read_to_string(&vf.abs) else {
            continue;
        };
        let parsed = parse_hcl(&src);
        model.files.push(TfFileRecord {
            rel: vf.rel.clone(),
            kind: TfFileKind::Tfvars,
            errors: parsed.errors,
        });
        model.tfvars_files.push(vf.rel.clone());
        active_tfvars.push(vf);
    }

    resolve_module_calls(&mut model);
    load_tfvars(&mut model, &active_tfvars);
    expand_model(&mut model, deadline);
    model
}

struct FastResource {
    mode: ResourceMode,
    res_type: String,
    name: String,
    line: usize,
}

struct FastCall {
    name: String,
    line: usize,
    source: Option<String>,
}

struct FastScan {
    resources: Vec<FastResource>,
    calls: Vec<FastCall>,
    usage: IterUsage,
    in_scope: bool,
}

fn fast_scan_tf(src: &str) -> FastScan {
    let newlines: Vec<usize> = src.match_indices('\n').map(|(i, _)| i).collect();
    let line_at = |byte_idx: usize| -> usize { newlines.partition_point(|&nl| nl < byte_idx) + 1 };

    let mut resources = Vec::new();
    let mut in_scope = false;
    for caps in RE_FAST_RES.captures_iter(src) {
        let m = caps.get(0).expect("match 0");
        let mode = if &caps[1] == "data" {
            ResourceMode::Data
        } else {
            ResourceMode::Resource
        };
        let res_type = caps[2].to_owned();
        if RE_IN_SCOPE_RES.is_match(&res_type) {
            in_scope = true;
        }
        resources.push(FastResource {
            mode,
            res_type,
            name: caps[3].to_owned(),
            line: line_at(m.start()),
        });
    }

    let mut calls = Vec::new();
    for caps in RE_FAST_MOD.captures_iter(src) {
        let m = caps.get(0).expect("match 0");
        let end = (m.start() + 4_000).min(src.len());
        let mut slice_end = end;
        while !src.is_char_boundary(slice_end) {
            slice_end -= 1;
        }
        let window = &src[m.start()..slice_end];
        let body_slice = RE_FAST_MOD_END
            .find(window)
            .map_or(window, |end_m| &window[..end_m.start()]);
        let source = RE_FAST_SOURCE.captures(body_slice).map(|c| c[1].to_owned());
        calls.push(FastCall {
            name: caps[1].to_owned(),
            line: line_at(m.start()),
            source,
        });
    }

    let usage = IterUsage {
        count: RE_FAST_COUNT.find_iter(src).count(),
        for_each: RE_FAST_FOR_EACH.find_iter(src).count(),
        dynamic: RE_FAST_DYNAMIC.find_iter(src).count(),
    };

    FastScan {
        resources,
        calls,
        usage,
        in_scope,
    }
}

fn compute_in_scope_dirs(
    by_dir: &BTreeMap<String, Vec<&WalkedFile>>,
    fast_scans: &BTreeMap<String, FastScan>,
) -> BTreeSet<String> {
    let mut in_scope: BTreeSet<String> = BTreeSet::new();
    for (dir, files) in by_dir {
        if files.iter().any(|f| fast_scans[&f.rel].in_scope) {
            in_scope.insert(dir.clone());
        }
    }

    let callees_of = |dir: &str| -> Vec<String> {
        by_dir
            .get(dir)
            .into_iter()
            .flatten()
            .flat_map(|f| fast_scans[&f.rel].calls.iter())
            .filter_map(|c| {
                c.source
                    .as_deref()
                    .and_then(|s| normalize_posix_join(dir, s))
            })
            .filter(|target| by_dir.contains_key(target))
            .collect()
    };

    let mut changed = true;
    while changed {
        changed = false;
        for dir in by_dir.keys() {
            if !in_scope.contains(dir) && callees_of(dir).iter().any(|c| in_scope.contains(c)) {
                in_scope.insert(dir.clone());
                changed = true;
            }
        }
    }

    let mut stack: Vec<String> = in_scope.iter().cloned().collect();
    while let Some(dir) = stack.pop() {
        for callee in callees_of(&dir) {
            if in_scope.insert(callee.clone()) {
                stack.push(callee);
            }
        }
    }

    in_scope
}

fn empty_tf_dir(root: &Path, dir_rel: &str) -> TfDir {
    let abs = if dir_rel == "." {
        root.to_path_buf()
    } else {
        root.join(dir_rel)
    };
    TfDir {
        dir: dir_rel.to_owned(),
        abs,
        files: Vec::new(),
        resources: Vec::new(),
        calls: Vec::new(),
        variables: IndexMap::new(),
        locals: IndexMap::new(),
        outputs: IndexMap::new(),
        providers: BTreeSet::new(),
        has_backend: false,
        usage: IterUsage::default(),
        shallow: false,
    }
}

fn populate_shallow_dir(tf_dir: &mut TfDir, dir_rel: &str, file_rel: &str, scan: &FastScan) {
    tf_dir.files.push(file_rel.to_owned());
    for r in &scan.resources {
        let addr = match r.mode {
            ResourceMode::Data => format!("data.{}.{}", r.res_type, r.name),
            ResourceMode::Resource => format!("{}.{}", r.res_type, r.name),
        };
        if r.mode == ResourceMode::Resource
            && let Some(prov) = r.res_type.split('_').next()
            && !prov.is_empty()
        {
            tf_dir.providers.insert(prov.to_owned());
        }
        tf_dir.resources.push(TfResource {
            mode: r.mode,
            res_type: r.res_type.clone(),
            name: r.name.clone(),
            addr,
            file: file_rel.to_owned(),
            range: LineRange::single(r.line),
            body: Body::default(),
            dir: dir_rel.to_owned(),
        });
    }
    for c in &scan.calls {
        tf_dir.calls.push(ModuleCall {
            name: c.name.clone(),
            file: file_rel.to_owned(),
            line: c.line,
            body: Body::default(),
            source: c.source.clone(),
            kind: ModuleCallKind::Unresolved,
        });
    }
    tf_dir.usage.count += scan.usage.count;
    tf_dir.usage.for_each += scan.usage.for_each;
    tf_dir.usage.dynamic += scan.usage.dynamic;
}

fn count_dynamic_blocks(body: &Body) -> usize {
    let mut total = 0;
    for blk in &body.blocks {
        if blk.block_type == "dynamic" {
            total += 1;
        }
        total += count_dynamic_blocks(&blk.body);
    }
    total
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatches all top-level Terraform block kinds"
)]
fn ingest_body(body: &Body, file_rel: &str, tf_dir: &mut TfDir) {
    for blk in &body.blocks {
        match &blk.kind {
            BlockKind::Resource | BlockKind::Data if blk.labels.len() >= 2 => {
                let res_type = blk.labels[0].clone();
                let name = blk.labels[1].clone();
                let mode = if blk.kind == BlockKind::Data {
                    ResourceMode::Data
                } else {
                    ResourceMode::Resource
                };
                let addr = match mode {
                    ResourceMode::Data => format!("data.{res_type}.{name}"),
                    ResourceMode::Resource => format!("{res_type}.{name}"),
                };
                if let Some(prov) = res_type.split('_').next()
                    && !prov.is_empty()
                {
                    tf_dir.providers.insert(prov.to_owned());
                }
                if blk.body.attr("count").is_some() {
                    tf_dir.usage.count += 1;
                }
                if blk.body.attr("for_each").is_some() {
                    tf_dir.usage.for_each += 1;
                }
                tf_dir.usage.dynamic += count_dynamic_blocks(&blk.body);
                tf_dir.resources.push(TfResource {
                    mode,
                    res_type,
                    name,
                    addr,
                    file: file_rel.to_owned(),
                    range: blk.range,
                    body: blk.body.clone(),
                    dir: tf_dir.dir.clone(),
                });
            }
            BlockKind::Module if !blk.labels.is_empty() => {
                let source = blk.body.attr("source").and_then(|a| match &a.expr.kind {
                    ExprKind::Literal(LiteralValue::String(s)) => Some(s.clone()),
                    _ => None,
                });
                if blk.body.attr("count").is_some() {
                    tf_dir.usage.count += 1;
                }
                if blk.body.attr("for_each").is_some() {
                    tf_dir.usage.for_each += 1;
                }
                tf_dir.calls.push(ModuleCall {
                    name: blk.labels[0].clone(),
                    file: file_rel.to_owned(),
                    line: blk.range.start,
                    body: blk.body.clone(),
                    source,
                    kind: ModuleCallKind::Unresolved,
                });
            }
            BlockKind::Variable if !blk.labels.is_empty() => {
                let default = blk.body.attr("default").map(|a| a.expr.clone());
                tf_dir.variables.insert(
                    blk.labels[0].clone(),
                    TfVariable {
                        file: file_rel.to_owned(),
                        line: blk.range.start,
                        default,
                    },
                );
            }
            BlockKind::Locals => {
                for attr in &blk.body.attrs {
                    tf_dir.locals.insert(
                        attr.name.clone(),
                        TfLocal {
                            expr: attr.expr.clone(),
                            file: file_rel.to_owned(),
                            line: attr.range.start,
                        },
                    );
                }
            }
            BlockKind::Output if !blk.labels.is_empty() => {
                if let Some(val) = blk.body.attr("value") {
                    tf_dir
                        .outputs
                        .insert(blk.labels[0].clone(), val.expr.clone());
                }
            }
            BlockKind::Provider if !blk.labels.is_empty() => {
                tf_dir.providers.insert(blk.labels[0].clone());
            }
            BlockKind::Terraform => {
                for sub in &blk.body.blocks {
                    if sub.block_type == "backend" || sub.block_type == "cloud" {
                        tf_dir.has_backend = true;
                    }
                    if sub.block_type == "required_providers" {
                        for attr in &sub.body.attrs {
                            tf_dir.providers.insert(attr.name.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn resolve_module_calls(model: &mut TfModel) {
    let known_dirs: BTreeSet<String> = model.dirs.keys().cloned().collect();
    for (dir_rel, tf_dir) in &mut model.dirs {
        for call in &mut tf_dir.calls {
            let Some(source) = call.source.as_deref() else {
                call.kind = ModuleCallKind::Unresolved;
                continue;
            };
            if !(source.starts_with("./") || source.starts_with("../")) {
                call.kind = ModuleCallKind::Remote;
                continue;
            }
            let Some(norm) = normalize_posix_join(dir_rel, source) else {
                call.kind = ModuleCallKind::Outside;
                continue;
            };
            if known_dirs.contains(&norm) {
                call.kind = ModuleCallKind::Local(norm);
            } else {
                call.kind = ModuleCallKind::Missing;
            }
        }
    }
}

struct TfvarsResolver {
    depth: usize,
    counter: usize,
}

impl ModuleResolver for TfvarsResolver {
    fn path_module(&self) -> &'static str {
        ""
    }
    fn path_root(&self) -> &'static str {
        ""
    }
    fn variable(&mut self, _name: &str, expr_text: &str) -> EvalValue {
        EvalValue::unknown("variable in tfvars", expr_text)
    }
    fn local(&mut self, _name: &str, expr_text: &str) -> EvalValue {
        EvalValue::unknown("local in tfvars", expr_text)
    }
    fn resource_ref(&self, _mode: &str, _res_type: &str, _res_name: &str) -> Option<ResourceRef> {
        None
    }
    fn module_output(
        &mut self,
        _mod_name: &str,
        _index: Option<&EvalValue>,
        _output: Option<&str>,
        expr_text: &str,
    ) -> EvalValue {
        EvalValue::unknown("module in tfvars", expr_text)
    }
    fn ref_attr(&mut self, _r: &ResourceRef, _attr: &str) -> Option<EvalValue> {
        None
    }
    fn read_file(&self, _path: &str, expr_text: &str) -> EvalValue {
        EvalValue::unknown("file() in tfvars", expr_text)
    }
    fn parse_template(&self, _content: &str) -> Option<Expr> {
        None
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

fn load_tfvars(model: &mut TfModel, tfvars_files: &[&WalkedFile]) {
    let mut by_dir: BTreeMap<String, Vec<&WalkedFile>> = BTreeMap::new();
    for f in tfvars_files {
        by_dir.entry(posix_dirname(&f.rel)).or_default().push(*f);
    }

    let scope = EvalScope::default();
    let parse_one = |f: &WalkedFile| -> IndexMap<String, EvalValue> {
        let mut out = IndexMap::new();
        let Ok(src) = fs::read_to_string(&f.abs) else {
            return out;
        };
        let parsed = parse_hcl(&src);
        let mut resolver = TfvarsResolver {
            depth: 0,
            counter: 0,
        };
        for attr in &parsed.body.attrs {
            out.insert(
                attr.name.clone(),
                eval_expr(&attr.expr, &scope, &mut resolver),
            );
        }
        out
    };

    for (dir_rel, files) in by_dir {
        let mut auto: Vec<&WalkedFile> = files
            .iter()
            .copied()
            .filter(|f| {
                f.rel == "terraform.tfvars"
                    || f.rel.ends_with("/terraform.tfvars")
                    || f.rel.ends_with(".auto.tfvars")
            })
            .collect();
        auto.sort_by(|a, b| a.rel.cmp(&b.rel));
        let manual: Vec<&WalkedFile> = files
            .iter()
            .copied()
            .filter(|f| !auto.iter().any(|a| a.rel == f.rel))
            .collect();

        let mut merged: IndexMap<String, EvalValue> = IndexMap::new();
        for f in &auto {
            for (k, v) in parse_one(f) {
                merged.insert(k, v);
            }
        }

        let manual_maps: Vec<IndexMap<String, EvalValue>> =
            manual.iter().map(|f| parse_one(f)).collect();
        let mut manual_keys: BTreeSet<String> = BTreeSet::new();
        for m in &manual_maps {
            for k in m.keys() {
                manual_keys.insert(k.clone());
            }
        }

        for k in manual_keys {
            if merged.contains_key(&k) {
                continue;
            }
            let vals: Vec<EvalValue> = manual_maps
                .iter()
                .filter_map(|m| m.get(&k).cloned())
                .collect();
            let mut distinct: Vec<EvalValue> = Vec::new();
            for v in &vals {
                if !distinct.iter().any(|d| values_equal(d, v)) {
                    distinct.push(v.clone());
                }
            }
            if distinct.len() == 1 && vals.len() == manual_maps.len() {
                merged.insert(k, distinct.into_iter().next().expect("len 1"));
            } else {
                merged.insert(
                    k.clone(),
                    EvalValue::Unknown(Box::new(
                        UnknownValue::unresolved(
                            format!(
                                "var.{k} is set differently by {} tfvars files",
                                manual.len()
                            ),
                            format!("var.{k}"),
                        )
                        .with_options(distinct),
                    )),
                );
            }
        }

        model.tfvars.insert(dir_rel, merged);
    }
}

struct IterItem {
    key: Option<String>,
    vars: IndexMap<String, EvalValue>,
}

struct IterExpansion {
    items: Vec<IterItem>,
    disabled: Option<String>,
    unknown: Option<String>,
}

fn format_instance_key(val: &EvalValue) -> String {
    match val {
        EvalValue::Number(n) => format!("[{}]", crate::eval::format_number(*n)),
        EvalValue::String(s) => format!(
            "[{}]",
            serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
        ),
        other => format!("[{}]", format_eval_value(other, 80)),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "handles count and for_each meta-arguments together"
)]
fn expand_meta_iter(
    body: &Body,
    mod_id: usize,
    scope: &EvalScope,
    model: &TfModel,
    state: &mut EvalState,
) -> IterExpansion {
    if let Some(count_attr) = body.attr("count") {
        let mut resolver = ModelResolver {
            model,
            mod_id,
            state,
        };
        let v = eval_expr(&count_attr.expr, scope, &mut resolver);
        let num = match v {
            EvalValue::Number(n) if !n.is_nan() => Some(n),
            EvalValue::Bool(true) => Some(1.0),
            EvalValue::Bool(false) => Some(0.0),
            _ => None,
        };
        let Some(n) = num else {
            let why = format!(
                "count = {} not resolvable",
                collapse_trim(&count_attr.expr.text, 80)
            );
            let mut count_obj = IndexMap::new();
            count_obj.insert("index".to_owned(), EvalValue::unknown(&why, "count.index"));
            let mut vars = IndexMap::new();
            vars.insert("count".to_owned(), EvalValue::Map(count_obj));
            return IterExpansion {
                items: vec![IterItem { key: None, vars }],
                disabled: None,
                unknown: Some(why),
            };
        };
        if n <= 0.0 {
            let mut count_obj = IndexMap::new();
            count_obj.insert("index".to_owned(), EvalValue::Number(0.0));
            let mut vars = IndexMap::new();
            vars.insert("count".to_owned(), EvalValue::Map(count_obj));
            return IterExpansion {
                items: vec![IterItem {
                    key: Some("[0]".to_owned()),
                    vars,
                }],
                disabled: Some(format!(
                    "count = {} is 0 with the values found",
                    collapse_trim(&count_attr.expr.text, 80)
                )),
                unknown: None,
            };
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "clamped positive count"
        )]
        let len = (n as usize).min(MAX_ITER_ITEMS);
        let items = (0..len)
            .map(|i| {
                let mut count_obj = IndexMap::new();
                #[expect(clippy::cast_precision_loss, reason = "bounded by 100")]
                let idx_f = i as f64;
                count_obj.insert("index".to_owned(), EvalValue::Number(idx_f));
                let mut vars = IndexMap::new();
                vars.insert("count".to_owned(), EvalValue::Map(count_obj));
                IterItem {
                    key: Some(format!("[{i}]")),
                    vars,
                }
            })
            .collect();
        return IterExpansion {
            items,
            disabled: None,
            unknown: None,
        };
    }

    if let Some(fe_attr) = body.attr("for_each") {
        let mut val = {
            let mut resolver = ModelResolver {
                model,
                mod_id,
                state,
            };
            eval_expr(&fe_attr.expr, scope, &mut resolver)
        };

        if let EvalValue::Ref(ref r) = val
            && r.path.is_empty()
            && r.index.is_none()
            && state.for_each_depth < 4
            && let Some(target_res) = model.dirs[&model.modules[r.mod_id].dir]
                .resources
                .iter()
                .find(|res| res.addr == r.addr)
        {
            state.for_each_depth += 1;
            let sub = expand_meta_iter(
                &target_res.body,
                r.mod_id,
                &EvalScope::default(),
                model,
                state,
            );
            state.for_each_depth -= 1;
            if sub.unknown.is_none()
                && sub.disabled.is_none()
                && sub.items.iter().all(|item| item.key.is_some())
            {
                let mut map = IndexMap::new();
                for item in sub.items {
                    if let Some(k) = item.key
                        && k.len() >= 2
                        && let Ok(parsed_k) =
                            serde_json::from_str::<serde_json::Value>(&k[1..k.len() - 1])
                    {
                        let eval_k = crate::eval::json_to_eval(&parsed_k);
                        let key_str = eval_k.as_scalar_string().unwrap_or_default();
                        map.insert(
                            key_str,
                            EvalValue::Ref(ResourceRef {
                                addr: r.addr.clone(),
                                path: Vec::new(),
                                mod_id: r.mod_id,
                                index: Some(Box::new(eval_k)),
                            }),
                        );
                    }
                }
                val = EvalValue::Map(map);
            }
        }

        let pairs: Option<Vec<(String, EvalValue)>> = match val {
            EvalValue::List(items) if items.iter().all(|i| i.as_str().is_some()) => {
                let unique: BTreeSet<String> = items
                    .into_iter()
                    .filter_map(|i| match i {
                        EvalValue::String(s) => Some(s),
                        _ => None,
                    })
                    .collect();
                Some(
                    unique
                        .into_iter()
                        .map(|s| (s.clone(), EvalValue::String(s)))
                        .collect(),
                )
            }
            EvalValue::Map(map) => {
                let mut keys: Vec<String> = map.keys().cloned().collect();
                keys.sort();
                Some(
                    keys.into_iter()
                        .filter_map(|k| map.get(&k).cloned().map(|v| (k, v)))
                        .collect(),
                )
            }
            _ => None,
        };

        let Some(entries) = pairs else {
            let why = format!(
                "for_each = {} not resolvable",
                collapse_trim(&fe_attr.expr.text, 80)
            );
            let mut each_obj = IndexMap::new();
            each_obj.insert("key".to_owned(), EvalValue::unknown(&why, "each.key"));
            each_obj.insert("value".to_owned(), EvalValue::unknown(&why, "each.value"));
            let mut vars = IndexMap::new();
            vars.insert("each".to_owned(), EvalValue::Map(each_obj));
            return IterExpansion {
                items: vec![IterItem { key: None, vars }],
                disabled: None,
                unknown: Some(why),
            };
        };

        if entries.is_empty() {
            let why = format!(
                "for_each = {} is empty with the values found",
                collapse_trim(&fe_attr.expr.text, 80)
            );
            let mut each_obj = IndexMap::new();
            each_obj.insert("key".to_owned(), EvalValue::unknown(&why, "each.key"));
            each_obj.insert("value".to_owned(), EvalValue::unknown(&why, "each.value"));
            let mut vars = IndexMap::new();
            vars.insert("each".to_owned(), EvalValue::Map(each_obj));
            return IterExpansion {
                items: vec![IterItem { key: None, vars }],
                disabled: Some(why),
                unknown: None,
            };
        }

        let items = entries
            .into_iter()
            .take(MAX_ITER_ITEMS)
            .map(|(k, v)| {
                let key = format!(
                    "[{}]",
                    serde_json::to_string(&k).unwrap_or_else(|_| format!("\"{k}\""))
                );
                let mut each_obj = IndexMap::new();
                each_obj.insert("key".to_owned(), EvalValue::String(k));
                each_obj.insert("value".to_owned(), v);
                let mut vars = IndexMap::new();
                vars.insert("each".to_owned(), EvalValue::Map(each_obj));
                IterItem {
                    key: Some(key),
                    vars,
                }
            })
            .collect();
        return IterExpansion {
            items,
            disabled: None,
            unknown: None,
        };
    }

    IterExpansion {
        items: vec![IterItem {
            key: None,
            vars: IndexMap::new(),
        }],
        disabled: None,
        unknown: None,
    }
}

fn expand_model(model: &mut TfModel, deadline: Instant) {
    let mut called_locals: BTreeSet<String> = BTreeSet::new();
    for tf_dir in model.dirs.values() {
        for call in &tf_dir.calls {
            if let Some(target) = call.kind.local_dir()
                && target != tf_dir.dir
            {
                called_locals.insert(target.to_owned());
            }
        }
    }

    let roots: Vec<String> = model
        .dirs
        .keys()
        .filter(|d| !called_locals.contains(*d))
        .cloned()
        .collect();
    let all_dirs: Vec<String> = model.dirs.keys().cloned().collect();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut state = EvalState::default();

    for dir_rel in roots {
        if model.dirs[&dir_rel].shallow {
            continue;
        }
        let mod_id = model.modules.len();
        model.modules.push(ModuleInstance {
            id: String::new(),
            dir: dir_rel.clone(),
            parent: None,
            call_site: None,
            call_scope: None,
            disabled: None,
            children: IndexMap::new(),
        });
        expand_module_tree(
            model,
            mod_id,
            &mut Vec::new(),
            &mut visited,
            &mut state,
            deadline,
        );
    }

    for dir_rel in all_dirs {
        if visited.contains(&dir_rel) || model.dirs[&dir_rel].shallow {
            continue;
        }
        let mod_id = model.modules.len();
        model.modules.push(ModuleInstance {
            id: String::new(),
            dir: dir_rel.clone(),
            parent: None,
            call_site: None,
            call_scope: None,
            disabled: None,
            children: IndexMap::new(),
        });
        expand_module_tree(
            model,
            mod_id,
            &mut Vec::new(),
            &mut visited,
            &mut state,
            deadline,
        );
    }

    let mod_count = model.modules.len();
    for mod_id in 0..mod_count {
        if Instant::now() > deadline {
            model.notes.push(
                "Time budget reached while expanding resources: some module instances were not checked."
                    .to_owned(),
            );
            break;
        }
        let dir_rel = model.modules[mod_id].dir.clone();
        let mod_disabled = model.modules[mod_id].disabled.clone();
        let res_count = model.dirs[&dir_rel].resources.len();
        for res_idx in 0..res_count {
            let body = model.dirs[&dir_rel].resources[res_idx].body.clone();
            let expansion =
                expand_meta_iter(&body, mod_id, &EvalScope::default(), model, &mut state);
            for item in expansion.items {
                let scope = EvalScope {
                    vars: item.vars,
                    is_template: false,
                };
                let disabled = expansion.disabled.clone().or_else(|| mod_disabled.clone());
                model.add_instance(ResourceInstance {
                    dir: dir_rel.clone(),
                    res_idx,
                    mod_id,
                    key: item.key,
                    scope,
                    disabled,
                    iter_unknown: expansion.unknown.clone(),
                });
            }
        }
    }
}

fn expand_module_tree(
    model: &mut TfModel,
    mod_id: usize,
    ancestors: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
    state: &mut EvalState,
    deadline: Instant,
) {
    let dir_rel = model.modules[mod_id].dir.clone();
    visited.insert(dir_rel.clone());
    if model.modules.len() >= MAX_MODULE_INSTANCES
        || ancestors.len() >= MAX_MODULE_DEPTH
        || Instant::now() > deadline
    {
        return;
    }

    let call_count = model.dirs[&dir_rel].calls.len();
    for call_idx in 0..call_count {
        let (call_name, target_dir, call_body) = {
            let call = &model.dirs[&dir_rel].calls[call_idx];
            let Some(target) = call.kind.local_dir() else {
                continue;
            };
            (call.name.clone(), target.to_owned(), call.body.clone())
        };
        if !model.dirs.contains_key(&target_dir) || ancestors.contains(&target_dir) {
            continue;
        }

        let expansion = expand_meta_iter(&call_body, mod_id, &EvalScope::default(), model, state);
        let parent_id_str = model.modules[mod_id].id.clone();
        let parent_disabled = model.modules[mod_id].disabled.clone();
        let mut child_ids = Vec::new();

        for item in expansion.items {
            if model.modules.len() >= MAX_MODULE_INSTANCES {
                model.notes.push(format!(
                    "More than {MAX_MODULE_INSTANCES} module instances: the rest were not expanded."
                ));
                break;
            }
            let key = item.key.as_deref().unwrap_or("");
            let child_str = if parent_id_str.is_empty() {
                format!("module.{call_name}{key}")
            } else {
                format!("{parent_id_str}.module.{call_name}{key}")
            };
            let disabled = if let Some(ref d) = expansion.disabled {
                Some(format!("module \"{call_name}\": {d}"))
            } else {
                parent_disabled.clone()
            };
            let next_mod_id = model.modules.len();
            model.modules.push(ModuleInstance {
                id: child_str,
                dir: target_dir.clone(),
                parent: Some(mod_id),
                call_site: Some((dir_rel.clone(), call_idx)),
                call_scope: Some(EvalScope {
                    vars: item.vars,
                    is_template: false,
                }),
                disabled,
                children: IndexMap::new(),
            });
            child_ids.push(next_mod_id);

            ancestors.push(dir_rel.clone());
            expand_module_tree(model, next_mod_id, ancestors, visited, state, deadline);
            ancestors.pop();
        }
        model.modules[mod_id].children.insert(call_name, child_ids);
    }
}

struct ModelResolver<'a> {
    model: &'a TfModel,
    mod_id: usize,
    state: &'a mut EvalState,
}

impl ModuleResolver for ModelResolver<'_> {
    fn path_module(&self) -> &str {
        self.model.dirs[&self.model.modules[self.mod_id].dir]
            .abs
            .to_str()
            .unwrap_or("")
    }

    fn path_root(&self) -> &str {
        self.model.path_root_of(self.mod_id).to_str().unwrap_or("")
    }

    fn variable(&mut self, name: &str, expr_text: &str) -> EvalValue {
        let cache_key = (self.mod_id, name.to_owned());
        if let Some(cached) = self.state.var_cache.get(&cache_key) {
            return cached.clone();
        }
        let busy_key = (self.mod_id, format!("var.{name}"));
        if self.state.busy.contains(&busy_key) {
            return EvalValue::unknown("circular reference", expr_text);
        }
        self.state.busy.insert(busy_key.clone());

        let m = &self.model.modules[self.mod_id];
        let dir = &self.model.dirs[&m.dir];
        let decl = dir.variables.get(name);
        let passed_attr = m
            .call_site
            .as_ref()
            .and_then(|(cdir, cidx)| self.model.dirs[cdir].calls[*cidx].body.attr(name));

        let val = if let (Some(attr), Some(parent_id), Some(call_scope)) =
            (passed_attr, m.parent, m.call_scope.as_ref())
        {
            let mut parent_resolver = ModelResolver {
                model: self.model,
                mod_id: parent_id,
                state: self.state,
            };
            let v = eval_expr(&attr.expr, call_scope, &mut parent_resolver);
            if matches!(v, EvalValue::Null)
                && let Some(def) = decl.and_then(|d| d.default.as_ref())
            {
                eval_expr(def, &EvalScope::default(), self)
            } else {
                v
            }
        } else if m.call_site.is_none()
            && let Some(tv) = self.model.tfvars.get(&m.dir).and_then(|t| t.get(name))
        {
            tv.clone()
        } else if let Some(def) = decl.and_then(|d| d.default.as_ref()) {
            eval_expr(def, &EvalScope::default(), self)
        } else if let Some((cdir, cidx)) = &m.call_site {
            let call_name = &self.model.dirs[cdir].calls[*cidx].name;
            EvalValue::unknown(
                format!("var.{name} has no default and module \"{call_name}\" doesn't set it"),
                expr_text,
            )
        } else {
            EvalValue::unknown(
                format!("var.{name} has no default and no tfvars file in the folder sets it"),
                expr_text,
            )
        };

        self.state.busy.remove(&busy_key);
        self.state.var_cache.insert(cache_key, val.clone());
        val
    }

    fn local(&mut self, name: &str, expr_text: &str) -> EvalValue {
        let cache_key = (self.mod_id, name.to_owned());
        if let Some(cached) = self.state.local_cache.get(&cache_key) {
            return cached.clone();
        }
        let dir = &self.model.dirs[&self.model.modules[self.mod_id].dir];
        let Some(decl) = dir.locals.get(name) else {
            return EvalValue::eval_error(
                format!("local.{name} is not defined in this module"),
                expr_text,
            );
        };
        let busy_key = (self.mod_id, format!("local.{name}"));
        if self.state.busy.contains(&busy_key) {
            return EvalValue::unknown("circular reference", expr_text);
        }
        self.state.busy.insert(busy_key.clone());
        let val = eval_expr(&decl.expr, &EvalScope::default(), self);
        self.state.busy.remove(&busy_key);
        self.state.local_cache.insert(cache_key, val.clone());
        val
    }

    fn resource_ref(&self, mode: &str, res_type: &str, res_name: &str) -> Option<ResourceRef> {
        let addr = if mode == "data" {
            format!("data.{res_type}.{res_name}")
        } else {
            format!("{res_type}.{res_name}")
        };
        let dir = &self.model.dirs[&self.model.modules[self.mod_id].dir];
        if dir.resources.iter().any(|r| r.addr == addr) {
            Some(ResourceRef {
                addr,
                path: Vec::new(),
                mod_id: self.mod_id,
                index: None,
            })
        } else {
            None
        }
    }

    fn module_output(
        &mut self,
        mod_name: &str,
        index: Option<&EvalValue>,
        output: Option<&str>,
        expr_text: &str,
    ) -> EvalValue {
        let m = &self.model.modules[self.mod_id];
        let dir = &self.model.dirs[&m.dir];
        let Some(call) = dir.calls.iter().find(|c| c.name == mod_name) else {
            return EvalValue::eval_error(
                format!("module.{mod_name} is not declared here"),
                expr_text,
            );
        };
        let children = m.children.get(mod_name).map_or(&[][..], Vec::as_slice);
        if children.is_empty() {
            let reason = if matches!(call.kind, ModuleCallKind::Remote) {
                "remote"
            } else {
                "not followed"
            };
            return EvalValue::unknown(
                format!("module \"{mod_name}\" is {reason}: its outputs are unknown"),
                expr_text,
            );
        }
        let target_child = match index {
            None => {
                if children.len() == 1 {
                    Some(children[0])
                } else {
                    None
                }
            }
            Some(idx_val) => {
                let suffix = format_instance_key(idx_val);
                children
                    .iter()
                    .copied()
                    .find(|&cid| self.model.modules[cid].id.ends_with(&suffix))
            }
        };
        let Some(child_id) = target_child else {
            return EvalValue::unknown(
                format!("module.{mod_name} has several instances"),
                expr_text,
            );
        };
        let Some(out_name) = output else {
            return EvalValue::unknown(format!("module.{mod_name} as a whole"), expr_text);
        };
        let child_dir = &self.model.dirs[&self.model.modules[child_id].dir];
        let Some(out_expr) = child_dir.outputs.get(out_name) else {
            return EvalValue::eval_error(
                format!("module \"{mod_name}\" has no output {out_name}"),
                expr_text,
            );
        };
        let busy_key = (self.mod_id, format!("module.{mod_name}.{out_name}"));
        if self.state.busy.contains(&busy_key) {
            return EvalValue::unknown("circular reference", expr_text);
        }
        self.state.busy.insert(busy_key.clone());
        let mut child_resolver = ModelResolver {
            model: self.model,
            mod_id: child_id,
            state: self.state,
        };
        let val = eval_expr(out_expr, &EvalScope::default(), &mut child_resolver);
        self.state.busy.remove(&busy_key);
        val
    }

    fn ref_attr(&mut self, r: &ResourceRef, attr_name: &str) -> Option<EvalValue> {
        let instances = self
            .model
            .by_mod_addr
            .get(&(r.mod_id, r.addr.clone()))
            .map_or(&[][..], Vec::as_slice);
        if instances.is_empty() {
            return None;
        }
        let target_idx = if let Some(idx_val) = r.index.as_deref()
            && !idx_val.is_unknown()
        {
            let key = format_instance_key(idx_val);
            instances
                .iter()
                .copied()
                .find(|&id| self.model.res_instances[id].key.as_deref() == Some(key.as_str()))
        } else if instances.len() == 1 {
            Some(instances[0])
        } else {
            None
        }?;

        let ri = &self.model.res_instances[target_idx];
        let res = self.model.resource_of(ri);
        let attr = res.body.attr(attr_name)?;
        let busy_key = (
            self.mod_id,
            format!(
                "ref:{}{}.{attr_name}",
                r.addr,
                ri.key.as_deref().unwrap_or("")
            ),
        );
        if self.state.busy.contains(&busy_key) {
            return None;
        }
        self.state.busy.insert(busy_key.clone());
        let mut ref_resolver = ModelResolver {
            model: self.model,
            mod_id: ri.mod_id,
            state: self.state,
        };
        let val = eval_expr(&attr.expr, &ri.scope, &mut ref_resolver);
        self.state.busy.remove(&busy_key);
        if matches!(val, EvalValue::Null) {
            None
        } else {
            Some(val)
        }
    }

    fn read_file(&self, path: &str, expr_text: &str) -> EvalValue {
        let p = Path::new(path);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.model.path_root_of(self.mod_id).join(p)
        };
        match read_confined_file(&self.model.root, &abs, MAX_READ_FILE_BYTES) {
            Ok(content) => EvalValue::String(content),
            Err(err) => {
                let rel_label = abs
                    .strip_prefix(&self.model.root)
                    .map_or_else(|_| path.to_owned(), path_to_posix);
                let display = if rel_label.is_empty() {
                    path.to_owned()
                } else {
                    rel_label
                };
                EvalValue::unknown(format!("file {display}: {err}"), expr_text)
            }
        }
    }

    fn parse_template(&self, content: &str) -> Option<Expr> {
        const MARKER: &str = "__IAC_TPL__";
        if content.contains(MARKER) {
            return None;
        }
        let wrapped = format!("__iac_tpl = <<{MARKER}\n{content}\n{MARKER}\n");
        parse_hcl(&wrapped)
            .body
            .attrs
            .into_iter()
            .next()
            .map(|a| a.expr)
    }

    fn next_placeholder_id(&mut self) -> usize {
        let id = self.state.placeholder_counter;
        self.state.placeholder_counter += 1;
        id
    }

    fn enter_depth(&mut self) -> bool {
        if self.state.depth > MAX_EVAL_DEPTH {
            return false;
        }
        self.state.depth += 1;
        true
    }

    fn exit_depth(&mut self) {
        self.state.depth = self.state.depth.saturating_sub(1);
    }
}

/// Collapses runs of whitespace into single spaces, trims, and truncates to `max_chars` with `…`.
#[must_use]
pub fn collapse_trim(text: &str, max_chars: usize) -> String {
    let mut collapsed = String::with_capacity(text.len());
    let mut in_ws = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !in_ws && !collapsed.is_empty() {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            collapsed.push(ch);
            in_ws = false;
        }
    }
    let trimmed = collapsed.trim_end();
    match trimmed.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}\u{2026}", &trimmed[..idx]),
        None => trimmed.to_owned(),
    }
}

fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}
