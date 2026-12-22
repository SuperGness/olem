//! Link a bounded selection of source texts without visiting the worktree or its index.
mod dispatch;
use anyhow::{Result, ensure};
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, git::slash_path};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use tree_sitter::Node;

use crate::impact::is_test_path;
use crate::search::WalkedFileEntry;
use crate::semantic_common::{ResolutionScope, SyntaxResolver, join_source_path, optional_file};

/// Files in the same family can participate in one bounded call resolution.
pub fn candidate_call_family(path: &str) -> GrammarId {
    match GrammarId::from_path(Path::new(path)) {
        GrammarId::JavaScript | GrammarId::Tsx => GrammarId::TypeScript,
        GrammarId::C => GrammarId::Cpp,
        grammar => grammar,
    }
}

/// Parse a mutation candidate without changing the source used by the tests.
pub fn parse_candidate_tree(grammar: GrammarId, source: &str) -> Option<tree_sitter::Tree> {
    let tree = crate::parse_tree(grammar, source)?;
    if matches!(
        grammar,
        GrammarId::JavaScript | GrammarId::TypeScript | GrammarId::Tsx
    ) && tree.root_node().has_error()
    {
        // Tree-sitter can end the statement between `export` and `default`.
        // Retry only that error, moving the newline past the keyword in the
        // parser input. All token byte offsets and declaration lines stay put.
        let root = tree.root_node();
        for error in root
            .named_children(&mut root.walk())
            .filter(|n| n.is_error())
        {
            let Some(prev) = error.prev_named_sibling() else {
                continue;
            };
            if &source[prev.byte_range()] != "export"
                || &source[error.byte_range()] != "default"
                || !source[error.end_byte()..].starts_with([' ', '\t'])
            {
                continue;
            }
            let gap = prev.end_byte()..error.start_byte();
            let whitespace = &source.as_bytes()[gap.clone()];
            if !whitespace.iter().all(u8::is_ascii_whitespace)
                || whitespace.iter().filter(|&&b| b == b'\n').count() != 1
            {
                continue;
            }
            let mut input = source.as_bytes().to_vec();
            input[gap].fill(b' ');
            input[error.end_byte()] = b'\n';
            let fixed = crate::parse_tree(grammar, std::str::from_utf8(&input).unwrap())?;
            if !fixed.root_node().has_error() {
                return Some(fixed);
            }
            break;
        }
    }
    Some(tree)
}

/// Only the names and module specifiers needed for forwarding. Unrelated
/// literal metadata can be discarded. Calls always require the actual source.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CandidateForwarder {
    path: String,
    pub(crate) routes: ForwardRoutes,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum ForwardRoutes {
    TypeScript(Vec<crate::semantic_ts::ModuleClause>),
    TypeScriptWithShadows {
        clauses: Vec<crate::semantic_ts::ModuleClause>,
        shadowed: Vec<String>,
    },
    Python(Vec<crate::semantic_python::PyImport>),
}

impl CandidateForwarder {
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Capture static forwarding statements and skip inert metadata. Keep
    /// modules with calls or ambiguous bindings on the ordinary source path.
    pub fn capture(path: &str, text: &str) -> Option<Self> {
        let (summary, needs_source) = Self::analyze(path, text)?;
        (!needs_source).then_some(summary)
    }

    /// Parse once and return the proven routes plus whether the caller also
    /// needs this module's source to resolve its own declarations and calls.
    /// Only the routes are persisted across batches.
    pub fn analyze(path: &str, text: &str) -> Option<(Self, bool)> {
        let family = candidate_call_family(path);
        if !text.contains("from")
            || !matches!(family, GrammarId::Python | GrammarId::TypeScript)
            || (family == GrammarId::TypeScript && !text.contains("export"))
            || join_source_path("", path).as_deref() != Some(path)
            || candidate_test(path, family)
        {
            return None;
        }
        let grammar = GrammarId::from_path(Path::new(path));
        let tree = parse_candidate_tree(grammar, text)?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let (routes, needs_source) = match family {
            GrammarId::Python => {
                let (imports, mixed) = crate::semantic_python::analyze_forwarder(path, root, text)?;
                (ForwardRoutes::Python(imports), mixed)
            }
            GrammarId::TypeScript => crate::semantic_ts::analyze_forwarder(grammar, root, text)?,
            _ => return None,
        };
        let summary = Self {
            path: path.into(),
            routes,
        };
        Some((summary, needs_source))
    }
}

fn candidate_test(path: &str, language: GrammarId) -> bool {
    let base = path.rsplit('/').next().unwrap();
    let stem = base.rsplit_once('.').map_or(base, |(stem, _)| stem);
    is_test_path(path)
        || path.starts_with("__tests__/")
        || base.starts_with("test_")
        || matches!(base, "tests.rs" | "tests.py" | "conftest.py")
        || base.contains(".test.")
        || base.contains(".spec.")
        || (language == GrammarId::TypeScript
            && (stem == "test"
                || stem.starts_with("test.")
                || stem.starts_with("test-")
                || stem.ends_with("_test")
                || stem.ends_with("_spec")))
        || (language == GrammarId::Php
            && (stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("_test")))
}

#[derive(Default)]
pub struct CandidateCalls<'a> {
    pub edges: Vec<SemanticEdge>,
    /// A module with a forwarding summary may also contain a call whose
    /// dependencies are still missing. These paths alone prove no edges.
    pub mixed_callers: HashSet<&'a str>,
}

/// Resolve direct cross-file calls among supplied UTF-8 files of one language family.
/// Paths must be normalized and relative to `root`. The caller selects the files and
/// bounds their size. Only project configuration is read from disk.
/// Explicit sources take precedence over forwarding summaries from the same
/// snapshot. Repeated summaries cannot establish identity.
pub fn resolve_candidate_calls<'a>(
    root: &Path,
    sources: &[(&'a str, &str)],
    forwarders: &[CandidateForwarder],
) -> Result<CandidateCalls<'a>> {
    let Some(&(first, _)) = sources.first() else {
        return Ok(CandidateCalls::default());
    };
    let language = candidate_call_family(first);
    let mut files = Vec::with_capacity(sources.len());
    for &(path, text) in sources {
        ensure!(
            !path.is_empty() && join_source_path("", path).as_deref() == Some(path),
            "expected a normalized relative source path: {path}"
        );
        ensure!(
            candidate_call_family(path) == language,
            "mixed language families: {first}, {path}"
        );
        if candidate_test(path, language) {
            continue;
        }
        files.push((path, text));
    }
    if files.len() < 2 {
        return Ok(CandidateCalls::default());
    }
    let mut summaries = HashMap::new();
    let mut mixed_callers = HashSet::new();
    if !forwarders.is_empty() {
        for module in forwarders {
            let path = module.path();
            if candidate_call_family(path) == language && !candidate_test(path, language) {
                summaries
                    .entry(path)
                    .and_modify(|f| *f = None)
                    .or_insert(Some(module));
            }
        }
        for &(path, _) in &files {
            if summaries.remove(path).is_some() {
                mixed_callers.insert(path);
            }
        }
    }
    let summaries: Vec<_> = summaries.into_values().flatten().collect();
    let input = CandidateSources {
        root,
        files: &files,
    };
    let mut edges = match language {
        GrammarId::Rust => crate::semantic_rust::candidate_calls(input)?,
        GrammarId::TypeScript => {
            crate::semantic_ts::candidate_calls(input, &summaries, &mut mixed_callers)?
        }
        GrammarId::Python => {
            crate::semantic_python::candidate_calls(input, &summaries, &mut mixed_callers)?
        }
        GrammarId::Go => crate::semantic_go::candidate_calls(input)?,
        GrammarId::Java => crate::semantic_java::candidate_calls(input)?,
        GrammarId::Php => crate::semantic_php::candidate_calls(input)?,
        GrammarId::Cpp => crate::semantic_cpp::candidate_calls(input)?,
        GrammarId::Gdscript => crate::semantic_gdscript::candidate_calls(input)?,
        _ => return Ok(CandidateCalls::default()),
    };
    edges.retain(|e| {
        e.kind == EdgeKind::Calls
            && e.source == EdgeSource::SyntaxInferred
            && e.from_file != e.to_file
    });
    Ok(CandidateCalls {
        edges,
        mixed_callers,
    })
}

pub(crate) struct CandidateSources<'a> {
    pub root: &'a Path,
    pub files: &'a [(&'a str, &'a str)],
}

impl CandidateSources<'_> {
    /// A subset of languages also needs source paths and nearby manifest paths.
    pub fn entries(&self, manifest: &str) -> Result<Vec<WalkedFileEntry>> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for &(path, _) in self.files {
            let rel = Path::new(path);
            entries.push(WalkedFileEntry {
                abs_path: self.root.join(rel),
                rel_path: path.into(),
                grammar: GrammarId::from_path(rel),
            });
            for dir in rel.ancestors().skip(1) {
                if !seen.insert(dir) {
                    break;
                }
                let config = dir.join(manifest);
                let abs_path = self.root.join(&config);
                if optional_file(&abs_path)? {
                    entries.push(WalkedFileEntry {
                        abs_path,
                        rel_path: slash_path(&config),
                        grammar: GrammarId::from_path(&config),
                    });
                }
            }
        }
        Ok(entries)
    }

    pub fn parse<T: Send + Sync>(&self, parse: fn(&str, &str) -> T) -> Vec<Arc<T>> {
        self.files
            .par_iter()
            .map(|&(path, text)| Arc::new(parse(path, text)))
            .collect()
    }

    pub fn syntax<T: Send + Sync>(
        self,
        manifest: Option<&str>,
        parse: fn(&str, &str) -> T,
        resolve: SyntaxResolver<T>,
    ) -> Result<Vec<SemanticEdge>> {
        let entries = manifest.map(|name| self.entries(name)).transpose()?;
        let parsed = self.parse(parse);
        let graph = resolve(
            self.root,
            entries.as_deref().unwrap_or_default(),
            &parsed,
            ResolutionScope::Candidates,
        )?;
        Ok(graph.edges)
    }
}

/// Bindings live only as long as the candidate's syntax tree. A second definition
/// or a write anywhere in its scope makes the value unsuitable for inference.
#[derive(Clone, Copy)]
pub(crate) enum StaticBinding<'tree> {
    Import,
    Namespace,
    Value(Node<'tree>),
    Member {
        object: Node<'tree>,
        key: Node<'tree>,
    },
    Parameter(usize),
    Unknown,
}

pub(crate) struct CandidateCall<'tree, Owner> {
    pub node: Node<'tree>,
    pub scope: usize,
    pub function: usize,
    pub caller: String,
    pub owner: Option<Owner>,
}

pub(crate) struct CallBindings<'tree, 's, Owner> {
    pub source: &'s str,
    pub parents: HashMap<usize, usize>,
    names: HashMap<(usize, &'s str), StaticBinding<'tree>>,
    alias_steps: std::cell::Cell<usize>,
    has_named_table: bool,
    readonly_tables: std::cell::OnceCell<HashSet<usize>>,
    pub writes: Vec<(usize, &'s str)>,
    pub calls: Vec<CandidateCall<'tree, Owner>>,
}

impl<'tree, 's, Owner> CallBindings<'tree, 's, Owner> {
    pub fn new(source: &'s str) -> Self {
        Self {
            source,
            parents: HashMap::new(),
            names: HashMap::new(),
            alias_steps: std::cell::Cell::new(source.len()),
            has_named_table: false,
            readonly_tables: std::cell::OnceCell::new(),
            writes: Vec::new(),
            calls: Vec::new(),
        }
    }

    pub fn bind(&mut self, scope: usize, name: &'s str, binding: StaticBinding<'tree>) {
        if !self.has_named_table
            && let StaticBinding::Value(value) = binding
        {
            self.has_named_table = dispatch::table(value).is_some();
        }
        self.names
            .entry((scope, name))
            .and_modify(|b| *b = StaticBinding::Unknown)
            .or_insert(binding);
    }

    pub fn lookup(&self, mut scope: usize, name: &str) -> Option<(usize, StaticBinding<'tree>)> {
        loop {
            if let Some(&value) = self.names.get(&(scope, name)) {
                return Some((scope, value));
            }
            scope = *self.parents.get(&scope)?;
        }
    }

    /// Follow initializers in their defining scopes, even when the caller
    /// shadows the original import. Bound the work on cyclic or long chains.
    pub fn value(&self, mut scope: usize, mut node: Node<'tree>) -> Option<(usize, Node<'tree>)> {
        // Keep the normal short lookup independent of other call sites. Let
        // longer aliases share a linear allowance instead of stopping at a
        // fixed depth or repeatedly walking a long chain for every caller.
        let mut short_steps = 12;
        loop {
            if short_steps > 0 {
                short_steps -= 1;
            } else {
                self.alias_steps.set(self.alias_steps.get().checked_sub(1)?);
            }
            match node.kind() {
                "parenthesized_expression"
                | "non_null_expression"
                | "as_expression"
                | "satisfies_expression" => node = node.named_child(0)?,
                "identifier" => {
                    let Some((owner, StaticBinding::Value(value))) =
                        self.lookup(scope, &self.source[node.byte_range()])
                    else {
                        return Some((scope, node));
                    };
                    // A Python function body looks up other module functions
                    // when it runs, even if they were declared further down.
                    if value.end_byte() > node.start_byte()
                        && value.kind() != "function_declaration"
                        && !(value.kind() == "function_definition" && scope != 0)
                    {
                        return None;
                    }
                    scope = owner;
                    node = value;
                }
                _ => return Some((scope, node)),
            }
        }
    }

    pub fn resolve(
        &mut self,
        mut visit: impl FnMut(&Self, &CandidateCall<'tree, Owner>, usize, Node<'tree>),
    ) {
        for (scope, name) in std::mem::take(&mut self.writes) {
            if let Some((owner, _)) = self.lookup(scope, name) {
                self.names.insert((owner, name), StaticBinding::Unknown);
            }
        }
        // Only a call to the parameter inside this very function establishes
        // that passing an argument to the function invokes that argument.
        let mut invoked = HashSet::new();
        let mut pending = VecDeque::new();
        let mut local_calls = Vec::new();
        for site in &self.calls {
            let Some((scope, func)) = site
                .node
                .child_by_field_name("function")
                .or_else(|| site.node.child_by_field_name("constructor"))
                .and_then(|func| self.value(site.scope, func))
            else {
                continue;
            };
            if matches!(
                func.kind(),
                "function_definition"
                    | "function_declaration"
                    | "function_expression"
                    | "arrow_function"
            ) {
                local_calls.push((func.start_byte() + 1, site));
            } else if func.kind() == "identifier"
                && let Some((owner, StaticBinding::Parameter(index))) =
                    self.lookup(scope, &self.source[func.byte_range()])
                && owner == site.function
            {
                if invoked.insert((owner, index)) {
                    pending.push_back(((owner, index), site, 0));
                }
            } else {
                visit(self, site, scope, func);
            }
        }
        if invoked.is_empty() || local_calls.is_empty() {
            return;
        }
        // Index positional arguments once. A spread or keyword makes subsequent
        // positions uncertain. Only follow arguments of a known invocation.
        let mut arguments = HashMap::<_, Vec<_>>::new();
        for (function, site) in local_calls {
            let Some(args) = site.node.child_by_field_name("arguments") else {
                continue;
            };
            for (i, arg) in args
                .named_children(&mut args.walk())
                .filter(|n| !n.is_extra())
                .enumerate()
            {
                if matches!(
                    arg.kind(),
                    "spread_element" | "list_splat" | "dictionary_splat" | "keyword_argument"
                ) {
                    break;
                }
                arguments
                    .entry((function, i))
                    .or_default()
                    .push((site, arg));
            }
        }
        while let Some((key, callee, required)) = pending.pop_front() {
            let Some(sites) = arguments.remove(&key) else {
                continue;
            };
            // A top-level Python call must follow every function definition
            // on this path. Scope IDs are the functions' start offsets plus one.
            let required = if callee.node.kind() == "call" {
                required.max(key.0)
            } else {
                0
            };
            for (site, arg) in sites {
                if site.function == 0 && site.node.start_byte() < required {
                    continue;
                }
                let Some((scope, value)) = self.value(site.scope, arg) else {
                    continue;
                };
                if value.kind() == "identifier"
                    && let Some((owner, StaticBinding::Parameter(index))) =
                        self.lookup(scope, &self.source[value.byte_range()])
                {
                    if owner == site.function && invoked.insert((owner, index)) {
                        pending.push_back(((owner, index), callee, required));
                    }
                } else {
                    visit(self, callee, scope, value);
                }
            }
        }
    }
}
