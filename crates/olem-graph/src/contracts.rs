//! Explicit cross-process contract evidence.
//!
//! This index is deliberately opt-in. It reads one repository walk, screens source text for
//! likely HTTP clients/routes, literal message pairs, SQL use sites, and Python route decorators,
//! then parses only those files. Other protocols can be linked with a small, validated
//! `olem.contracts.json` declaration.

use anyhow::{Context, Result, bail, ensure};
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path};
use std::sync::Arc;
use tree_sitter::Node;

use crate::outline::{SymbolSpan, collect_symbol_spans_with_tree, walk_preorder};
use crate::search::{
    WalkedFileEntry, collect_walk_files_cached, is_sensitive_path, try_load_search_text,
};
use crate::{grammars::parse_tree, semantic_common::semantic_root};

mod inference;
use inference::{
    add_database_contracts, add_message_contracts, collect_db_uses, collect_message_sites,
    collect_table_definitions,
};

const CONFIG_NAME: &str = "olem.contracts.json";

/// Build cross-process evidence from literal JavaScript HTTP requests, Python web routes, and
/// optional declarations in `olem.contracts.json`.
pub fn index_contracts(root: &Path) -> Result<SemanticIndexSnapshot> {
    let root = semantic_root(root)?;
    // The shared workspace walk already excludes symlinks and sensitive files.
    let safe_files = collect_walk_files_cached(&root)?;
    let config = read_contract_config(&root, &safe_files)?;
    let configured_sources: HashSet<&str> = config
        .contracts
        .iter()
        .map(|contract| contract.from.file.as_str())
        .collect();
    let configured_targets: HashSet<&str> = config
        .contracts
        .iter()
        .map(|contract| contract.to.file.as_str())
        .collect();

    let mut sources = Sources::new();
    for file in safe_files.iter() {
        let rel = file.rel_path.as_str();
        let is_configured = configured_sources.contains(rel)
            || configured_targets.contains(rel)
            || inference::mapping_file(&config.protocols, rel);
        if !is_configured
            && !matches!(
                file.grammar,
                GrammarId::TypeScript
                    | GrammarId::Tsx
                    | GrammarId::JavaScript
                    | GrammarId::Python
                    | GrammarId::Json
                    | GrammarId::Sql
            )
        {
            continue;
        }
        let Some(text) = try_load_search_text(&file.abs_path)
            .with_context(|| format!("stage=contract_read path={rel}"))?
        else {
            continue;
        };
        let relevant = is_configured
            || rel == CONFIG_NAME
            || is_http_client_candidate(file.grammar, &text)
            || is_http_server_candidate(file.grammar, &text)
            || is_message_candidate(file.grammar, &text)
            || is_database_candidate(file.grammar, &text)
            || is_python_route_candidate(file.grammar, &text)
            || is_openapi_candidate(file.grammar, &text);
        if !relevant {
            continue;
        }
        sources.insert(rel.to_owned(), text);
    }

    let mut all_calls = Vec::new();
    for file in safe_files.iter() {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !configured_sources.contains(file.rel_path.as_str())
            && !is_http_client_candidate(file.grammar, source)
        {
            continue;
        }
        let Some(tree) = parse_tree(file.grammar, source) else {
            if configured_sources.contains(file.rel_path.as_str()) {
                bail!(
                    "stage=contract_parse path={} reason=unsupported_or_invalid_syntax",
                    file.rel_path
                );
            }
            continue;
        };
        let mut spans = collect_symbol_spans_with_tree(file.grammar, source, &tree);
        spans.sort_by_key(|span| (span.start_byte, std::cmp::Reverse(span.end_byte)));
        let configured = configured_sources.contains(file.rel_path.as_str());
        walk_preorder(tree.root_node(), |node, _| {
            if is_call_node(node, file.grammar) {
                let line = node.start_position().row + 1;
                let request = if matches!(
                    file.grammar,
                    GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript
                ) {
                    parse_http_call(node, source)
                } else {
                    None
                };
                if configured || request.is_some() {
                    all_calls.push(CallSite {
                        file: file.rel_path.clone(),
                        symbol: enclosing_symbol(&spans, node.start_byte(), file.grammar),
                        line,
                        request,
                    });
                }
            }
            true
        });
    }

    let mut routes = collect_python_routes(&safe_files, &sources);
    routes.extend(collect_js_routes(&safe_files, &sources));
    let openapi = collect_openapi_operations(&safe_files, &sources);
    let message_sites = collect_message_sites(&safe_files, &sources, &config.protocols);
    let table_definitions = collect_table_definitions(&safe_files, &sources);
    let db_uses = collect_db_uses(&safe_files, &sources);
    let mut edges = Vec::new();
    add_declared_contracts(
        &config,
        &all_calls,
        &safe_files,
        &sources,
        &openapi,
        &mut edges,
    )?;

    let declared_from: HashSet<(&str, usize, String)> = config
        .contracts
        .iter()
        .map(|decl| {
            (
                decl.from.file.as_str(),
                decl.from.line,
                comparable_symbol(&decl.from.symbol),
            )
        })
        .collect();
    let route_trie = RouteTrie::build(&routes, |r| (&r.method, &r.path));
    let openapi_trie = RouteTrie::build(&openapi, |op| (&op.method, &op.path));

    for call in all_calls {
        let Some(request) = call.request.as_ref() else {
            continue;
        };
        // An explicit mapping at this call site takes precedence and prevents a second,
        // path-only guess from linking the same call to another service.
        if declared_from.contains(&(call.file.as_str(), call.line, comparable_symbol(&call.symbol)))
        {
            continue;
        }
        // An absolute URL carries a client origin. The route decorators indexed here do not
        // declare a host, so only a declaration can connect that request to a local service.
        if request.origin.is_some() {
            continue;
        }
        let matches = route_trie.find(&request.method, &request.path);
        if matches.is_empty() {
            continue;
        }
        let mut operation_ids: Vec<&str> = openapi_trie
            .find(&request.method, &request.path)
            .into_iter()
            .map(|op| op.operation_id.as_str())
            .collect();
        operation_ids.sort_unstable();
        operation_ids.dedup();
        let operation_id = (operation_ids.len() == 1).then(|| operation_ids[0]);
        let detail = contract_http_detail(request, operation_id);
        let source = if matches.len() == 1 {
            EdgeSource::SyntaxInferred
        } else {
            EdgeSource::DynamicCandidate
        };
        for route in matches {
            edges.push(SemanticEdge::new(
                (&call.file, &call.symbol, call.line),
                (&route.file, &route.symbol, route.line),
                EdgeKind::References,
                source,
                &detail,
            ));
        }
    }

    add_message_contracts(&message_sites, &mut edges);
    add_database_contracts(&db_uses, &table_definitions, &mut edges);

    deduplicate_edges(&mut edges);
    Ok(SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: root.to_string_lossy().into_owned(),
        lang: "contracts".into(),
        config_hash: String::new(),
        tree_stamp: String::new(),
        edges,
        exports: Vec::new(),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractConfig {
    #[serde(default)]
    contracts: Vec<ContractDeclaration>,
    #[serde(default)]
    protocols: Vec<inference::ProtocolMapping>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractDeclaration {
    name: String,
    from: ContractCallRef,
    to: ContractDefinitionRef,
    #[serde(default)]
    operation_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractCallRef {
    file: String,
    symbol: String,
    line: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractDefinitionRef {
    file: String,
    symbol: String,
}

#[derive(Clone)]
struct CallSite {
    file: String,
    symbol: String,
    line: usize,
    request: Option<HttpRequest>,
}

#[derive(Clone)]
struct HttpRequest {
    method: String,
    path: String,
    origin: Option<String>,
}

struct Route {
    file: String,
    symbol: String,
    line: usize,
    method: String,
    path: String,
}

struct OpenApiOperation {
    method: String,
    path: String,
    operation_id: String,
}

type Sources = BTreeMap<String, Arc<str>>;

fn read_contract_config(root: &Path, files: &[WalkedFileEntry]) -> Result<ContractConfig> {
    let Some(entry) = files.iter().find(|file| file.rel_path == CONFIG_NAME) else {
        return Ok(ContractConfig::default());
    };
    ensure!(
        !is_sensitive_path(&entry.abs_path),
        "stage=contract_config path is sensitive"
    );
    let canon = fs::canonicalize(&entry.abs_path)
        .with_context(|| format!("stage=contract_config path={CONFIG_NAME}"))?;
    ensure!(
        canon.starts_with(root),
        "stage=contract_config path escapes root"
    );
    let Some(text) = try_load_search_text(&canon)
        .with_context(|| format!("stage=contract_config_read path={CONFIG_NAME}"))?
    else {
        bail!("stage=contract_config_read path={CONFIG_NAME} reason=unreadable_or_oversize");
    };
    let mut config: ContractConfig = serde_json::from_str(&text)
        .with_context(|| format!("stage=contract_config_parse path={CONFIG_NAME}"))?;
    let known: HashSet<_> = files.iter().map(|file| file.rel_path.as_str()).collect();
    for contract in &mut config.contracts {
        ensure!(
            !contract.name.trim().is_empty(),
            "contract name cannot be empty"
        );
        ensure!(
            contract.from.line > 0,
            "contract source line must be one-based"
        );
        contract.from.file = validate_contract_rel_path(&contract.from.file, &known)?;
        contract.to.file = validate_contract_rel_path(&contract.to.file, &known)?;
        ensure!(
            !contract.from.symbol.trim().is_empty(),
            "contract source symbol cannot be empty"
        );
        ensure!(
            !contract.to.symbol.trim().is_empty(),
            "contract target symbol cannot be empty"
        );
        if let Some(id) = &contract.operation_id {
            ensure!(
                !id.trim().is_empty(),
                "contract operation_id cannot be empty"
            );
        }
    }
    inference::validate_mappings(&mut config.protocols, &known)?;
    Ok(config)
}

fn validate_contract_rel_path(path: &str, known: &HashSet<&str>) -> Result<String> {
    let normalized = path.replace('\\', "/");
    let path_obj = Path::new(&normalized);
    ensure!(
        !normalized.trim().is_empty()
            && !path_obj.is_absolute()
            && !olem_proto::is_drive_relative_path(&normalized)
            && !path_obj
                .components()
                .any(|part| matches!(part, Component::ParentDir)),
        "contract path must be a relative path without parent traversal: {path}"
    );
    ensure!(
        !is_sensitive_path(Path::new(&normalized)),
        "contract path is sensitive: {path}"
    );
    ensure!(
        known.contains(normalized.as_str()),
        "contract path is not an indexed workspace file: {path}"
    );
    Ok(normalized)
}

fn is_http_client_candidate(grammar: GrammarId, text: &str) -> bool {
    matches!(
        grammar,
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript
    ) && (text.contains("fetch") || text.contains("axios"))
}

fn is_http_server_candidate(grammar: GrammarId, text: &str) -> bool {
    match grammar {
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => {
            [
                ".get(", ".post(", ".put(", ".patch(", ".delete(", ".route(", ".use(",
            ]
            .iter()
            .any(|needle| text.contains(needle))
                && (text.contains("express") || text.contains("router") || text.contains("app."))
        }
        _ => false,
    }
}

fn is_message_candidate(grammar: GrammarId, text: &str) -> bool {
    matches!(
        grammar,
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript | GrammarId::Python
    ) && [
        ".sendToQueue(",
        ".basic_publish(",
        ".basic_consume(",
        ".createService(",
        ".emit(",
        ".on(",
        ".once(",
        ".publish(",
        ".subscribe(",
        ".consume(",
        ".send(",
        ".dispatch(",
        ".trigger(",
        ".call(",
        ".request(",
        ".handle(",
        ".listen(",
        "EventEmitter",
        "resolvers",
        "graphql",
        "gql`",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn is_database_candidate(grammar: GrammarId, text: &str) -> bool {
    match grammar {
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript | GrammarId::Python => [
            ".query(",
            ".execute(",
            ".executemany(",
            ".exec(",
            ".raw(",
            "SELECT ",
            "INSERT ",
            "UPDATE ",
            "DELETE ",
            "CREATE TABLE",
            "__tablename__",
        ]
        .iter()
        .any(|needle| text.contains(needle)),
        GrammarId::Sql => text
            .split_ascii_whitespace()
            .any(|s| s.eq_ignore_ascii_case("CREATE")),
        _ => false,
    }
}

fn is_python_route_candidate(grammar: GrammarId, text: &str) -> bool {
    grammar == GrammarId::Python
        && text.contains('@')
        && [
            ".get",
            ".post",
            ".put",
            ".delete",
            ".patch",
            ".route",
            ".api_route",
        ]
        .iter()
        .any(|needle| text.contains(needle))
}

fn is_openapi_candidate(grammar: GrammarId, text: &str) -> bool {
    grammar == GrammarId::Json
        && text.contains("paths")
        && (text.contains("operationId") || text.contains("openapi") || text.contains("swagger"))
}

fn is_call_node(node: Node<'_>, grammar: GrammarId) -> bool {
    match grammar {
        GrammarId::Python => node.kind() == "call",
        GrammarId::Java => matches!(
            node.kind(),
            "method_invocation" | "object_creation_expression"
        ),
        GrammarId::Php => matches!(
            node.kind(),
            "function_call_expression" | "member_call_expression" | "scoped_call_expression"
        ),
        GrammarId::Rust
        | GrammarId::TypeScript
        | GrammarId::Tsx
        | GrammarId::JavaScript
        | GrammarId::Go
        | GrammarId::C
        | GrammarId::Cpp => node.kind() == "call_expression",
        _ => false,
    }
}

fn enclosing_symbol(spans: &[SymbolSpan], byte: usize, grammar: GrammarId) -> String {
    let is_fn = |span: &SymbolSpan| {
        matches!(
            span.kind.as_str(),
            "function" | "method" | "function_declaration" | "method_definition" | "lambda"
        )
    };
    debug_assert!(spans.windows(2).all(|w| {
        (w[0].start_byte, std::cmp::Reverse(w[0].end_byte))
            <= (w[1].start_byte, std::cmp::Reverse(w[1].end_byte))
    }));
    let limit = spans.partition_point(|span| span.start_byte <= byte);
    spans[..limit]
        .iter()
        .filter(|span| span.start_byte <= byte && byte < span.end_byte && is_fn(span))
        .min_by_key(|span| span.end_byte.saturating_sub(span.start_byte))
        .map(|span| output_symbol(&span.qualified_name, grammar))
        .unwrap_or_else(|| "<module>".into())
}

fn output_symbol(symbol: &str, grammar: GrammarId) -> String {
    match grammar {
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => symbol.replace("::", "."),
        _ => symbol.to_owned(),
    }
}

fn comparable_symbol(symbol: &str) -> String {
    symbol.replace("::", ".")
}

fn same_symbol(left: &str, right: &str) -> bool {
    comparable_symbol(left) == comparable_symbol(right)
}

fn call_function_name<'a>(node: Node<'a>, source: &'a str) -> Option<(String, Option<String>)> {
    let function = node.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some((source[function.byte_range()].to_owned(), None)),
        "member_expression" => {
            let object = function.child_by_field_name("object")?;
            let property = function.child_by_field_name("property")?;
            if object.kind() != "identifier" {
                return None;
            }
            Some((
                source[object.byte_range()].to_owned(),
                Some(source[property.byte_range()].to_owned()),
            ))
        }
        _ => None,
    }
}

fn call_arguments<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect()
}

fn parse_http_call(node: Node<'_>, source: &str) -> Option<HttpRequest> {
    let (object, member) = call_function_name(node, source)?;
    if object == "fetch" && member.is_none() {
        let args = call_arguments(node);
        let path = static_js_string(*args.first()?, source)?;
        let (path, origin) = normalize_request_target(&path)?;
        let method = option_method(args.get(1).copied(), source)?;
        return Some(HttpRequest {
            method,
            path,
            origin,
        });
    }
    if object != "axios" {
        return None;
    }
    let args = call_arguments(node);
    let method_from_member = member
        .as_deref()
        .and_then(http_method_for_name)
        .map(str::to_owned);
    if member.is_some() && method_from_member.is_none() && member.as_deref() != Some("request") {
        return None;
    }
    let first = *args.first()?;
    let (path, options) = if first.kind() == "object" && method_from_member.is_none() {
        let Property::Value(url) = object_property(first, "url", source) else {
            return None;
        };
        (static_js_string(url, source)?, Some(first))
    } else {
        // For axios.post/put/patch the second argument is data, not config.
        let index = if matches!(
            method_from_member.as_deref(),
            Some("POST" | "PUT" | "PATCH")
        ) {
            2
        } else {
            1
        };
        (static_js_string(first, source)?, args.get(index).copied())
    };
    if let Some(config) = options
        && !matches!(object_property(config, "baseURL", source), Property::Absent)
    {
        return None;
    }
    let method = if let Some(method) = method_from_member {
        method
    } else {
        option_method(options, source)?
    };
    let (path, origin) = normalize_request_target(&path)?;
    Some(HttpRequest {
        method,
        path,
        origin,
    })
}

fn http_method_for_name(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "get" => "GET",
        "post" => "POST",
        "put" => "PUT",
        "patch" => "PATCH",
        "delete" => "DELETE",
        "head" => "HEAD",
        "options" => "OPTIONS",
        _ => return None,
    })
}

fn option_method(node: Option<Node<'_>>, source: &str) -> Option<String> {
    match node.map(|obj| object_property(obj, "method", source)) {
        None | Some(Property::Absent) => Some("GET".into()),
        Some(Property::Unknown) => None,
        Some(Property::Value(value)) => {
            http_method_for_name(&static_js_string(value, source)?).map(str::to_owned)
        }
    }
}

enum Property<'a> {
    Absent,
    Unknown,
    Value(Node<'a>),
}

fn object_property<'a>(node: Node<'a>, wanted: &str, source: &str) -> Property<'a> {
    if node.kind() != "object" {
        return Property::Unknown;
    }
    // Later properties override earlier ones, including spreads.
    let mut result = Property::Absent;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "comment" => (),
            "shorthand_property_identifier" => {
                if &source[child.byte_range()] == wanted {
                    result = Property::Unknown;
                }
            }
            "pair" => {
                let Some(key) = child.child_by_field_name("key") else {
                    return Property::Unknown;
                };
                if key.kind() == "computed_property_name" {
                    result = Property::Unknown;
                } else if &source[key.byte_range()] == wanted
                    || static_js_string(key, source).as_deref() == Some(wanted)
                {
                    result = child
                        .child_by_field_name("value")
                        .map_or(Property::Unknown, Property::Value);
                }
            }
            _ => result = Property::Unknown,
        }
    }
    result
}

fn static_js_string(node: Node<'_>, source: &str) -> Option<String> {
    let raw = source.get(node.byte_range())?;
    match node.kind() {
        "string" => decode_js_quoted(raw),
        "template_string" => Some(raw.strip_prefix('`')?.strip_suffix('`')?.to_owned()),
        _ => None,
    }
}

fn decode_js_quoted(raw: &str) -> Option<String> {
    let quote = raw.chars().next()?;
    if !matches!(quote, '\'' | '"') || raw.chars().last()? != quote {
        return None;
    }
    let body = &raw[quote.len_utf8()..raw.len() - quote.len_utf8()];
    if !body.contains('\\') {
        return Some(body.to_owned());
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            _ => return None,
        }
    }
    Some(out)
}

fn normalize_request_target(raw: &str) -> Option<(String, Option<String>)> {
    let mut value = raw.trim();
    let origin = if let Some(rest) = value.strip_prefix("//") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        Some(format!("//{}", rest[..authority_end].to_ascii_lowercase()))
    } else {
        value.split_once("://").map(|(scheme, rest)| {
            let authority_end = rest.find('/').unwrap_or(rest.len());
            format!(
                "{}://{}",
                scheme.to_ascii_lowercase(),
                rest[..authority_end].to_ascii_lowercase()
            )
        })
    };
    if let Some(rest) = value.strip_prefix("//") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        value = if authority_end == rest.len() {
            "/"
        } else {
            &rest[authority_end..]
        };
    } else if let Some((_, rest)) = value.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        value = if authority_end == rest.len() {
            "/"
        } else {
            &rest[authority_end..]
        };
    }
    let end = value.find(['?', '#']).unwrap_or(value.len());
    let mut path = value[..end].to_owned();
    if !path.starts_with('/') {
        return None;
    }
    while path.contains("${") {
        let start = path.find("${")?;
        let end = path[start + 2..].find('}')? + start + 2;
        let segment_start = start == 0 || path.as_bytes().get(start - 1) == Some(&b'/');
        let segment_end = end + 1 == path.len() || path.as_bytes().get(end + 1) == Some(&b'/');
        if !segment_start || !segment_end {
            return None;
        }
        path.replace_range(start..=end, "{}");
    }
    normalize_route_path(&path).map(|path| (path, origin))
}

fn normalize_route_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.contains(['?', '#']) {
        return None;
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('/').filter(|part| !part.is_empty()) {
        if segment.starts_with('{') && segment.ends_with('}')
            || segment.starts_with('<') && segment.ends_with('>')
            || segment.starts_with(':')
        {
            segments.push("{}".to_owned());
        } else {
            segments.push(segment.to_owned());
        }
    }
    Some(if segments.is_empty() {
        "/".into()
    } else {
        format!("/{}", segments.join("/"))
    })
}

fn paths_match(route: &str, request: &str) -> bool {
    let mut segments = request.split('/');
    route.split('/').all(|part| {
        segments
            .next()
            .is_some_and(|s| part == s || (part == "{}" && !s.is_empty()))
    }) && segments.next().is_none()
}

fn collect_python_routes(files: &[WalkedFileEntry], sources: &Sources) -> Vec<Route> {
    let mut routes = Vec::new();
    for file in files
        .iter()
        .filter(|file| file.grammar == GrammarId::Python)
    {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !is_python_route_candidate(file.grammar, source) {
            continue;
        }
        let Some(tree) = parse_tree(GrammarId::Python, source) else {
            continue;
        };
        let prefixes = collect_python_router_prefixes(tree.root_node(), source);
        walk_python_routes(
            tree.root_node(),
            source,
            &file.rel_path,
            None,
            &prefixes,
            &mut routes,
        );
    }
    routes
}

fn collect_js_routes(files: &[WalkedFileEntry], sources: &Sources) -> Vec<Route> {
    let mut routes = Vec::new();
    for file in files.iter().filter(|file| {
        matches!(
            file.grammar,
            GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript
        )
    }) {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !is_http_server_candidate(file.grammar, source) {
            continue;
        }
        let Some(tree) = parse_tree(file.grammar, source) else {
            continue;
        };
        let prefixes = collect_js_router_prefixes(tree.root_node(), source);
        let spans = collect_symbol_spans_with_tree(file.grammar, source, &tree);
        walk_preorder(tree.root_node(), |node, _| {
            if node.kind() != "call_expression" {
                return true;
            }
            let Some((object, member)) = call_function_name(node, source) else {
                return true;
            };
            if !prefixes.contains_key(&object) {
                return true;
            }
            let Some(method) = member.as_deref().and_then(http_method_for_name) else {
                return true;
            };
            let args = call_arguments(node);
            let Some(raw_path) = args.first().and_then(|arg| static_js_string(*arg, source)) else {
                return true;
            };
            let Some(path) = normalize_route_path(&raw_path) else {
                return true;
            };
            let path = join_route_prefixes(prefixes.get(&object), &path);
            let Some((symbol, line)) = args
                .get(1..)
                .and_then(|a| a.last())
                .and_then(|arg| inference::handler(*arg, source, &spans, file.grammar))
            else {
                return true;
            };
            routes.push(Route {
                file: file.rel_path.clone(),
                symbol,
                line,
                method: method.to_owned(),
                path,
            });
            true
        });
    }
    routes
}

fn collect_js_router_prefixes(root: Node<'_>, source: &str) -> HashMap<String, String> {
    let mut prefixes = HashMap::new();
    walk_preorder(root, |node, _| {
        if node.kind() == "variable_declarator"
            && let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            && value.kind() == "call_expression"
            && let Some(factory) = value.child_by_field_name("function")
            && matches!(
                &source[factory.byte_range()],
                "express" | "express.Router" | "Router" | "fastify"
            )
        {
            prefixes
                .entry(source[name.byte_range()].to_owned())
                .or_default();
        }
        if node.kind() != "call_expression" {
            return true;
        }
        let Some((object, member)) = call_function_name(node, source) else {
            return true;
        };
        if member.as_deref() != Some("use") || !prefixes.contains_key(&object) {
            return true;
        }
        let args = call_arguments(node);
        let Some(raw_prefix) = args.first().and_then(|arg| static_js_string(*arg, source)) else {
            return true;
        };
        let Some(prefix) = normalize_route_path(&raw_prefix) else {
            return true;
        };
        let Some(router) = args.get(1).and_then(|arg| {
            (arg.kind() == "identifier").then(|| source[arg.byte_range()].to_owned())
        }) else {
            return true;
        };
        prefixes.insert(router, prefix);
        true
    });
    prefixes
}

fn join_route_prefixes(prefix: Option<&String>, path: &str) -> String {
    let Some(prefix) = prefix.filter(|prefix| !prefix.is_empty()) else {
        return path.to_owned();
    };
    if prefix == "/" {
        return path.to_owned();
    }
    if path == "/" {
        return prefix.to_owned();
    }
    format!("{}{}", prefix.trim_end_matches('/'), path)
}

fn walk_python_routes(
    node: Node<'_>,
    source: &str,
    file: &str,
    class: Option<&str>,
    prefixes: &HashMap<String, String>,
    out: &mut Vec<Route>,
) {
    if node.kind() == "class_definition" {
        let name = node
            .child_by_field_name("name")
            .map(|n| source[n.byte_range()].trim());
        if let Some(body) = node.child_by_field_name("body") {
            walk_python_routes(body, source, file, name, prefixes, out);
        }
        return;
    }
    if node.kind() == "decorated_definition" {
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        let definition = children
            .iter()
            .copied()
            .find(|child| child.kind() == "function_definition");
        let decorators: Vec<_> = children
            .iter()
            .copied()
            .filter(|child| child.kind() == "decorator")
            .collect();
        if let Some(definition) = definition {
            let symbol = definition
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim());
            if let Some(symbol) = symbol {
                for decorator in decorators {
                    for (method, path, owner) in parse_python_route_decorator(decorator, source) {
                        out.push(Route {
                            file: file.to_owned(),
                            symbol: class.map_or_else(
                                || symbol.to_owned(),
                                |owner| format!("{owner}::{symbol}"),
                            ),
                            line: definition.start_position().row + 1,
                            method,
                            path: join_route_prefixes(prefixes.get(&owner), &path),
                        });
                    }
                }
            }
            if let Some(body) = definition.child_by_field_name("body") {
                walk_python_routes(body, source, file, class, prefixes, out);
            }
        }
        return;
    }
    let mut cursor = node.walk();
    let children: Vec<_> = node.named_children(&mut cursor).collect();
    for child in children {
        walk_python_routes(child, source, file, class, prefixes, out);
    }
}

fn parse_python_route_decorator(node: Node<'_>, source: &str) -> Vec<(String, String, String)> {
    let Some(call) = node.named_child(0) else {
        return Vec::new();
    };
    if call.kind() != "call" {
        return Vec::new();
    }
    let Some(function) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    if function.kind() != "attribute" {
        return Vec::new();
    }
    let Some(attr) = function.child_by_field_name("attribute") else {
        return Vec::new();
    };
    let owner = function
        .child_by_field_name("object")
        .map(|object| source[object.byte_range()].trim().to_owned())
        .unwrap_or_default();
    let route_kind = source[attr.byte_range()].trim();
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args_node.walk();
    let args: Vec<_> = args_node.named_children(&mut cursor).collect();
    let Some(path_node) = args
        .iter()
        .copied()
        .find(|arg| arg.kind() != "comment")
        .and_then(|arg| {
            if arg.kind() == "keyword_argument"
                && matches!(
                    arg.child_by_field_name("name")
                        .map(|n| &source[n.byte_range()]),
                    Some("path" | "rule")
                )
            {
                arg.child_by_field_name("value")
            } else {
                Some(arg)
            }
        })
        .filter(|arg| arg.kind() == "string")
    else {
        return Vec::new();
    };
    let Some(raw_path) = decode_python_string(source[path_node.byte_range()].trim()) else {
        return Vec::new();
    };
    let Some(path) = normalize_route_path(&raw_path) else {
        return Vec::new();
    };
    let methods = match route_kind {
        "get" => vec!["GET".to_owned()],
        "post" => vec!["POST".to_owned()],
        "put" => vec!["PUT".to_owned()],
        "patch" => vec!["PATCH".to_owned()],
        "delete" => vec!["DELETE".to_owned()],
        "head" => vec!["HEAD".to_owned()],
        "options" => vec!["OPTIONS".to_owned()],
        "route" | "api_route" => python_route_methods(&args, source),
        _ => return Vec::new(),
    };
    methods
        .into_iter()
        .map(|method| (method, path.clone(), owner.clone()))
        .collect()
}

fn collect_python_router_prefixes(root: Node<'_>, source: &str) -> HashMap<String, String> {
    let mut prefixes = HashMap::new();
    walk_preorder(root, |node, _| {
        if node.kind() != "call" {
            return true;
        }
        let Some(function) = node.child_by_field_name("function") else {
            return true;
        };
        let function_name = if function.kind() == "identifier" {
            source[function.byte_range()].trim()
        } else {
            ""
        };
        let args = call_arguments(node);
        if matches!(function_name, "Blueprint" | "APIRouter") {
            let Some(prefix) = python_keyword_string(&args, source, ["url_prefix", "prefix"])
            else {
                return true;
            };
            let Some(alias) = python_assigned_name(node, source) else {
                return true;
            };
            if let Some(prefix) = normalize_route_path(&prefix) {
                prefixes.insert(alias, prefix);
            }
            return true;
        }
        if function.kind() != "attribute" {
            return true;
        }
        let Some(attr) = function.child_by_field_name("attribute") else {
            return true;
        };
        let method = source[attr.byte_range()].trim();
        if !matches!(method, "include_router" | "register_blueprint") {
            return true;
        }
        let Some(alias) = args.first().and_then(|arg| {
            (arg.kind() == "identifier").then(|| source[arg.byte_range()].trim().to_owned())
        }) else {
            return true;
        };
        let Some(prefix) = python_keyword_string(&args, source, ["url_prefix", "prefix"]) else {
            return true;
        };
        let Some(prefix) = normalize_route_path(&prefix) else {
            return true;
        };
        let joined = if method == "include_router"
            && let Some(inner) = prefixes.get(&alias)
        {
            join_route_prefixes(Some(&prefix), inner)
        } else {
            prefix
        };
        prefixes.insert(alias, joined);
        true
    });
    prefixes
}

fn python_assigned_name(node: Node<'_>, source: &str) -> Option<String> {
    let parent = node.parent()?;
    if parent.kind() != "assignment" {
        return None;
    }
    let left = parent.child_by_field_name("left")?;
    (left.kind() == "identifier").then(|| source[left.byte_range()].trim().to_owned())
}

fn python_keyword_string<const N: usize>(
    args: &[Node<'_>],
    source: &str,
    names: [&str; N],
) -> Option<String> {
    args.iter().find_map(|arg| {
        if arg.kind() != "keyword_argument" {
            return None;
        }
        let name = arg.child_by_field_name("name")?;
        if !names.contains(&&source[name.byte_range()]) {
            return None;
        }
        let value = arg.child_by_field_name("value")?;
        decode_python_string(source[value.byte_range()].trim())
    })
}

fn python_route_methods(args: &[Node<'_>], source: &str) -> Vec<String> {
    let explicit = args.iter().copied().find_map(|arg| {
        if arg.kind() != "keyword_argument" {
            return None;
        }
        let name = arg.child_by_field_name("name")?;
        (&source[name.byte_range()] == "methods").then(|| arg.child_by_field_name("value"))?
    });
    let Some(value) = explicit else {
        return vec!["GET".into()];
    };
    let mut methods = Vec::new();
    let mut cursor = value.walk();
    for child in value.named_children(&mut cursor) {
        if child.kind() != "string" {
            continue;
        }
        if let Some(method) = decode_python_string(source[child.byte_range()].trim()) {
            let method = method.to_ascii_uppercase();
            if matches!(
                method.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                methods.push(method);
            }
        }
    }
    methods.sort();
    methods.dedup();
    methods
}

fn decode_python_string(raw: &str) -> Option<String> {
    let without_prefix = raw.trim_start_matches(['r', 'R', 'u', 'U']);
    decode_js_quoted(without_prefix)
}

fn collect_openapi_operations(
    files: &[WalkedFileEntry],
    sources: &Sources,
) -> Vec<OpenApiOperation> {
    let mut operations = Vec::new();
    for file in files.iter().filter(|file| file.grammar == GrammarId::Json) {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !is_openapi_candidate(file.grammar, source) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(source) else {
            continue;
        };
        let Some(paths) = value.get("paths").and_then(Value::as_object) else {
            continue;
        };
        for (path, item) in paths {
            let Some(path) = normalize_route_path(path) else {
                continue;
            };
            let Some(item) = item.as_object() else {
                continue;
            };
            for (method, operation) in item {
                let method = method.to_ascii_uppercase();
                if !matches!(
                    method.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                ) {
                    continue;
                }
                let Some(operation_id) = operation.get("operationId").and_then(Value::as_str)
                else {
                    continue;
                };
                operations.push(OpenApiOperation {
                    method,
                    path: path.clone(),
                    operation_id: operation_id.to_owned(),
                });
            }
        }
    }
    operations
}

struct RouteTrieNode<'a, T> {
    literals: HashMap<&'a str, usize>,
    wildcard: Option<usize>,
    values: Vec<&'a T>,
}

impl<T> Default for RouteTrieNode<'_, T> {
    fn default() -> Self {
        Self {
            literals: HashMap::new(),
            wildcard: None,
            values: Vec::new(),
        }
    }
}

struct RouteTrie<'a, T> {
    roots: HashMap<(&'a str, usize), usize>,
    nodes: Vec<RouteTrieNode<'a, T>>,
}

impl<'a, T> RouteTrie<'a, T> {
    fn build(items: &'a [T], key: impl Fn(&'a T) -> (&'a str, &'a str)) -> Self {
        let mut trie = Self {
            roots: HashMap::new(),
            nodes: Vec::new(),
        };
        for item in items {
            let (method, path) = key(item);
            let segs: Vec<&str> = path.split('/').collect();
            let root = *trie.roots.entry((method, segs.len())).or_insert_with(|| {
                let id = trie.nodes.len();
                trie.nodes.push(RouteTrieNode::default());
                id
            });
            let mut cur = root;
            for seg in segs {
                if seg == "{}" {
                    let nxt = trie.nodes[cur].wildcard.unwrap_or_else(|| {
                        let id = trie.nodes.len();
                        trie.nodes.push(RouteTrieNode::default());
                        trie.nodes[cur].wildcard = Some(id);
                        id
                    });
                    cur = nxt;
                } else {
                    let nxt = trie.nodes[cur].literals.get(seg).copied().unwrap_or_else(|| {
                        let id = trie.nodes.len();
                        trie.nodes.push(RouteTrieNode::default());
                        trie.nodes[cur].literals.insert(seg, id);
                        id
                    });
                    cur = nxt;
                }
            }
            trie.nodes[cur].values.push(item);
        }
        trie
    }

    fn find(&self, method: &str, path: &str) -> Vec<&'a T> {
        let segs: Vec<&str> = path.split('/').collect();
        let Some(&root) = self.roots.get(&(method, segs.len())) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        self.visit(root, &segs, 0, &mut out);
        out
    }

    fn visit(&self, node_id: usize, segs: &[&str], idx: usize, out: &mut Vec<&'a T>) {
        let node = &self.nodes[node_id];
        if idx == segs.len() {
            out.extend_from_slice(&node.values);
            return;
        }
        let seg = segs[idx];
        if let Some(&child) = node.literals.get(seg) {
            self.visit(child, segs, idx + 1, out);
        }
        if !seg.is_empty()
            && let Some(child) = node.wildcard
        {
            self.visit(child, segs, idx + 1, out);
        }
    }
}

fn contract_http_detail(request: &HttpRequest, operation_id: Option<&str>) -> String {
    match operation_id {
        Some(operation_id) => format!(
            "contract:http:{} {};operationId={operation_id}",
            request.method, request.path
        ),
        None => format!("contract:http:{} {}", request.method, request.path),
    }
}

fn add_declared_contracts(
    config: &ContractConfig,
    calls: &[CallSite],
    files: &[WalkedFileEntry],
    sources: &Sources,
    openapi: &[OpenApiOperation],
    edges: &mut Vec<SemanticEdge>,
) -> Result<()> {
    if config.contracts.is_empty() {
        return Ok(());
    }
    let file_by_path: HashMap<_, _> = files
        .iter()
        .map(|file| (file.rel_path.as_str(), file))
        .collect();
    let mut calls_by_loc: HashMap<(&str, usize), Vec<&CallSite>> = HashMap::new();
    for call in calls {
        calls_by_loc
            .entry((call.file.as_str(), call.line))
            .or_default()
            .push(call);
    }
    let mut openapi_by_id: HashMap<&str, Vec<&OpenApiOperation>> = HashMap::new();
    for op in openapi {
        openapi_by_id
            .entry(op.operation_id.as_str())
            .or_default()
            .push(op);
    }
    let mut spans_by_file: HashMap<&str, Vec<SymbolSpan>> = HashMap::new();
    let mut target_files: Vec<&str> = config
        .contracts
        .iter()
        .map(|d| d.to.file.as_str())
        .collect();
    target_files.sort_unstable();
    target_files.dedup();
    for target_path in target_files {
        if let (Some(target_file), Some(target_source)) =
            (file_by_path.get(target_path), sources.get(target_path))
        {
            spans_by_file.insert(
                target_path,
                crate::outline::collect_symbol_spans(target_file.grammar, target_source),
            );
        }
    }
    for declaration in &config.contracts {
        let call = calls_by_loc
            .get(&(declaration.from.file.as_str(), declaration.from.line))
            .and_then(|bucket| {
                bucket
                    .iter()
                    .copied()
                    .find(|call| same_symbol(&call.symbol, &declaration.from.symbol))
            })
            .with_context(|| {
                format!(
                    "contract {} source is not a call site at {}:{} in {}",
                    declaration.name,
                    declaration.from.symbol,
                    declaration.from.line,
                    declaration.from.file
                )
            })?;
        let target_file = file_by_path
            .get(declaration.to.file.as_str())
            .context("contract target file disappeared from safe workspace walk")?;
        let spans = spans_by_file
            .get(declaration.to.file.as_str())
            .with_context(|| format!("contract target was not read: {}", declaration.to.file))?;
        let targets: Vec<_> = strict_symbol_spans(spans, &declaration.to.symbol)
            .into_iter()
            .collect();
        ensure!(
            !targets.is_empty(),
            "contract {} target definition not found: {}#{}",
            declaration.name,
            declaration.to.file,
            declaration.to.symbol
        );
        let detail = if let Some(request) = &call.request {
            if let Some(operation_id) = declaration.operation_id.as_deref() {
                ensure!(
                    openapi_by_id.get(operation_id).is_some_and(|ops| {
                        ops.iter().any(|operation| {
                            operation.method == request.method
                                && paths_match(&operation.path, &request.path)
                        })
                    }),
                    "contract {} operation_id is not present for {} {} in an OpenAPI JSON file",
                    declaration.name,
                    request.method,
                    request.path
                );
                format!(
                    "contract:http:{} {};name={};operationId={operation_id}",
                    request.method, request.path, declaration.name
                )
            } else {
                format!(
                    "contract:http:{} {};name={}",
                    request.method, request.path, declaration.name
                )
            }
        } else {
            if let Some(operation_id) = declaration.operation_id.as_deref() {
                ensure!(
                    openapi_by_id.contains_key(operation_id),
                    "contract {} operation_id was not found in an OpenAPI JSON file",
                    declaration.name
                );
            }
            format!("contract:{}", declaration.name)
        };
        let source_kind = if targets.len() == 1 {
            EdgeSource::SyntaxInferred
        } else {
            EdgeSource::DynamicCandidate
        };
        for target in targets {
            let target_symbol = output_symbol(&target.qualified_name, target_file.grammar);
            edges.push(SemanticEdge::new(
                (&call.file, &call.symbol, call.line),
                (&declaration.to.file, target_symbol, target.start_line),
                EdgeKind::References,
                source_kind,
                &detail,
            ));
        }
    }
    Ok(())
}

fn strict_symbol_spans<'a>(spans: &'a [SymbolSpan], requested: &str) -> Vec<&'a SymbolSpan> {
    let normalized = comparable_symbol(requested);
    let qualified: Vec<_> = spans
        .iter()
        .filter(|span| comparable_symbol(&span.qualified_name) == normalized)
        .collect();
    if !qualified.is_empty() || requested.contains(['.', ':']) {
        return qualified;
    }
    spans.iter().filter(|span| span.name == requested).collect()
}

fn deduplicate_edges(edges: &mut Vec<SemanticEdge>) {
    edges.sort_by(|a, b| {
        (
            &a.from_file,
            &a.from_symbol,
            a.from_line,
            &a.to_file,
            &a.to_symbol,
            a.to_line,
            a.source.as_str(),
            &a.detail,
        )
            .cmp(&(
                &b.from_file,
                &b.from_symbol,
                b.from_line,
                &b.to_file,
                &b.to_symbol,
                b.to_line,
                b.source.as_str(),
                &b.detail,
            ))
    });
    edges.dedup_by(|a, b| {
        a.from_file == b.from_file
            && a.from_symbol == b.from_symbol
            && a.from_line == b.from_line
            && a.to_file == b.to_file
            && a.to_symbol == b.to_symbol
            && a.to_line == b.to_line
            && a.kind == b.kind
            && a.source == b.source
            && a.detail == b.detail
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn express_and_fastapi_mounts_use_the_handler_and_ignore_other_clients() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "client.ts",
            r#"export function send() { fetch('/api/users/5'); fetch('/v2/orders/7'); axios.get('/other'); }"#,
        );
        write(
            dir.path(),
            "server.ts",
            r#"import express from 'express';
const app = express();
const router = express.Router();
app.use('/api',router);
function getUser() {}
router.get('/users/:id', auth, getUser);
cache.get('/other', getUser);
axios.get('/other');"#,
        );
        write(
            dir.path(),
            "server.py",
            "router = APIRouter(prefix='/orders')\napp.include_router(router, prefix='/v2')\n@router.get('/{id}')\ndef get_order(id): pass\n",
        );
        let s = index_contracts(dir.path()).unwrap();
        assert_eq!(s.edges.len(), 2, "{:?}", s.edges);
        assert!(
            s.edges
                .iter()
                .any(|e| e.to_symbol == "getUser" && e.to_line == 5)
        );
        assert!(s.edges.iter().any(|e| e.to_symbol == "get_order"));
    }

    #[test]
    fn protocols_require_matching_keys_and_real_handlers() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "send.ts",
            r#"import amqp from 'amqplib';
import {request} from 'graphql-request';
import { ServiceBroker } from 'moleculer';
import { EventEmitter } from 'node:events';
const events = new EventEmitter();
function handleEvent() {}
events.on('changed',handleEvent);
export function post(name:string) {
    events.emit('changed');
    channel.sendToQueue('orders', payload);
    channel.sendToQueue(name, payload);
    broker.call('catalog.list');
    request('/graphql','query Orders { orders { id } }');
    request('https://outside.test','query Orders { orders { id } }');
    bus.push('invoice');
}"#,
        );
        write(
            dir.path(),
            "receive.ts",
            r#"import amqp from 'amqplib';
import { ApolloServer } from '@apollo/server';
import { ServiceBroker } from 'moleculer';
function deliver() {}
function list() {}
function loadOrders() {}
channel.consume('orders', deliver);
channel.consume('ignored', missing);
broker.createService({name:'catalog',actions:{list:list}});
const resolvers = {Query: {orders:loadOrders}};"#,
        );
        write(
            dir.path(),
            "receive.py",
            "def issue(): pass\npipe.listen('invoice', issue)\n",
        );
        write(
            dir.path(),
            CONFIG_NAME,
            r#"{"protocols":[{"protocol":"custom:bus","producer":{"file":"send.ts","receiver":"bus","method":"push","key_argument":0},"consumer":{"file":"receive.py","receiver":"pipe","method":"listen","key_argument":0,"handler_argument":1}}]}"#,
        );
        let snap = index_contracts(dir.path()).unwrap();
        let names: BTreeMap<_, _> = snap
            .edges
            .iter()
            .map(|e| (e.to_symbol.as_str(), e.detail.as_str()))
            .collect();
        assert_eq!(snap.edges.len(), 5, "{:?}", snap.edges);
        assert_eq!(names["deliver"], "contract:queue:amqp:orders");
        assert_eq!(
            names["handleEvent"],
            "contract:event:send.ts:events:changed"
        );
        assert_eq!(names["list"], "contract:rpc:moleculer:catalog.list");
        assert_eq!(names["loadOrders"], "contract:graphql:query.orders");
        assert_eq!(names["issue"], "contract:custom:bus:invoice");
        assert!(
            snap.edges
                .iter()
                .all(|e| e.from_symbol == "post" && e.source == EdgeSource::DynamicCandidate)
        );
    }

    #[test]
    fn sql_literals_match_ddl_and_models_without_linking_dynamic_sql() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "schema.sql", "CREATE TABLE orders (id int);\n");
        write(
            dir.path(),
            "app.py",
            "class User(Base):\n    __tablename__ = 'users'\n\ndef find():\n    db.execute('SELECT id FROM orders JOIN users ON orders.id = users.id')\n    db.execute(f'SELECT id FROM {table}')\n",
        );
        write(
            dir.path(),
            "data.ts",
            "export function save() { db.query('UPDATE orders SET status = ?'); }",
        );
        let s = index_contracts(dir.path()).unwrap();
        assert_eq!(s.edges.len(), 3, "{:?}", s.edges);
        assert!(s.edges.iter().any(|e|e.to_file=="schema.sql" && e.detail=="contract:database:UPDATE orders"));
        assert!(
            s.edges
                .iter()
                .any(|e| e.to_symbol == "User" && e.detail == "contract:database:SELECT users")
        );
    }

    #[test]
    fn compact_source_keeps_the_correct_caller_on_shared_lines() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "client.ts",
            "function skip() {} function submit() { return fetch('/items'); }",
        );
        write(
            dir.path(),
            "api.py",
            "@app.get('/items')\ndef list_items():\n    return []\n",
        );
        let index = index_contracts(dir.path()).unwrap();
        assert_eq!(index.edges.len(), 1);
        assert_eq!(index.edges[0].from_symbol, "submit");
    }

    #[test]
    fn literal_fetch_and_axios_calls_match_python_http_method_and_template() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "web/client.ts",
            "export class UserClient {\n  async update(id: string) {\n    return fetch(`/users/${id}`, { method: 'POST' });\n  }\n  async read(id: string) {\n    return axios.get(`/users/${id}`);\n  }\n}\nasync function health() { return fetch('/health'); }\n",
        );
        write(
            root,
            "api/users.py",
            "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/users/{user_id}')\nasync def update_user(user_id: str):\n    return {}\n@app.get('/users/{user_id}')\nasync def get_user(user_id: str):\n    return {}\nclass HealthRoutes:\n    @app.get('/health')\n    def health_check():\n        return {}\n",
        );
        let index = index_contracts(root).unwrap();
        let edges: Vec<_> = index.edges.iter().collect();
        assert_eq!(edges.len(), 3);
        assert!(edges.iter().any(|edge| {
            edge.from_symbol == "UserClient.update"
                && edge.from_line == 3
                && edge.to_symbol == "update_user"
                && edge.detail == "contract:http:POST /users/{}"
        }));
        assert!(edges.iter().any(|edge| {
            edge.from_symbol == "UserClient.read"
                && edge.from_line == 6
                && edge.to_symbol == "get_user"
                && edge.detail == "contract:http:GET /users/{}"
        }));
        assert!(edges.iter().any(|edge| {
            edge.from_symbol == "health"
                && edge.to_symbol == "HealthRoutes::health_check"
                && edge.detail == "contract:http:GET /health"
        }));
        assert!(edges.iter().all(|edge| {
            edge.kind == EdgeKind::References && edge.source == EdgeSource::SyntaxInferred
        }));
    }

    #[test]
    fn comments_unrelated_calls_and_method_or_path_mismatches_do_not_link() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "web/client.js",
            "function unrelated() { console.log('fetch /wrong'); }\nfunction wrongMethod() { fetch('/items', { method: 'DELETE' }); }\nfunction dynamicMethod(method) { fetch('/items', { method }); }\nfunction wrongPath() { fetch('/other'); }\nfunction dynamicPath(id) { fetch(`/literal/${id}`); }\nfunction remote() { fetch('https://external.example/items'); }\nfunction protocolRelative() { fetch('//external.example/items'); }\nfunction unknownAxiosMethod() { axios.special('/items'); }\n// fetch('/items')\n",
        );
        write(
            root,
            "server/routes.py",
            "@app.get('/items')\ndef list_items():\n    pass\n@app.get('/literal/fixed')\ndef fixed_route():\n    pass\n",
        );
        let index = index_contracts(root).unwrap();
        assert!(
            index.edges.is_empty(),
            "unexpected contract edges: {:?}",
            index.edges
        );
    }

    #[test]
    fn only_known_local_requests_can_match_decorators() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "client.ts",
            r#"
            function dynamic(opt) {fetch('/items',opt)}
            function spread(cfg) {fetch('/items',{method:'GET',...cfg})}
            function overridden() {fetch('/items',{method:'GET',method:'POST'})}
            function computed(key) {fetch('/items',{[key]: 'POST'})}
            function remote() {axios.get('/items',{baseURL:'https://remote.example'})}
            function request() {axios.request({method:'GET',url:'/items',baseURL:'https://remote.example'})}
            function external(data) {axios.post('/save',data,{baseURL:'https://remote.example'})}
            function known(cfg) {fetch('/items',{...cfg,method:'GET'})}
            function body(data) {axios.post('/save',data)}
            function comments() {fetch('/items', /* use GET */ {headers:{}})}
            function runtimePrefix() {fetch('/prefix/path')}
        "#,
        );
        write(
            dir.path(),
            "api.py",
            r#"
@app.get(path="/items")
def items(): pass
@app.route(rule="/save",methods=["POST"])
def save(): pass
@app.get(f"/{prefix}/path")
def unknown(): pass
        "#,
        );
        let snap = index_contracts(dir.path()).unwrap();
        let mut callers = snap
            .edges
            .iter()
            .map(|edge| edge.from_symbol.as_str())
            .collect::<Vec<_>>();
        callers.sort();
        assert_eq!(callers, ["body", "comments", "known"]);
    }

    #[test]
    fn duplicate_routes_are_reported_as_dynamic_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "client.ts",
            "async function load() { return fetch('/health'); }\n",
        );
        write(
            root,
            "users/routes.py",
            "@app.get('/health')\ndef health(): pass\n",
        );
        write(
            root,
            "admin/routes.py",
            "@app.get('/health')\ndef health(): pass\n",
        );
        let index = index_contracts(root).unwrap();
        assert_eq!(index.edges.len(), 2);
        assert!(
            index
                .edges
                .iter()
                .all(|edge| edge.source == EdgeSource::DynamicCandidate)
        );
    }

    #[test]
    fn openapi_operation_id_is_attached_to_matching_http_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "client.ts",
            "async function list() { return fetch('/items'); }\n",
        );
        write(
            root,
            "routes.py",
            "@app.get('/items')\ndef list_items(): pass\n",
        );
        write(
            root,
            "openapi.json",
            r#"{"openapi":"3.0.0","paths":{"/items":{"get":{"operationId":"listItems"}}}}"#,
        );
        let index = index_contracts(root).unwrap();
        assert_eq!(index.edges.len(), 1);
        assert_eq!(
            index.edges[0].detail,
            "contract:http:GET /items;operationId=listItems"
        );
    }

    #[test]
    fn declared_non_http_contracts_require_a_real_call_site_and_definition() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "producer.ts",
            "export async function publish() {\n  await bus.emit('user.created');\n}\n",
        );
        write(
            root,
            "consumer.py",
            "def consume_created(event):\n    pass\n",
        );
        write(
            root,
            CONFIG_NAME,
            r#"{"contracts":[{"name":"queue:user.created","from":{"file":"producer.ts","symbol":"publish","line":2},"to":{"file":"consumer.py","symbol":"consume_created"}}]}"#,
        );
        let index = index_contracts(root).unwrap();
        assert_eq!(index.edges.len(), 1);
        assert_eq!(index.edges[0].detail, "contract:queue:user.created");
        assert_eq!(index.edges[0].from_symbol, "publish");
        assert_eq!(index.edges[0].to_symbol, "consume_created");
    }

    #[test]
    fn declared_paths_cannot_escape_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "producer.ts",
            "function publish() { bus.emit('x'); }\n",
        );
        write(dir.path(), "consumer.py", "def consume(): pass\n");
        write(
            dir.path(),
            CONFIG_NAME,
            r#"{"contracts":[{"name":"rpc:x","from":{"file":"producer.ts","symbol":"publish","line":1},"to":{"file":"../outside.py","symbol":"consume"}}]}"#,
        );
        assert!(index_contracts(dir.path()).is_err());
    }

    #[test]
    fn route_trie_matches_literal_and_param_segments_identically_to_paths_match() {
        let routes = vec![
            ("GET", "/api/users/{}/orders"),
            ("GET", "/api/users/me/orders"),
            ("POST", "/api/items/{}"),
        ];
        let trie = RouteTrie::build(&routes, |r| (r.0, r.1));
        for (method, req) in [
            ("GET", "/api/users/42/orders"),
            ("GET", "/api/users/me/orders"),
            ("GET", "/api/users//orders"),
            ("GET", "/api/users/42/orders/extra"),
            ("POST", "/api/items/abc"),
            ("DELETE", "/api/items/abc"),
        ] {
            let mut got: Vec<_> = trie.find(method, req).into_iter().copied().collect();
            got.sort_unstable();
            let mut expected: Vec<_> = routes
                .iter()
                .copied()
                .filter(|r| r.0 == method && paths_match(r.1, req))
                .collect();
            expected.sort_unstable();
            assert_eq!(got, expected, "mismatch for {method} {req}");
        }
    }
}
