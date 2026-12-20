//! Conservative literal protocol and database evidence; no application code is executed.
use super::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProtocolMapping {
    protocol: String,
    producer: CallPattern,
    consumer: CallPattern,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallPattern {
    file: String,
    receiver: String,
    method: String,
    key_argument: usize,
    #[serde(default)]
    handler_argument: Option<usize>,
}

pub(super) fn validate_mappings(
    mappings: &mut [ProtocolMapping],
    known: &HashSet<&str>,
) -> Result<()> {
    for mapping in mappings {
        ensure!(
            valid_key(&mapping.protocol),
            "protocol must be a nonempty literal identifier"
        );
        for pattern in [&mut mapping.producer, &mut mapping.consumer] {
            pattern.file = validate_contract_rel_path(&pattern.file, known)?;
            ensure!(
                identifier(&pattern.receiver) && identifier(&pattern.method),
                "protocol receiver and method must be identifiers"
            );
            ensure!(
                pattern.key_argument < 64 && pattern.handler_argument.is_none_or(|i| i < 64),
                "protocol argument indices must be below 64"
            );
        }
        ensure!(
            mapping.producer.handler_argument.is_none(),
            "producer cannot have handler_argument"
        );
        ensure!(
            mapping.consumer.handler_argument.is_some(),
            "consumer requires handler_argument"
        );
    }
    Ok(())
}

pub(super) fn mapping_file(mappings: &[ProtocolMapping], file: &str) -> bool {
    mappings
        .iter()
        .any(|m| m.producer.file == file || m.consumer.file == file)
}

#[derive(Clone)]
pub(super) struct Site {
    file: String,
    symbol: String,
    line: usize,
    protocol: String,
    key: String,
    producer: bool,
}

#[derive(Clone)]
pub(super) struct Table {
    file: String,
    symbol: String,
    line: usize,
    name: String,
}

pub(super) struct DbUse {
    site: Site,
    operation: String,
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$')
}

fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_./:-".contains(&c))
}

fn literal(node: Node<'_>, source: &str, grammar: GrammarId) -> Option<String> {
    let value = if grammar == GrammarId::Python {
        (node.kind() == "string").then(|| decode_python_string(&source[node.byte_range()]))??
    } else {
        static_js_string(node, source)?
    };
    (!value.contains("${")).then_some(value)
}

fn member(node: Node<'_>, source: &str, grammar: GrammarId) -> Option<(String, String)> {
    if grammar != GrammarId::Python {
        let (object, method) = call_function_name(node, source)?;
        return Some((object, method?));
    }
    let f = node.child_by_field_name("function")?;
    let object = f.child_by_field_name("object")?;
    let attr = f.child_by_field_name("attribute")?;
    (object.kind() == "identifier").then(|| {
        (
            source[object.byte_range()].to_owned(),
            source[attr.byte_range()].to_owned(),
        )
    })
}

pub(super) fn handler(
    node: Node<'_>,
    source: &str,
    spans: &[SymbolSpan],
    grammar: GrammarId,
) -> Option<(String, usize)> {
    if node.kind() == "identifier" {
        let targets = strict_symbol_spans(spans, &source[node.byte_range()]);
        let target = (targets.len() == 1).then(|| targets[0])?;
        return Some((
            output_symbol(&target.qualified_name, grammar),
            target.start_line,
        ));
    }
    if matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function" | "lambda"
    ) {
        return Some((
            enclosing_symbol(spans, node.start_byte(), grammar),
            node.start_position().row + 1,
        ));
    }
    None
}

fn imports(root: Node<'_>, source: &str) -> HashSet<String> {
    let mut found = HashSet::new();
    walk_preorder(root, |node, _| {
        let literal = match node.kind() {
            "import_statement" => node.child_by_field_name("source"),
            "call_expression"
                if node
                    .child_by_field_name("function")
                    .is_some_and(|f| &source[f.byte_range()] == "require") =>
            {
                call_arguments(node).first().copied()
            }
            _ => None,
        };
        if let Some(spec) = literal.and_then(|n| static_js_string(n, source)) {
            found.insert(spec);
        }
        true
    });
    found
}

pub(super) fn collect_message_sites(
    files: &[WalkedFileEntry],
    sources: &Sources,
    mappings: &[ProtocolMapping],
) -> Vec<Site> {
    let mut sites = Vec::new();
    for file in files {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !is_message_candidate(file.grammar, source) && !mapping_file(mappings, &file.rel_path) {
            continue;
        }
        let Some(tree) = parse_tree(file.grammar, source) else {
            continue;
        };
        let spans = collect_symbol_spans_with_tree(file.grammar, source, &tree);
        let modules = imports(tree.root_node(), source);
        let amqp = modules.contains("amqplib");
        let nats = modules.contains("nats");
        let moleculer = modules.contains("moleculer");
        let mut emitters = HashSet::new();
        if modules.contains("events") || modules.contains("node:events") {
            walk_preorder(tree.root_node(), |node, _| {
                if node.kind() == "variable_declarator"
                    && let (Some(name), Some(value)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    )
                    && value.kind() == "new_expression"
                    && value
                        .child_by_field_name("constructor")
                        .is_some_and(|n| &source[n.byte_range()] == "EventEmitter")
                {
                    emitters.insert(source[name.byte_range()].to_owned());
                }
                true
            });
        }
        walk_preorder(tree.root_node(), |node, _| {
            if !is_call_node(node, file.grammar) {
                return true;
            }
            let args = call_arguments(node);
            let Some((object, method)) = member(node, source, file.grammar) else {
                return true;
            };
            let builtin = match method.as_str() {
                "sendToQueue" if amqp => Some(("queue:amqp".to_owned(), true, 0, None)),
                "consume" if amqp => Some(("queue:amqp".to_owned(), false, 0, Some(1))),
                "publish" if nats => Some(("queue:nats".to_owned(), true, 0, None)),
                "subscribe" if nats => Some(("queue:nats".to_owned(), false, 0, Some(1))),
                "emit" if emitters.contains(&object) => {
                    Some((format!("event:{}:{object}", file.rel_path), true, 0, None))
                }
                "on" | "once" if emitters.contains(&object) => Some((
                    format!("event:{}:{object}", file.rel_path),
                    false,
                    0,
                    Some(1),
                )),
                "call" if moleculer => Some(("rpc:moleculer".to_owned(), true, 0, None)),
                _ => None,
            };
            let mut patterns = Vec::new();
            if let Some(builtin) = builtin {
                patterns.push(builtin);
            }
            for mapping in mappings {
                for (pattern, producer) in [(&mapping.producer, true), (&mapping.consumer, false)] {
                    if pattern.file == file.rel_path
                        && pattern.receiver == object
                        && pattern.method == method
                    {
                        patterns.push((
                            mapping.protocol.clone(),
                            producer,
                            pattern.key_argument,
                            pattern.handler_argument,
                        ));
                    }
                }
            }
            for (protocol, producer, key_arg, callback_arg) in patterns {
                let Some(key) = args
                    .get(key_arg)
                    .and_then(|n| literal(*n, source, file.grammar))
                    .filter(|k| valid_key(k))
                else {
                    continue;
                };
                let target = if producer {
                    Some((
                        enclosing_symbol(&spans, node.start_byte(), file.grammar),
                        node.start_position().row + 1,
                    ))
                } else {
                    callback_arg
                        .and_then(|i| args.get(i))
                        .and_then(|n| handler(*n, source, &spans, file.grammar))
                };
                if let Some((symbol, line)) = target {
                    sites.push(Site {
                        file: file.rel_path.clone(),
                        symbol,
                        line,
                        protocol,
                        key,
                        producer,
                    });
                }
            }
            if moleculer
                && method == "createService"
                && let Some(options) = args.first()
            {
                collect_service(*options, source, file, &spans, &mut sites);
            }
            true
        });
        collect_graphql(tree.root_node(), source, file, &spans, &modules, &mut sites);
    }
    sites
}

fn object_entries<'a>(node: Node<'a>, source: &str) -> Vec<(String, Node<'a>)> {
    if node.kind() != "object" {
        return Vec::new();
    }
    let mut cursor = node.walk();
    if node
        .named_children(&mut cursor)
        .any(|n| !matches!(n.kind(), "pair" | "comment"))
    {
        return Vec::new();
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter_map(|n| {
            if n.kind() != "pair" {
                return None;
            }
            let key = n.child_by_field_name("key")?;
            let name = if key.kind() == "property_identifier" {
                source[key.byte_range()].to_owned()
            } else {
                static_js_string(key, source)?
            };
            Some((name, n.child_by_field_name("value")?))
        })
        .collect()
}

fn collect_service(
    options: Node<'_>,
    source: &str,
    file: &WalkedFileEntry,
    spans: &[SymbolSpan],
    sites: &mut Vec<Site>,
) {
    let (Property::Value(name), Property::Value(actions)) = (
        object_property(options, "name", source),
        object_property(options, "actions", source),
    ) else {
        return;
    };
    let Some(service) = literal(name, source, file.grammar) else {
        return;
    };
    // Versioned services change the action name. Dynamic/spread options are rejected above.
    if !matches!(
        object_property(options, "version", source),
        Property::Absent
    ) {
        return;
    }
    for (action, value) in object_entries(actions, source) {
        let value = match object_property(value, "handler", source) {
            Property::Value(n) => n,
            _ => value,
        };
        if let Some((symbol, line)) = handler(value, source, spans, file.grammar) {
            sites.push(Site {
                file: file.rel_path.clone(),
                symbol,
                line,
                protocol: "rpc:moleculer".into(),
                key: format!("{service}.{action}"),
                producer: false,
            });
        }
    }
}

pub(super) fn add_message_contracts(sites: &[Site], edges: &mut Vec<SemanticEdge>) {
    let mut targets: HashMap<(&str, &str), Vec<&Site>> = HashMap::new();
    for site in sites.iter().filter(|s| !s.producer) {
        targets
            .entry((&site.protocol, &site.key))
            .or_default()
            .push(site);
    }
    for site in sites.iter().filter(|s| s.producer) {
        let Some(matches) = targets.get(&(site.protocol.as_str(), site.key.as_str())) else {
            continue;
        };
        for target in matches {
            edges.push(SemanticEdge::new(
                (&site.file, &site.symbol, site.line),
                (&target.file, &target.symbol, target.line),
                EdgeKind::References,
                EdgeSource::DynamicCandidate,
                format!("contract:{}:{}", site.protocol, site.key),
            ));
        }
    }
}

pub(super) fn collect_table_definitions(
    files: &[WalkedFileEntry],
    sources: &Sources,
) -> Vec<Table> {
    let mut tables = Vec::new();
    for file in files {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if file.grammar == GrammarId::Sql {
            for span in crate::outline::collect_symbol_spans(file.grammar, source) {
                if span.kind == "table"
                    && span.signature.to_ascii_uppercase().starts_with("CREATE ")
                {
                    tables.push(Table {
                        file: file.rel_path.clone(),
                        symbol: span.qualified_name.clone(),
                        line: span.start_line,
                        name: span.qualified_name,
                    });
                }
            }
        } else if file.grammar == GrammarId::Python && source.contains("__tablename__") {
            let Some(tree) = parse_tree(file.grammar, source) else {
                continue;
            };
            walk_preorder(tree.root_node(), |node, _| {
                if node.kind() == "class_definition"
                    && let (Some(name), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("body"),
                    )
                {
                    let mut cursor = body.walk();
                    for statement in body.named_children(&mut cursor) {
                        let Some(assignment) = statement
                            .named_child(0)
                            .filter(|n| n.kind() == "assignment")
                        else {
                            continue;
                        };
                        if assignment
                            .child_by_field_name("left")
                            .is_some_and(|n| &source[n.byte_range()] == "__tablename__")
                            && let Some(table) = assignment
                                .child_by_field_name("right")
                                .and_then(|n| literal(n, source, file.grammar))
                                .filter(|n| valid_key(n))
                        {
                            tables.push(Table {
                                file: file.rel_path.clone(),
                                symbol: source[name.byte_range()].to_owned(),
                                line: node.start_position().row + 1,
                                name: table,
                            });
                        }
                    }
                }
                true
            });
        }
    }
    tables
}

pub(super) fn collect_db_uses(files: &[WalkedFileEntry], sources: &Sources) -> Vec<DbUse> {
    let mut uses = Vec::new();
    for file in files {
        let Some(source) = sources.get(&file.rel_path) else {
            continue;
        };
        if !is_database_candidate(file.grammar, source) || file.grammar == GrammarId::Sql {
            continue;
        }
        let Some(tree) = parse_tree(file.grammar, source) else {
            continue;
        };
        let spans = collect_symbol_spans_with_tree(file.grammar, source, &tree);
        walk_preorder(tree.root_node(), |node, _| {
            if !is_call_node(node, file.grammar) {
                return true;
            }
            let Some((_, method)) = member(node, source, file.grammar) else {
                return true;
            };
            if !matches!(
                method.as_str(),
                "query" | "execute" | "executemany" | "exec" | "raw"
            ) {
                return true;
            }
            let Some(sql) = call_arguments(node)
                .first()
                .and_then(|n| literal(*n, source, file.grammar))
            else {
                return true;
            };
            for (operation, table) in sql_tables(&sql) {
                uses.push(DbUse {
                    site: Site {
                        file: file.rel_path.clone(),
                        symbol: enclosing_symbol(&spans, node.start_byte(), file.grammar),
                        line: node.start_position().row + 1,
                        protocol: "database".into(),
                        key: table,
                        producer: true,
                    },
                    operation,
                });
            }
            true
        });
    }
    uses
}

fn sql_tables(sql: &str) -> Vec<(String, String)> {
    let sql = sql.trim().trim_end_matches(';');
    let mut words = sql.split_whitespace();
    if words
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("insert"))
        && words.next().is_some_and(|s| s.eq_ignore_ascii_case("into"))
        && let Some(table) = words.next().and_then(|s| s.split('(').next())
        && table.split('.').all(identifier)
        && !table.contains('$')
    {
        return vec![("INSERT".into(), table.into())];
    }
    // Restrict to simple, single statements. Strings/comments/subqueries/CTEs require a SQL parser.
    if sql.contains(['\'', '"', '`', '[', ']', '(', ')', ';', '#'])
        || sql.contains("--")
        || sql.contains("/*")
    {
        return Vec::new();
    }
    let words: Vec<_> = sql.split_whitespace().collect();
    let Some(first) = words.first() else {
        return Vec::new();
    };
    let operation = first.to_ascii_uppercase();
    let mut tables = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let table_index = match operation.as_str() {
            "SELECT" if word.eq_ignore_ascii_case("FROM") || word.eq_ignore_ascii_case("JOIN") => {
                Some(i + 1)
            }
            "DELETE" if i == 1 && word.eq_ignore_ascii_case("FROM") => Some(i + 1),
            "UPDATE" if i == 0 => Some(1),
            _ => None,
        };
        if let Some(table) = table_index.and_then(|i| words.get(i))
            && table.split('.').all(identifier)
            && !table.contains('$')
        {
            tables.push((operation.clone(), (*table).to_owned()));
        }
    }
    tables.sort();
    tables.dedup();
    tables
}

pub(super) fn add_database_contracts(
    uses: &[DbUse],
    tables: &[Table],
    edges: &mut Vec<SemanticEdge>,
) {
    let mut definitions: HashMap<&str, Vec<&Table>> = HashMap::new();
    for table in tables {
        definitions.entry(&table.name).or_default().push(table);
    }
    for usage in uses {
        let Some(matches) = definitions.get(usage.site.key.as_str()) else {
            continue;
        };
        for target in matches {
            edges.push(SemanticEdge::new(
                (&usage.site.file, &usage.site.symbol, usage.site.line),
                (&target.file, &target.symbol, target.line),
                EdgeKind::References,
                if matches.len() == 1 {
                    EdgeSource::SyntaxInferred
                } else {
                    EdgeSource::DynamicCandidate
                },
                format!("contract:database:{} {}", usage.operation, usage.site.key),
            ));
        }
    }
}

fn collect_graphql(
    root: Node<'_>,
    source: &str,
    file: &WalkedFileEntry,
    spans: &[SymbolSpan],
    modules: &HashSet<String>,
    sites: &mut Vec<Site>,
) {
    if file.grammar == GrammarId::Python {
        return;
    }
    let client = modules.contains("graphql-request");
    let server = ["@apollo/server", "apollo-server", "@graphql-tools/schema"]
        .iter()
        .any(|module| modules.contains(*module));
    if !client && !server {
        return;
    }
    walk_preorder(root, |node, _| {
        if client
            && node.kind() == "call_expression"
            && call_function_name(node, source) == Some(("request".into(), None))
        {
            let args = call_arguments(node);
            let Some(endpoint) = args.first().and_then(|n| literal(*n, source, file.grammar))
            else {
                return true;
            };
            if !endpoint.starts_with('/') || endpoint.starts_with("//") {
                return true;
            }
            let Some(document) = args.get(1).and_then(|n| literal(*n, source, file.grammar)) else {
                return true;
            };
            for key in graphql_fields(&document) {
                sites.push(Site {
                    file: file.rel_path.clone(),
                    symbol: enclosing_symbol(spans, node.start_byte(), file.grammar),
                    line: node.start_position().row + 1,
                    protocol: "graphql".into(),
                    key,
                    producer: true,
                });
            }
        }
        if server
            && node.kind() == "variable_declarator"
            && node
                .child_by_field_name("name")
                .is_some_and(|n| &source[n.byte_range()] == "resolvers")
            && let Some(value) = node.child_by_field_name("value")
        {
            for (operation, fields) in object_entries(value, source) {
                let kind = match operation.as_str() {
                    "Query" => "query",
                    "Mutation" => "mutation",
                    "Subscription" => "subscription",
                    _ => continue,
                };
                for (field, value) in object_entries(fields, source) {
                    if let Some((symbol, line)) = handler(value, source, spans, file.grammar) {
                        sites.push(Site {
                            file: file.rel_path.clone(),
                            symbol,
                            line,
                            protocol: "graphql".into(),
                            key: format!("{kind}.{field}"),
                            producer: false,
                        });
                    }
                }
            }
        }
        true
    });
}

fn graphql_fields(document: &str) -> Vec<String> {
    // A single literal operation with plain field selections. Fragments, aliases,
    // directives and multiple operations need schema-aware GraphQL resolution.
    if document.contains([':', '@', '.', '$', '"', '#']) {
        return Vec::new();
    }
    let tokens: Vec<_> = document
        .split(|c: char| c.is_whitespace() || c == ',')
        .flat_map(|part| {
            let mut tokens = Vec::new();
            let mut start = 0;
            for (i, ch) in part.char_indices() {
                if "{}()".contains(ch) {
                    if start < i {
                        tokens.push(&part[start..i]);
                    }
                    tokens.push(&part[i..i + 1]);
                    start = i + 1;
                }
            }
            if start < part.len() {
                tokens.push(&part[start..]);
            }
            tokens
        })
        .collect();
    let Some(kind @ ("query" | "mutation" | "subscription")) = tokens.first().copied() else {
        return Vec::new();
    };
    let mut i = 1;
    if tokens.get(i).is_some_and(|n| identifier(n)) {
        i += 1
    }
    if tokens.get(i) != Some(&"{") {
        return Vec::new();
    }
    i += 1;
    let mut fields = Vec::new();
    while i < tokens.len() && tokens[i] != "}" {
        let field = tokens[i];
        if !identifier(field) {
            return Vec::new();
        }
        fields.push(format!("{kind}.{field}"));
        i += 1;
        if tokens.get(i) == Some(&"(") {
            return Vec::new();
        }
        if tokens.get(i) == Some(&"{") {
            let mut depth = 1;
            i += 1;
            while i < tokens.len() && depth > 0 {
                match tokens[i] {
                    "{" => depth += 1,
                    "}" => depth -= 1,
                    _ => (),
                }
                i += 1;
            }
            if depth != 0 {
                return Vec::new();
            }
        }
    }
    if tokens.get(i) != Some(&"}") || i + 1 != tokens.len() {
        return Vec::new();
    }
    fields
}
