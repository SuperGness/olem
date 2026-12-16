use anyhow::Result;
use oxc::allocator::Allocator;
use oxc::codegen::Codegen;
use oxc::parser::Parser;
use oxc::semantic::SemanticBuilder;
use oxc::span::SourceType;
use oxc::transformer::{TransformOptions, Transformer};
use std::path::Path;

fn parse_has_no_errors(allocator: &Allocator, source: &str) -> bool {
    Parser::new(allocator, source, SourceType::ts())
        .parse()
        .diagnostics
        .is_empty()
}

fn contains_await_token(source: &str) -> bool {
    let bytes = source.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut pos = 0usize;
    while let Some(rel) = source[pos..].find("await") {
        let idx = pos + rel;
        let before_ok = idx == 0 || !is_ident(bytes[idx - 1]);
        let after_idx = idx + 5;
        let after_ok = after_idx >= bytes.len() || !is_ident(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        pos = after_idx;
    }
    false
}

fn transpile_with_allocator(allocator: &Allocator, source: &str) -> Result<String> {
    let source_type = SourceType::ts();
    let ret = Parser::new(allocator, source, source_type).parse();
    if !ret.diagnostics.is_empty() {
        let msgs: Vec<String> = ret.diagnostics.iter().map(|e| e.to_string()).collect();
        anyhow::bail!("TypeScript parse error: {}", msgs.join("; "));
    }

    let mut program = ret.program;
    let semantic_ret = SemanticBuilder::new().build(&program);
    if !semantic_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = semantic_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        anyhow::bail!("TypeScript semantic error: {}", msgs.join("; "));
    }

    let scoping = semantic_ret.semantic.into_scoping();
    let options = TransformOptions::default();
    let transform_ret = Transformer::new(allocator, Path::new("code_mode.ts"), &options)
        .build_with_scoping(scoping, &mut program);
    if !transform_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = transform_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        anyhow::bail!("TypeScript transform error: {}", msgs.join("; "));
    }

    let printed = Codegen::new().build(&program);
    Ok(printed.code)
}

/// Transpiles TypeScript code into executable ES2022 JavaScript via `oxc`.
/// Supports BOTH expression-completion scripts (`const x: number = 1; x + 2`) and
/// top-level `return` scripts (`const x: number = 1; return x + 2;`).
pub fn transpile_typescript(source: &str) -> Result<String> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Ok("undefined;".to_string());
    }
    let mut allocator = Allocator::default();
    // Reject top-level `await` upfront with a clear actionable error (QuickJS eval is synchronous),
    // using parse-only probes on standalone `await` tokens and reusing one arena allocator.
    if contains_await_token(source) {
        let sync_iife = format!("(function() {{\n{source}\n}})();");
        let sync_ok = parse_has_no_errors(&allocator, &sync_iife);
        allocator.reset();
        if !sync_ok {
            let async_iife = format!("(async function() {{\n{source}\n}})();");
            let async_ok = parse_has_no_errors(&allocator, &async_iife);
            allocator.reset();
            if async_ok {
                anyhow::bail!(
                    "olem_code_mode is synchronous (remove 'await'); all olem.* methods return results directly"
                );
            }
        }
    }
    match transpile_with_allocator(&allocator, source) {
        Ok(js) => Ok(js),
        Err(first_err) => {
            // If script uses top-level `return`, retry wrapped in an IIFE reusing the same arena.
            allocator.reset();
            let wrapped = format!("(function() {{\n{source}\n}})();");
            if let Ok(js) = transpile_with_allocator(&allocator, &wrapped) {
                return Ok(js);
            }
            Err(first_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpiles_typed_typescript_expressions_and_top_level_return() {
        let ts_expr = r#"
            interface Item { name: string; count: number }
            const items: Item[] = [{ name: "a", count: 3 }];
            items.map((x: Item) => x.count * 2)
        "#;
        let js = transpile_typescript(ts_expr).expect("expr transpiles");
        assert!(!js.contains("interface Item"));
        assert!(js.contains("items.map"));

        let ts_ret = r#"
            const base: number = 21;
            return base * 2;
        "#;
        let js_ret = transpile_typescript(ts_ret).expect("top-level return transpiles");
        assert!(js_ret.contains("return base * 2"));

        assert!(transpile_typescript("const broken: = ;;;").is_err());

        let await_err = transpile_typescript("const r = await olem.search('foo'); return r;")
            .unwrap_err()
            .to_string();
        assert!(
            await_err.contains("synchronous") && await_err.contains("await"),
            "{await_err}"
        );
        let await_expr_err = transpile_typescript("const r = await olem.explore({queries:[]}); r;")
            .unwrap_err()
            .to_string();
        assert!(await_expr_err.contains("synchronous"), "{await_expr_err}");

        // Identifiers containing `await` as a substring must not trigger extra pre-passes or fail
        assert!(!contains_await_token(
            "const awaitingResult: number = 7; awaitingResult + 1"
        ));
        let ident_js =
            transpile_typescript("const awaitingResult: number = 7; awaitingResult + 1").unwrap();
        assert!(ident_js.contains("awaitingResult"));
    }
}
