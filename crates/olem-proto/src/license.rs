use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Exact v4.2 permissive license allowlist in deterministic preference order for OR selection.
pub const ALLOWED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Zlib",
];

pub const BANNED_CRATES: &[&str] = &["uluru"];

#[derive(Debug, Error)]
pub enum LicenseAuditError {
    #[error("empty license expression")]
    EmptyExpression,
    #[error("unexpected token '{0}' while parsing license expression")]
    UnexpectedToken(String),
    #[error("unclosed parenthesis in license expression")]
    UnclosedParen,
    #[error("license expression '{expression}' cannot be satisfied by the v4.2 allowlist")]
    Disallowed { expression: String },
    #[error("banned crate detected: {0}")]
    BannedCrate(String),
    #[error("failed to parse cargo metadata JSON: {0}")]
    MetadataParse(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseDecision {
    pub raw_expression: String,
    pub used_legacy_slash: bool,
    pub selected: Vec<String>,
}

impl LicenseDecision {
    pub fn selected_display(&self) -> String {
        self.selected.join(" AND ")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateLicenseAudit {
    pub name: String,
    pub version: String,
    pub raw_license: String,
    pub selected_license: String,
    pub used_legacy_slash: bool,
    pub repository: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedComponentAudit {
    pub component: String,
    pub host_crate: String,
    pub raw_license: String,
    pub selected_license: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub total_external_crates: usize,
    pub legacy_slash_crates: usize,
    pub dual_license_filtered_crates: usize,
    pub uluru_present: bool,
    pub crates: Vec<CrateLicenseAudit>,
    pub embedded_components: Vec<EmbeddedComponentAudit>,
    pub policy_pre_registrations: Vec<CrateLicenseAudit>,
    pub violations: Vec<String>,
}

impl AuditReport {
    pub fn is_clean(&self) -> bool {
        !self.uluru_present && self.violations.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Slash,
    With,
    Ident(String),
}

fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len() {
                    let c = bytes[i] as char;
                    if c.is_ascii_whitespace() || c == '(' || c == ')' || c == '/' {
                        break;
                    }
                    i += 1;
                }
                let word = &input[start..i];
                match word {
                    "AND" => tokens.push(Token::And),
                    "OR" => tokens.push(Token::Or),
                    "WITH" => tokens.push(Token::With),
                    _ => tokens.push(Token::Ident(word.to_string())),
                }
            }
        }
    }
    tokens
}

#[derive(Debug, Clone)]
enum Expr {
    Atom(String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    saw_slash: bool,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            saw_slash: false,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_or(&mut self) -> Result<Expr, LicenseAuditError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or | Token::Slash)) {
            if matches!(self.next(), Some(Token::Slash)) {
                self.saw_slash = true;
            }
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, LicenseAuditError> {
        let mut lhs = self.parse_primary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let rhs = self.parse_primary()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<Expr, LicenseAuditError> {
        match self.next() {
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(LicenseAuditError::UnclosedParen),
                }
            }
            Some(Token::Ident(id)) => {
                if matches!(self.peek(), Some(Token::With)) {
                    self.next();
                    match self.next() {
                        Some(Token::Ident(exc)) => Ok(Expr::Atom(format!("{id} WITH {exc}"))),
                        Some(other) => {
                            Err(LicenseAuditError::UnexpectedToken(format!("{other:?}")))
                        }
                        None => Err(LicenseAuditError::UnexpectedToken("EOF after WITH".into())),
                    }
                } else {
                    Ok(Expr::Atom(id))
                }
            }
            Some(other) => Err(LicenseAuditError::UnexpectedToken(format!("{other:?}"))),
            None => Err(LicenseAuditError::EmptyExpression),
        }
    }
}

fn license_rank(id: &str) -> Option<usize> {
    ALLOWED_LICENSES.iter().position(|allowed| *allowed == id)
}

/// Evaluates an AST into the best (lowest preference score) satisfying set of allowed licenses.
fn eval_expr(expr: &Expr) -> Option<(usize, Vec<String>)> {
    match expr {
        Expr::Atom(id) => license_rank(id).map(|rank| (rank, vec![id.clone()])),
        Expr::And(lhs, rhs) => {
            let (l_score, mut l_set) = eval_expr(lhs)?;
            let (r_score, r_set) = eval_expr(rhs)?;
            for item in r_set {
                if !l_set.contains(&item) {
                    l_set.push(item);
                }
            }
            Some((l_score + r_score, l_set))
        }
        Expr::Or(lhs, rhs) => match (eval_expr(lhs), eval_expr(rhs)) {
            (Some(l), Some(r)) => {
                if (l.1.len(), l.0) <= (r.1.len(), r.0) {
                    Some(l)
                } else {
                    Some(r)
                }
            }
            (Some(l), None) => Some(l),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        },
    }
}

/// Parses and evaluates an SPDX license expression (including Cargo's legacy `/` OR syntax)
/// against the Olem v4.2 permissive allowlist, returning both raw expression and chosen branch.
pub fn evaluate_license_expression(raw: &str) -> Result<LicenseDecision, LicenseAuditError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LicenseAuditError::EmptyExpression);
    }
    let tokens = tokenize(trimmed);
    let mut parser = Parser::new(tokens);
    let expr = parser.parse_or()?;
    if let Some(extra) = parser.peek() {
        return Err(LicenseAuditError::UnexpectedToken(format!("{extra:?}")));
    }

    match eval_expr(&expr) {
        Some((_, selected)) => Ok(LicenseDecision {
            raw_expression: trimmed.to_string(),
            used_legacy_slash: parser.saw_slash,
            selected,
        }),
        None => Err(LicenseAuditError::Disallowed {
            expression: trimmed.to_string(),
        }),
    }
}

#[derive(Deserialize)]
struct CargoMetadata {
    packages: Vec<CargoPackage>,
    workspace_members: Vec<String>,
    resolve: CargoResolve,
}

#[derive(Deserialize)]
struct CargoPackage {
    id: String,
    name: String,
    version: String,
    license: Option<String>,
    license_file: Option<String>,
    repository: Option<String>,
}

#[derive(Deserialize)]
struct CargoResolve {
    nodes: Vec<CargoResolveNode>,
}

#[derive(Deserialize)]
struct CargoResolveNode {
    id: String,
    deps: Vec<CargoResolveDep>,
}

#[derive(Deserialize)]
struct CargoResolveDep {
    pkg: String,
    #[serde(default)]
    dep_kinds: Vec<CargoDepKind>,
}

#[derive(Deserialize)]
struct CargoDepKind {
    kind: Option<String>,
}

/// Audits the full runtime + build dependency graph from `cargo metadata --format-version 1 --locked`.
pub fn audit_cargo_metadata(metadata_json: &str) -> Result<AuditReport, LicenseAuditError> {
    let meta: CargoMetadata = serde_json::from_str(metadata_json)
        .map_err(|e| LicenseAuditError::MetadataParse(e.to_string()))?;

    let pkg_map: BTreeMap<&str, &CargoPackage> =
        meta.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let ws_set: BTreeSet<&str> = meta.workspace_members.iter().map(|s| s.as_str()).collect();
    let resolve_map: BTreeMap<&str, &CargoResolveNode> = meta
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    // Traverse non-dev dependencies (normal + build) reachable from workspace crates.
    let mut visited = BTreeSet::new();
    let mut stack: Vec<&str> = ws_set.iter().copied().collect();
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(node) = resolve_map.get(cur) {
            for dep in &node.deps {
                let is_runtime_or_build = dep.dep_kinds.is_empty()
                    || dep
                        .dep_kinds
                        .iter()
                        .any(|dk| matches!(dk.kind.as_deref(), None | Some("build")));
                if is_runtime_or_build {
                    stack.push(dep.pkg.as_str());
                }
            }
        }
    }

    let mut crates = Vec::new();
    let mut violations = Vec::new();
    let mut uluru_present = false;
    let mut legacy_slash_crates = 0usize;
    let mut dual_license_filtered_crates = 0usize;
    let mut has_libsqlite3_sys = None::<String>;
    let mut has_rquickjs_sys = None::<String>;

    for id in visited {
        if ws_set.contains(id) {
            continue;
        }
        let Some(pkg) = pkg_map.get(id) else {
            continue;
        };

        if BANNED_CRATES.contains(&pkg.name.as_str()) {
            uluru_present = true;
            violations.push(format!(
                "Banned crate {} {} present in dependency graph",
                pkg.name, pkg.version
            ));
        }

        if pkg.name == "libsqlite3-sys" {
            has_libsqlite3_sys = Some(format!("{} {}", pkg.name, pkg.version));
        }
        if pkg.name == "rquickjs-sys" {
            has_rquickjs_sys = Some(format!("{} {}", pkg.name, pkg.version));
        }

        let Some(raw_lic) = pkg.license.as_deref() else {
            violations.push(format!(
                "{} {} has no SPDX license field (license_file={:?})",
                pkg.name, pkg.version, pkg.license_file
            ));
            continue;
        };

        match evaluate_license_expression(raw_lic) {
            Ok(decision) => {
                if decision.used_legacy_slash {
                    legacy_slash_crates += 1;
                }
                if raw_lic.contains("GPL")
                    || raw_lic.contains("LGPL")
                    || raw_lic.contains("MPL")
                    || raw_lic.contains("AGPL")
                {
                    dual_license_filtered_crates += 1;
                }
                crates.push(CrateLicenseAudit {
                    name: pkg.name.clone(),
                    version: pkg.version.clone(),
                    raw_license: decision.raw_expression.clone(),
                    selected_license: decision.selected_display(),
                    used_legacy_slash: decision.used_legacy_slash,
                    repository: pkg.repository.clone(),
                });
            }
            Err(err) => {
                violations.push(format!(
                    "{} {} ({}): {}",
                    pkg.name, pkg.version, raw_lic, err
                ));
            }
        }
    }

    crates.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));

    let mut embedded_components = Vec::new();
    if let Some(host_crate) = has_libsqlite3_sys {
        embedded_components.push(EmbeddedComponentAudit {
            component: "SQLite 3 C amalgamation (sqlite3.c / sqlite3.h)".to_string(),
            host_crate,
            raw_license: "Public Domain".to_string(),
            selected_license: "Public Domain".to_string(),
            notes: "Statically compiled via rusqlite bundled feature (includes FTS5)".to_string(),
        });
    }
    if let Some(host_crate) = has_rquickjs_sys {
        embedded_components.push(EmbeddedComponentAudit {
            component: "QuickJS JavaScript Engine C source (quickjs.c / quickjs.h)".to_string(),
            host_crate,
            raw_license: "MIT".to_string(),
            selected_license: "MIT".to_string(),
            notes: "Statically compiled via rquickjs / rquickjs-sys for isolated Code Mode worker"
                .to_string(),
        });
    }

    // Explicit v4.2 dual-license policy pre-registration for self_cell (M3/optional graphs):
    let self_cell_decision = evaluate_license_expression("Apache-2.0 OR GPL-2.0-only")?;
    let policy_pre_registrations = vec![CrateLicenseAudit {
        name: "self_cell".to_string(),
        version: "1.3.0 (policy pre-registration)".to_string(),
        raw_license: self_cell_decision.raw_expression.clone(),
        selected_license: self_cell_decision.selected_display(),
        used_legacy_slash: false,
        repository: Some("https://github.com/Voultapher/self_cell".to_string()),
    }];

    Ok(AuditReport {
        total_external_crates: crates.len(),
        legacy_slash_crates,
        dual_license_filtered_crates,
        uluru_present,
        crates,
        embedded_components,
        policy_pre_registrations,
        violations,
    })
}

/// Renders a complete `THIRD_PARTY_NOTICES.md` preserving both raw declarations and chosen branches.
pub fn render_third_party_notices(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str("# Third-Party Notices & License Audit (Olem v4.2)\n\n");
    out.push_str("This document is generated directly from the locked Cargo dependency graph (`cargo metadata --format-version 1 --locked`) and records both each dependency's **original declared license** and **selected permissive branch** under the Olem v4.2 license policy.\n\n");
    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- **External runtime & build crates audited**: {}\n",
        report.total_external_crates
    ));
    out.push_str(&format!(
        "- **Cargo legacy `/` separator crates parsed as SPDX `OR`**: {}\n",
        report.legacy_slash_crates
    ));
    out.push_str(&format!(
        "- **Multi-license crates with copyleft branch excluded via permissive `OR` selection**: {}\n",
        report.dual_license_filtered_crates
    ));
    out.push_str(&format!(
        "- **`uluru` (MPL-2.0) present in dependency graph**: {}\n",
        if report.uluru_present {
            "YES (VIOLATION)"
        } else {
            "No (verified absent)"
        }
    ));
    out.push_str(&format!(
        "- **Policy violations**: {}\n\n",
        report.violations.len()
    ));

    out.push_str("## Embedded C / Native Source Components\n\n");
    out.push_str("| Component | Host Crate | Raw License | Selected License | Notes |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for emb in &report.embedded_components {
        out.push_str(&format!(
            "| {} | `{}` | `{}` | `{}` | {} |\n",
            emb.component, emb.host_crate, emb.raw_license, emb.selected_license, emb.notes
        ));
    }

    out.push_str("\n## Dual-License Branch Policy Pre-Registrations (v4.2)\n\n");
    out.push_str("| Crate | Scope | Raw Declared License | Selected Branch |\n");
    out.push_str("| :--- | :--- | :--- | :--- |\n");
    for pre in &report.policy_pre_registrations {
        let in_lock = report.crates.iter().any(|c| c.name == pre.name);
        let scope = if in_lock {
            "Active in Cargo.lock"
        } else {
            "Not pulled in M1 minimal feature set; locked policy if introduced in M3+"
        };
        out.push_str(&format!(
            "| `{}` | {} | `{}` | `{}` |\n",
            pre.name, scope, pre.raw_license, pre.selected_license
        ));
    }

    out.push_str("\n## Notable Locked Multi-License & Legacy `/` Crates\n\n");
    out.push_str("| Crate | Version | Raw Declared License | Selected License | Syntax |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for c in &report.crates {
        if c.used_legacy_slash
            || c.raw_license.contains("AND")
            || c.raw_license.contains("WITH")
            || c.raw_license.contains("GPL")
            || c.raw_license.contains("LGPL")
            || c.raw_license.contains("MPL")
        {
            let syntax = if c.used_legacy_slash {
                "Cargo legacy `/` -> `OR`"
            } else {
                "SPDX boolean"
            };
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |\n",
                c.name, c.version, c.raw_license, c.selected_license, syntax
            ));
        }
    }

    out.push_str("\n## Full Locked External Crate Inventory\n\n");
    out.push_str("| Crate | Version | Raw Declared License | Selected License |\n");
    out.push_str("| :--- | :--- | :--- | :--- |\n");
    for c in &report.crates {
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` |\n",
            c.name, c.version, c.raw_license, c.selected_license
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_self_cell_dual_license_to_apache() {
        let dec = evaluate_license_expression("Apache-2.0 OR GPL-2.0-only").unwrap();
        assert_eq!(dec.raw_expression, "Apache-2.0 OR GPL-2.0-only");
        assert!(!dec.used_legacy_slash);
        assert_eq!(dec.selected_display(), "Apache-2.0");
    }

    #[test]
    fn evaluates_fallible_iterator_legacy_slash() {
        let dec = evaluate_license_expression("MIT/Apache-2.0").unwrap();
        assert_eq!(dec.raw_expression, "MIT/Apache-2.0");
        assert!(dec.used_legacy_slash);
        assert_eq!(dec.selected_display(), "MIT");
    }

    #[test]
    fn evaluates_spdx_and_or_with_precedence() {
        let enc = evaluate_license_expression("(Apache-2.0 OR MIT) AND BSD-3-Clause").unwrap();
        assert_eq!(enc.selected_display(), "MIT AND BSD-3-Clause");

        let llvm =
            evaluate_license_expression("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT")
                .unwrap();
        assert_eq!(llvm.selected_display(), "MIT");

        let llvm_only = evaluate_license_expression("Apache-2.0 WITH LLVM-exception").unwrap();
        assert_eq!(
            llvm_only.selected_display(),
            "Apache-2.0 WITH LLVM-exception"
        );

        let refi = evaluate_license_expression("MIT OR Apache-2.0 OR LGPL-2.1-or-later").unwrap();
        assert_eq!(refi.selected_display(), "MIT");

        let fnv = evaluate_license_expression("Apache-2.0 / MIT").unwrap();
        assert!(fnv.used_legacy_slash);
        assert_eq!(fnv.selected_display(), "MIT");
    }

    #[test]
    fn rejects_forbidden_licenses() {
        for bad in [
            "MPL-2.0",
            "GPL-3.0-only",
            "AGPL-3.0-or-later",
            "LGPL-2.1-only",
            "BUSL-1.1",
            "SSPL-1.0",
            "Elastic-2.0",
            "MIT AND GPL-2.0-only",
            "(MIT OR Apache-2.0) AND MPL-2.0",
        ] {
            assert!(
                evaluate_license_expression(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }
}
