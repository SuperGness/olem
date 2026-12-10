use olem_proto::SearchMatch;
use std::collections::HashMap;

const MODIFIERS: [&str; 14] = [
    "pub ",
    "export ",
    "default ",
    "async ",
    "unsafe ",
    "extern \"C\" ",
    "abstract ",
    "public ",
    "private ",
    "protected ",
    "final ",
    "declare ",
    "inline ",
    "override ",
];

const DEFINITION_PREFIXES: [&str; 20] = [
    "fn ",
    "const ",
    "static ",
    "struct ",
    "enum ",
    "trait ",
    "type ",
    "impl ",
    "impl<",
    "mod ",
    "union ",
    "macro_rules!",
    "def ",
    "class ",
    "function ",
    "function*",
    "interface ",
    "func ",
    "#define ",
    "namespace ",
];

fn is_comment(t: &str) -> bool {
    if t.starts_with("//")
        || t.starts_with("/*")
        || t.starts_with("<!--")
        || t.starts_with("--")
        || t.starts_with("\"\"\"")
        || t.starts_with("'''")
    {
        return true;
    }
    if let Some(rest) = t.strip_prefix('*') {
        return rest.is_empty() || rest.starts_with([' ', '/']);
    }
    if let Some(rest) = t.strip_prefix('#') {
        return !(rest.starts_with(['[', '!'])
            || rest.starts_with("define")
            || rest.starts_with("include")
            || rest.starts_with("if")
            || rest.starts_with("endif")
            || rest.starts_with("pragma"));
    }
    false
}

fn strip_modifiers(mut t: &str) -> &str {
    loop {
        if let Some(rest) = t.strip_prefix("pub(")
            && let Some(close) = rest.find(')')
        {
            t = rest[close + 1..].trim_start();
            continue;
        }
        match MODIFIERS.iter().find_map(|m| t.strip_prefix(m)) {
            Some(rest) => t = rest,
            None => return t,
        }
    }
}

/// 0 = definition, 1 = other code, 2 = import, 3 = comment.
pub fn match_line_rank(text: &str) -> u8 {
    let t = text.trim_start();
    if is_comment(t) {
        return 3;
    }
    let t = strip_modifiers(t);
    if t.starts_with("use ")
        || t.starts_with("import ")
        || t.starts_with("#include")
        || t.starts_with("extern crate ")
        || (t.starts_with("from ") && t.contains(" import "))
    {
        return 2;
    }
    if DEFINITION_PREFIXES.iter().any(|p| t.starts_with(p)) {
        return 0;
    }
    1
}

fn is_doc_or_prose_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    if norm.starts_with("docs/") || norm.starts_with("doc/") || norm.starts_with("site/") {
        return true;
    }
    let fname = norm.rsplit('/').next().unwrap_or(&norm).to_ascii_lowercase();
    matches!(
        fname.as_str(),
        "readme" | "changelog" | "license" | "contributing"
    ) || fname.starts_with("readme.")
        || fname.starts_with("changelog.")
        || fname.starts_with("license.")
        || fname.ends_with(".md")
        || fname.ends_with(".mdx")
        || fname.ends_with(".rst")
        || fname.ends_with(".txt")
        || fname.ends_with(".adoc")
}

fn is_test_scope_name(name: &str) -> bool {
    name.split("::")
        .any(|seg| matches!(seg, "tests" | "test"))
}

fn is_test_or_bench_match(m: &SearchMatch) -> bool {
    if m.scope
        .as_ref()
        .is_some_and(|sc| is_test_scope_name(&sc.name))
    {
        return true;
    }
    let norm = m.path.replace('\\', "/");
    if norm.starts_with("tests/")
        || norm.starts_with("test/")
        || norm.starts_with("benches/")
        || norm.starts_with("examples/")
        || norm.contains("/tests/")
        || norm.contains("/__tests__/")
        || norm.contains("/benches/")
        || norm.contains("/examples/")
    {
        return true;
    }
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(fname, "tests.rs" | "test.rs")
        || fname.starts_with("test_")
        || fname.ends_with("_test.rs")
        || fname.ends_with("_tests.rs")
        || fname.ends_with("_test.go")
        || fname.ends_with("_test.py")
        || fname.ends_with(".test.ts")
        || fname.ends_with(".test.tsx")
        || fname.ends_with(".test.js")
        || fname.ends_with(".spec.ts")
        || fname.ends_with(".spec.tsx")
        || fname.ends_with(".spec.js")
}

/// Locality band for match prioritization:
/// 0 = production code, 1 = test/bench/example code or test scope, 2 = docs/prose/archive.
pub fn match_locality_band(m: &SearchMatch) -> u8 {
    if crate::map::is_aux_or_archive_rel(&m.path) || is_doc_or_prose_path(&m.path) {
        2
    } else if is_test_or_bench_match(m) {
        1
    } else {
        0
    }
}

pub fn ranked_match_indices(pool: &[SearchMatch]) -> Vec<usize> {
    ranked_match_prefix(pool, pool.len())
}

fn ranked_match_prefix(pool: &[SearchMatch], limit: usize) -> Vec<usize> {
    let mut file_order: Vec<&str> = Vec::new();
    let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, m) in pool.iter().enumerate() {
        by_file
            .entry(m.path.as_str())
            .or_insert_with(|| {
                file_order.push(m.path.as_str());
                Vec::new()
            })
            .push(i);
    }
    let tiers: Vec<u8> = pool
        .iter()
        .map(|m| match_locality_band(m) * 4 + match_line_rank(&m.text))
        .collect();
    let mut order = Vec::with_capacity(limit.min(pool.len()));
    'tiers: for tier in 0..=11u8 {
        let mut cursors = vec![0usize; file_order.len()];
        loop {
            let mut progressed = false;
            for (fi, path) in file_order.iter().enumerate() {
                if order.len() >= limit {
                    break 'tiers;
                }
                let idxs = &by_file[path];
                while cursors[fi] < idxs.len() && tiers[idxs[cursors[fi]]] != tier {
                    cursors[fi] += 1;
                }
                if cursors[fi] < idxs.len() {
                    order.push(idxs[cursors[fi]]);
                    cursors[fi] += 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }
    order
}

/// Keeps at most `cap` matches preferring definitions over code over imports over comments,
/// spreading evenly across files; returns kept matches in original order plus per-path omitted counts.
pub fn select_ranked_matches(
    pool: Vec<SearchMatch>,
    cap: usize,
) -> (Vec<SearchMatch>, Vec<(String, usize)>) {
    if pool.len() <= cap {
        return (pool, Vec::new());
    }
    let mut keep = vec![false; pool.len()];
    for index in ranked_match_prefix(&pool, cap) {
        keep[index] = true;
    }
    let mut omitted: HashMap<&str, usize> = HashMap::new();
    let mut omitted_order: Vec<&str> = Vec::new();
    for (i, m) in pool.iter().enumerate() {
        if !keep[i] {
            let e = omitted.entry(m.path.as_str()).or_insert_with(|| {
                omitted_order.push(m.path.as_str());
                0
            });
            *e += 1;
        }
    }
    let mut not_shown: Vec<(String, usize)> = omitted_order
        .into_iter()
        .map(|p| (p.to_string(), omitted[p]))
        .collect();
    not_shown.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let kept = pool
        .into_iter()
        .zip(keep)
        .filter_map(|(m, k)| k.then_some(m))
        .collect();
    (kept, not_shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sm(path: &str, line: usize, text: &str) -> SearchMatch {
        SearchMatch {
            path: path.into(),
            line,
            column: 1,
            text: text.into(),
            scope: None,
        }
    }

    #[test]
    fn rank_table() {
        let cases: [(&str, u8); 22] = [
            ("pub const A: u32 = 1;", 0),
            ("    pub(crate) async fn run() {", 0),
            ("pub(in crate::a) struct S;", 0),
            ("export const X = 1;", 0),
            ("export default function foo() {}", 0),
            ("def handler(a):", 0),
            ("class Foo:", 0),
            ("#define MAX 4", 0),
            ("#[derive(Debug)]", 1),
            ("let x = quota();", 1),
            ("    self.quota += 1;", 1),
            ("use crate::quota;", 2),
            ("pub use a::b;", 2),
            ("import os", 2),
            ("from a import b", 2),
            ("#include <x.h>", 2),
            ("/// doc quota", 3),
            ("// quota", 3),
            ("# comment", 3),
            (" * quota", 3),
            ("/* quota */", 3),
            ("-- sql comment", 3),
        ];
        for (text, want) in cases {
            assert_eq!(match_line_rank(text), want, "{text}");
        }
    }

    #[test]
    fn selection_prefers_definitions_and_keeps_order() {
        let mut pool: Vec<SearchMatch> = (1..=30).map(|i| sm("a.rs", i, "// quota note")).collect();
        pool.push(sm("b.rs", 1, "pub const QUOTA_A: u32 = 1;"));
        pool.push(sm("b.rs", 2, "pub const QUOTA_B: u32 = 2;"));
        let (kept, not_shown) = select_ranked_matches(pool, 10);
        assert_eq!(kept.len(), 10);
        assert_eq!(kept.iter().filter(|m| m.path == "b.rs").count(), 2);
        assert!(
            kept.windows(2)
                .all(|w| (&w[0].path, w[0].line) <= (&w[1].path, w[1].line))
        );
        assert_eq!(not_shown, vec![("a.rs".to_string(), 22)]);
    }

    #[test]
    fn ranked_indices_are_a_permutation_whose_prefix_is_the_selection() {
        let mut pool: Vec<SearchMatch> = (1..=6).map(|i| sm("a.rs", i, "// quota note")).collect();
        pool.push(sm("b.rs", 1, "use crate::quota;"));
        pool.push(sm("b.rs", 2, "pub const QUOTA_B: u32 = 2;"));
        pool.push(sm("c.rs", 1, "let x = quota();"));
        pool.push(sm("c.rs", 2, "pub fn quota() {}"));
        let order = ranked_match_indices(&pool);
        assert_eq!(order, vec![7, 9, 8, 6, 0, 1, 2, 3, 4, 5]);
        for cap in 1..pool.len() {
            let (kept, _) = select_ranked_matches(pool.clone(), cap);
            let mut want: Vec<usize> = order[..cap].to_vec();
            want.sort_unstable();
            let got: Vec<(&str, usize)> = kept.iter().map(|m| (m.path.as_str(), m.line)).collect();
            let want: Vec<(&str, usize)> = want
                .iter()
                .map(|&i| (pool[i].path.as_str(), pool[i].line))
                .collect();
            assert_eq!(got, want, "cap {cap}");
        }
    }

    #[test]
    fn small_pool_is_untouched() {
        let pool = vec![sm("a.rs", 1, "x"), sm("a.rs", 2, "y")];
        let (kept, not_shown) = select_ranked_matches(pool, 5);
        assert_eq!(kept.len(), 2);
        assert!(not_shown.is_empty());
    }

    #[test]
    fn production_definitions_and_code_outrank_tests_and_readme_under_cap() {
        let mut pool = Vec::new();
        for i in 1..=6 {
            pool.push(sm("README.md", i, "read_slices_dedup_unlocked docs"));
        }
        for i in 1..=6 {
            pool.push(sm(
                "crates/olem-host/src/engine/tests.rs",
                i,
                "fn test_read_slices_dedup_unlocked() {}",
            ));
        }
        let mut in_mod_test = sm(
            "crates/olem-host/src/engine/explore.rs",
            900,
            "fn unit_test_dedup() {}",
        );
        in_mod_test.scope = Some(olem_proto::MatchScope {
            name: "tests::unit_test_dedup".into(),
            start_line: 900,
            end_line: 910,
        });
        pool.push(in_mod_test);
        pool.push(sm(
            "crates/olem-host/src/engine/explore.rs",
            522,
            "pub(super) fn read_slices_dedup_unlocked(&self) {",
        ));
        pool.push(sm(
            "crates/olem-host/src/engine/explore.rs",
            710,
            "let hit = s.start_line <= start_l;",
        ));

        let (kept, not_shown) = select_ranked_matches(pool, 3);
        assert_eq!(kept.len(), 3);
        assert!(
            kept.iter().any(|m| m.path.ends_with("explore.rs") && m.line == 522),
            "production definition must survive cap: {kept:?}"
        );
        assert!(
            kept.iter().any(|m| m.path.ends_with("explore.rs") && m.line == 710),
            "production body code must survive cap ahead of tests/README: {kept:?}"
        );
        assert!(
            !kept.iter().any(|m| m.path == "README.md"),
            "README.md must not crowd out production or test code: {kept:?}"
        );
        assert!(not_shown.iter().any(|(p, _)| p == "README.md"));
    }
}
