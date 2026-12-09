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
    let ranks: Vec<u8> = pool.iter().map(|m| match_line_rank(&m.text)).collect();
    let mut order = Vec::with_capacity(limit.min(pool.len()));
    'tiers: for tier in 0..=3u8 {
        let mut cursors = vec![0usize; file_order.len()];
        loop {
            let mut progressed = false;
            for (fi, path) in file_order.iter().enumerate() {
                if order.len() >= limit {
                    break 'tiers;
                }
                let idxs = &by_file[path];
                while cursors[fi] < idxs.len() && ranks[idxs[cursors[fi]]] != tier {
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
}
