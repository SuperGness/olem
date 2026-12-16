use olem_proto::SearchMatch;
use std::collections::{HashMap, HashSet, VecDeque};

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
    let fname = norm
        .rsplit('/')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase();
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
    name.split("::").any(|seg| matches!(seg, "tests" | "test"))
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
    if crate::map::is_aux_or_archive_rel(&m.path)
        || crate::map::is_agent_host_config_rel(&m.path)
        || is_doc_or_prose_path(&m.path)
    {
        2
    } else if is_test_or_bench_match(m) {
        1
    } else {
        0
    }
}

pub fn ranked_match_indices(pool: &[SearchMatch]) -> Vec<usize> {
    ranked_match_prefix_with_inline_tests(pool, &[], pool.len())
}

fn ranked_match_prefix_with_inline_tests(
    pool: &[SearchMatch],
    is_inline_test: &[bool],
    limit: usize,
) -> Vec<usize> {
    const TIER_COUNT: usize = 13;
    let limit = limit.min(pool.len());
    if limit == 0 {
        return Vec::new();
    }

    // Link matches by file and record the first match of each file in input order.
    let end = pool.len();
    let mut next = vec![end; pool.len()];
    let mut file_heads = Vec::new();
    let mut file_tails = HashMap::new();
    for (index, m) in pool.iter().enumerate() {
        if let Some(previous) = file_tails.insert(m.path.as_str(), index) {
            next[previous] = index;
        } else {
            file_heads.push(index);
        }
    }

    // Split each file's links by tier and enqueue its first match in each tier.
    let mut tiers: [VecDeque<usize>; TIER_COUNT] = Default::default();
    for mut index in file_heads {
        let mut tier_tails = [end; TIER_COUNT];
        let mut seen_code_lines: HashSet<&str> = HashSet::new();
        while index != end {
            let m = &pool[index];
            let band = match match_locality_band(m) {
                0 if is_inline_test.get(index).copied().unwrap_or(false) => 1,
                b => b,
            };
            let line_rank = match_line_rank(&m.text);
            let is_dup_code = line_rank == 1 && {
                let t = m.text.trim();
                t.len() >= 4 && !seen_code_lines.insert(t)
            };
            let tier = if is_dup_code {
                TIER_COUNT - 1
            } else {
                usize::from(band * 4 + line_rank)
            };
            let next_in_file = std::mem::replace(&mut next[index], end);
            let previous = std::mem::replace(&mut tier_tails[tier], index);
            if previous == end {
                tiers[tier].push_back(index);
            } else {
                next[previous] = index;
            }
            index = next_in_file;
        }
    }

    let mut order = Vec::with_capacity(limit);
    for mut tier in tiers {
        while let Some(index) = tier.pop_front() {
            order.push(index);
            if order.len() == limit {
                return order;
            }
            if next[index] != end {
                tier.push_back(next[index]);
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
    select_ranked_matches_with_inline_tests(pool, &[], cap)
}

/// Like [`select_ranked_matches`], additionally demoting matches marked as inline tests
/// (e.g., Rust `#[cfg(test)] mod tests` blocks) from production band 0 to test band 1
/// even when `SearchMatch::scope` has not yet been populated.
pub fn select_ranked_matches_with_inline_tests(
    pool: Vec<SearchMatch>,
    is_inline_test: &[bool],
    cap: usize,
) -> (Vec<SearchMatch>, Vec<(String, usize)>) {
    if pool.len() <= cap {
        return (pool, Vec::new());
    }
    let mut keep = vec![false; pool.len()];
    for index in ranked_match_prefix_with_inline_tests(&pool, is_inline_test, cap) {
        keep[index] = true;
    }
    let mut omitted: HashMap<&str, usize> = HashMap::new();
    for (i, m) in pool.iter().enumerate() {
        if !keep[i] {
            *omitted.entry(m.path.as_str()).or_default() += 1;
        }
    }
    let mut not_shown: Vec<(String, usize)> = omitted
        .into_iter()
        .map(|(path, count)| (path.to_owned(), count))
        .collect();
    not_shown.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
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

    #[test]
    fn ranking_rotates_files_in_first_seen_order_within_each_tier() {
        let entries = [
            ("src/z.rs", "// note"),
            ("src/a.rs", "fn a_first() {}"),
            ("src/m.rs", "fn m_first() {}"),
            ("src/a.rs", "fn a_second() {}"),
            ("src/z.rs", "fn z_first() {}"),
            ("src/z.rs", "fn z_second() {}"),
            ("docs/readme.md", "fn example() {}"),
            ("src/m.rs", "let m = 1;"),
            ("src/z.rs", "use crate::z;"),
            ("src/a.rs", "let a = 1;"),
            ("src/z.rs", "fn z_test() {}"),
            ("src/z.rs", "let z = 1;"),
            ("src/z.rs", "let z = 2;"),
            ("tests/helper.rs", "fn helper() {}"),
            ("src/a.rs", "use crate::a;"),
            ("src/z.rs", "fn z_third() {}"),
        ];
        let mut pool: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (path, text))| SearchMatch {
                path: (*path).to_owned(),
                line: entries.len() - index,
                column: 1,
                text: (*text).to_owned(),
                scope: None,
            })
            .collect();
        pool[10].scope = Some(olem_proto::MatchScope {
            name: "tests::z_test".into(),
            start_line: pool[10].line,
            end_line: pool[10].line,
        });
        let expected = [4, 1, 2, 5, 3, 15, 11, 9, 7, 12, 8, 14, 0, 10, 13, 6];
        assert_eq!(ranked_match_indices(&pool), expected);

        for cap in 0..=pool.len() + 1 {
            let (kept, omitted) = select_ranked_matches(pool.clone(), cap);
            let mut kept_indices = expected[..cap.min(pool.len())].to_vec();
            kept_indices.sort_unstable();
            let expected_lines: Vec<_> = kept_indices.iter().map(|&i| pool[i].line).collect();
            assert_eq!(
                kept.iter().map(|m| m.line).collect::<Vec<_>>(),
                expected_lines,
                "cap {cap}"
            );
            if cap == 6 {
                assert_eq!(
                    omitted,
                    [
                        ("src/z.rs".to_owned(), 5),
                        ("src/a.rs".to_owned(), 2),
                        ("docs/readme.md".to_owned(), 1),
                        ("src/m.rs".to_owned(), 1),
                        ("tests/helper.rs".to_owned(), 1),
                    ]
                );
            }
        }
    }

    #[test]
    fn inline_test_flags_demote_unscoped_test_definitions_below_production_code() {
        let pool = vec![
            SearchMatch {
                path: "src/a.rs".into(),
                line: 200,
                column: 1,
                text: "fn test_dedup_behavior() {}".into(),
                scope: None,
            },
            SearchMatch {
                path: "src/b.rs".into(),
                line: 10,
                column: 1,
                text: "let hit = lookup_dedup();".into(),
                scope: None,
            },
        ];
        let (kept, omitted) = select_ranked_matches_with_inline_tests(pool, &[true, false], 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, "src/b.rs");
        assert_eq!(omitted, vec![("src/a.rs".to_string(), 1)]);
    }

    #[test]
    fn duplicate_code_lines_within_same_file_demote_below_unique_matches_and_comments() {
        let pool = vec![
            SearchMatch {
                path: "src/worker.rs".into(),
                line: 10,
                column: 1,
                text: "    js_heap_peak_bytes: 0,".into(),
                scope: None,
            },
            SearchMatch {
                path: "src/worker.rs".into(),
                line: 20,
                column: 1,
                text: "    js_heap_peak_bytes: 0,".into(),
                scope: None,
            },
            SearchMatch {
                path: "src/worker.rs".into(),
                line: 30,
                column: 1,
                text: "    /// Default 500ms cooperative interrupt timeout".into(),
                scope: None,
            },
        ];
        let (kept, omitted) = select_ranked_matches(pool, 2);
        assert_eq!(
            kept.iter().map(|m| m.line).collect::<Vec<_>>(),
            vec![10, 30]
        );
        assert_eq!(omitted, vec![("src/worker.rs".to_string(), 1)]);
    }
}
