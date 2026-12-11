use olem_proto::SearchMatch;
use serde_json::Value;
use std::collections::HashSet;

/// Builds compact `(system_prompt, user_prompt)` for WarpGrep candidate match pruning.
/// Callers MUST redact secrets in `matches` before calling this function!
pub fn build_warpgrep_prompt(pattern: &str, matches: &[SearchMatch]) -> (String, String) {
    let system_prompt = "You are WarpGrep, a high-precision code search pruner. Given a query pattern and numbered matches, return ONLY a JSON array of 0-based indices for the truly relevant matches (e.g. [0, 2]).";
    let mut user = format!("Query: `{pattern}`\nCandidates:\n");
    for (idx, m) in matches.iter().enumerate() {
        let preview: String = m.text.trim().chars().take(120).collect();
        user.push_str(&format!("[{idx}] {}:{}: {preview}\n", m.path, m.line));
    }
    (system_prompt.to_string(), user)
}

/// Parses sidecar response (`[0, 2]`, `{"keep": [0, 2]}`, or fenced JSON) into valid unique indices.
pub fn parse_warpgrep_kept_indices(raw: &str, total: usize) -> Option<Vec<usize>> {
    let cleaned = strip_code_fence(raw.trim());
    let candidate_json = if let Ok(v) = serde_json::from_str::<Value>(cleaned) {
        Some(v)
    } else if let (Some(l), Some(r)) = (cleaned.find('['), cleaned.rfind(']')) {
        (l <= r)
            .then(|| serde_json::from_str::<Value>(&cleaned[l..=r]).ok())
            .flatten()
    } else {
        None
    }?;

    let arr = match candidate_json {
        Value::Array(a) => a,
        Value::Object(ref map) => map
            .get("keep")
            .or_else(|| map.get("indices"))
            .and_then(Value::as_array)
            .cloned()?,
        _ => return None,
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        if let Some(n) = item.as_u64() {
            let idx = n as usize;
            if idx < total && seen.insert(idx) {
                out.push(idx);
            }
        }
    }
    Some(out)
}

/// Filters `matches` down to the indices approved by WarpGrep.
pub fn prune_matches_by_indices(matches: Vec<SearchMatch>, kept: &[usize]) -> Vec<SearchMatch> {
    let kept_set: HashSet<usize> = kept.iter().copied().collect();
    matches
        .into_iter()
        .enumerate()
        .filter_map(|(i, m)| kept_set.contains(&i).then_some(m))
        .collect()
}

fn strip_code_fence(s: &str) -> &str {
    if let Some(after) = s.strip_prefix("```")
        && let Some(nl) = after.find('\n')
    {
        let body = &after[nl + 1..];
        if let Some(end) = body.rfind("```") {
            return body[..end].trim();
        }
    }
    s
}
