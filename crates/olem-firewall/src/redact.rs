use crate::REDACTED_MARKER;
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::sync::OnceLock;

const SECRET_WORDS: &str = r"api[_-]?key|secret(?:[_-]?key)?|access[_-]?key|aws_secret_access_key|token|client[_-]?secret|password|passwd|pwd|salt|database_url|connection[_-]?string|conn[_-]?str|webhook[_-]?secret|signing[_-]?key|private[_-]?key|passphrase|encryption[_-]?key|session[_-]?(?:cookie|secret|key)|cookie[_-]?secret|credentials?";

struct Patterns {
    prefilter: Regex,
    pem_block: Regex,
    pem_truncated: Regex,
    url_credentials: Regex,
    direct_tokens: Vec<Regex>,
    auth_header: Regex,
    auth_digest: Regex,
    xml_element: Regex,
    xml_attr: Regex,
    cli_flag: Regex,
    cli_mysql: Regex,
    cli_curl: Regex,
    cli_sshpass: Regex,
    kv_secret: Regex,
    secret_word: Regex,
    yaml_key_line: Regex,
    rust_array_type: Regex,
}

fn patterns() -> &'static Patterns {
    static PATS: OnceLock<Patterns> = OnceLock::new();
    PATS.get_or_init(|| Patterns {
        prefilter: Regex::new(
            r"(?i)pass|pw|secret|token|key|salt|auth|cred|cookie|database_url|conn|bearer|sshpass|curl|mysql|://|-----BEGIN|AKIA|ASIA|eyJ|xox|gh[pousr]_|github_pat|npm_|SG\.|AIza|glpat|hooks\.slack|sk-|sk_|rk_",
        )
        .unwrap(),
        pem_block: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap(),
        pem_truncated: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[ \t]*\r?\n[ \t]*(?:[A-Za-z0-9+/]{8,}={0,2}|[A-Za-z0-9+/]{2,}={1,2})[ \t]*)*",
        )
        .unwrap(),
        url_credentials: Regex::new(
            r#"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@"'<>]*:)([^@\s/"'<>]{1,128})(@)"#,
        )
        .unwrap(),
        direct_tokens: vec![
            Regex::new(r"(?-u:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)xox[baprs]-[A-Za-z0-9-]{10,}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?-u:\b)")
                .unwrap(),
            Regex::new(r"(?i)(?-u:\b)Bearer\s+[A-Za-z0-9._~+/=-]{16,}").unwrap(),
            Regex::new(r"(?-u:\b)[sr]k_(?:live|test)_[A-Za-z0-9]{16,}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)AIza[0-9A-Za-z_-]{35,}").unwrap(),
            Regex::new(r"(?-u:\b)glpat-[A-Za-z0-9_-]{20,}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)").unwrap(),
            Regex::new(r"(?-u:\b)SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}").unwrap(),
            Regex::new(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+").unwrap(),
        ],
        auth_header: Regex::new(
            r#"(?i)(authorization["']?[ \t]*[:=][ \t]*["']?(?:Basic|Token)[ \t]+)([A-Za-z0-9+/=._~-]{6,})"#,
        )
        .unwrap(),
        auth_digest: Regex::new(
            r#"(?i)(authorization["']?[ \t]*[:=][ \t]*["']?Digest[ \t]+)([^"'\r\n]{6,})"#,
        )
        .unwrap(),
        xml_element: Regex::new(
            r"(<(?:[A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)(?:[ \t][^<>]*)?>)([^<>\r\n]+)(</[^<>]+>)",
        )
        .unwrap(),
        xml_attr: Regex::new(&format!(
            r#"(?i)(<[A-Za-z_][\w:.-]*[ \t][^<>]*?(?-u:\b)(?:key|name)[ \t]*=[ \t]*")([^"\r\n]*(?:{SECRET_WORDS})[^"\r\n]*)("[^<>]*?(?-u:\b)value[ \t]*=[ \t]*")([^"\r\n]*)(")"#
        ))
        .unwrap(),
        cli_flag: Regex::new(
            r#"(?i)(--[A-Za-z0-9-]*?(?:password|passwd|passphrase|token|secret|api-key|apikey)[ \t]+)("[^"\r\n]{3,}"|'[^'\r\n]{3,}'|[^\s"']{4,})"#,
        )
        .unwrap(),
        cli_mysql: Regex::new(
            r#"(?i)((?-u:\b)(?:mysql|mysqldump|mysqladmin)(?-u:\b)[^\n]*?[ \t]-p)([^\s"'<$-][^\s"']*)"#,
        )
        .unwrap(),
        cli_curl: Regex::new(
            r#"(?i)((?-u:\b)curl(?-u:\b)[^\n]*?[ \t](?:-u|--user)[ \t=]+["']?[^\s:"'$<]+:)([^\s"'$<][^\s"']*)"#,
        )
        .unwrap(),
        cli_sshpass: Regex::new(
            r#"(?i)((?-u:\b)sshpass(?-u:\b)[^\n]*?[ \t]-p[ \t]*)("[^"\r\n]+"|'[^'\r\n]+'|[^\s"'$<-][^\s"']*)"#,
        )
        .unwrap(),
        kv_secret: Regex::new(&format!(
            r#"(?i)(["']?)((?-u:\b)[A-Za-z0-9_.-]{{0,48}}?(?:{SECRET_WORDS})[A-Za-z0-9_.-]{{0,32}}|(?-u:\b)(?:auth|_auth|pw|pass))(["']?\]?)([ \t]*(?::=|=>|=|:)[ \t]*)("[^"\r\n]{{3,}}"|'[^'\r\n]{{3,}}'|\[[^\]\r\n]*\]|([^\s"',;#()\[\]{{}}<>`]{{4,}})([^\s,;)}}\]"'`]*))"#
        ))
        .unwrap(),
        secret_word: Regex::new(&format!(r"(?i)^[A-Za-z0-9_.-]*(?:{SECRET_WORDS})[A-Za-z0-9_.-]*$"))
            .unwrap(),
        yaml_key_line: Regex::new(
            r#"^([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?:[ \t]*([|>][+\-0-9]*)?[ \t]*(?:#.*)?$"#,
        )
        .unwrap(),
        rust_array_type: Regex::new(
            r"^\[\s*[A-Za-z_][A-Za-z0-9_:<>&' ]*;\s*[A-Za-z0-9_:]+\s*\]$",
        )
        .unwrap(),
    })
}

fn key_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
        prev_lower = c.is_ascii_lowercase();
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

const TOKEN_SUFFIX_WORDS: &[&str] = &[
    "count",
    "reduction",
    "budget",
    "limit",
    "usage",
    "prefix",
    "suffix",
    "type",
    "kind",
    "len",
    "length",
    "size",
    "idx",
    "index",
    "pos",
    "start",
    "end",
    "stream",
    "tree",
    "cost",
    "rate",
    "ratio",
    "estimate",
];
const TOKEN_PREFIX_WORDS: &[&str] = &[
    "per",
    "num",
    "n",
    "max",
    "min",
    "cancel",
    "cancellation",
    "next",
    "prev",
    "peek",
    "current",
    "cur",
    "first",
    "last",
    "lookahead",
    "eof",
    "start",
    "end",
];
const SECRET_SUFFIX_WORDS: &[&str] = &[
    "name", "arn", "ref", "path", "version", "type", "store", "manager", "keyref",
];
const PASSWORD_SUFFIX_WORDS: &[&str] = &[
    "field",
    "input",
    "label",
    "placeholder",
    "policy",
    "length",
    "min",
    "max",
    "required",
    "prompt",
    "hint",
    "strength",
    "regex",
    "pattern",
    "rule",
    "rules",
];

fn has_strong_secret_word(lower: &str) -> bool {
    [
        "secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "apikey",
        "api_key",
        "api-key",
        "private_key",
        "private-key",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

fn word_rule(words: &[String], anchor: &str, before: &[&str], after: &[&str]) -> bool {
    let Some(pos) = words.iter().position(|w| w == anchor) else {
        return false;
    };
    words[..pos].iter().any(|w| before.contains(&w.as_str()))
        || words[pos + 1..].iter().any(|w| after.contains(&w.as_str()))
}

fn is_non_secret_key_name(raw_key: &str) -> bool {
    let raw_key = raw_key.trim_matches(&['"', '\''][..]);
    let key = raw_key.to_ascii_lowercase();
    if !has_strong_secret_word(&key)
        && (key.contains("tokens")
            || key.contains("tokenize")
            || key.contains("token_count")
            || key.contains("token_reduction")
            || key.contains("token_budget")
            || key.contains("token_limit")
            || key.ends_with("_token_ms")
            || key == "max_token"
            || key == "min_token"
            || key == "cancel_token"
            || key == "cancellation_token")
    {
        return true;
    }
    let words = key_words(raw_key);
    word_rule(&words, "token", TOKEN_PREFIX_WORDS, TOKEN_SUFFIX_WORDS)
        || word_rule(&words, "secret", &[], SECRET_SUFFIX_WORDS)
        || word_rule(&words, "password", &[], PASSWORD_SUFFIX_WORDS)
}

fn is_non_secret_code_token(raw_key: &str, sep: &str, raw_val: &str) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let inner = trimmed[1..trimmed.len().saturating_sub(1)].trim();
        return inner.is_empty()
            || inner == REDACTED_MARKER
            || inner.chars().all(|c| matches!(c, '.' | '*' | '\u{2026}'));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true"
            | "false"
            | "null"
            | "none"
            | "undefined"
            | "string"
            | "number"
            | "boolean"
            | "usize"
            | "isize"
            | "u64"
            | "i64"
            | "u32"
            | "i32"
            | "u16"
            | "i16"
            | "u8"
            | "i8"
            | "f64"
            | "f32"
            | "bool"
            | "bytes"
            | "str"
            | "&str"
    ) {
        return true;
    }
    let key_lower = raw_key.trim_matches(&['"', '\''][..]).to_ascii_lowercase();
    if key_lower.contains("token")
        && !key_lower.contains("password")
        && !key_lower.contains("secret")
        && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return true;
    }
    if lower.starts_with("process.env")
        || lower.starts_with("os.environ")
        || lower.starts_with("os.getenv")
        || lower.starts_with("std::env")
        || lower.starts_with("env::")
        || lower.starts_with("self.")
        || lower.starts_with("opts.")
        || lower.starts_with("cfg.")
    {
        return true;
    }
    if sep.contains(':')
        && matches!(
            trimmed,
            "String"
                | "Option"
                | "Vec"
                | "Box"
                | "Arc"
                | "Rc"
                | "Cow"
                | "Path"
                | "PathBuf"
                | "OsStr"
                | "OsString"
                | "Bytes"
                | "Secret"
                | "SecretString"
                | "Zeroizing"
                | "Duration"
                | "Instant"
                | "Result"
                | "Error"
                | "Value"
                | "Object"
                | "Any"
        )
    {
        return true;
    }
    false
}

fn is_identifier(seg: &str) -> bool {
    let mut chars = seg.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_dotted_identifier_path(val: &str) -> bool {
    val.contains('.')
        && val.split('.').all(|seg| {
            is_identifier(seg)
                && seg.len() <= 30
                && !(seg.chars().any(|c| c.is_ascii_uppercase())
                    && seg.chars().any(|c| c.is_ascii_digit()))
        })
        && val
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
}

fn is_identifier_like_value(val: &str) -> bool {
    let mut chars = val.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
}

fn follows_as_call_path_or_generic(rest_after: &str) -> bool {
    if rest_after.starts_with('(') || rest_after.starts_with("::") || rest_after.starts_with("!(") {
        return true;
    }
    let Some(generic) = rest_after.strip_prefix('<') else {
        return false;
    };
    match generic.find('>') {
        Some(end) => !generic[end + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric()),
        None => true,
    }
}

fn is_variable_reference(val: &str) -> bool {
    if let Some(name) = val.strip_prefix('$') {
        let name = name
            .strip_prefix('{')
            .and_then(|n| n.strip_suffix('}'))
            .unwrap_or(name);
        return is_identifier(name);
    }
    val.len() > 2
        && val.starts_with('%')
        && val.ends_with('%')
        && is_identifier(&val[1..val.len() - 1])
}

fn is_camel_case_identifier(val: &str) -> bool {
    val.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && val.chars().all(|c| c.is_ascii_alphanumeric())
        && val.chars().any(|c| c.is_ascii_lowercase())
}

fn kv_should_skip(pats: &Patterns, key: &str, sep: &str, val: &str, rest_after: &str) -> bool {
    if val.contains(REDACTED_MARKER)
        || is_non_secret_key_name(key)
        || is_non_secret_code_token(key, sep, val)
    {
        return true;
    }
    let sep_trim = sep.trim();
    let quoted = val.starts_with('"') || val.starts_with('\'');
    let key_lower = key.to_ascii_lowercase();
    if matches!(key_lower.as_str(), "auth" | "_auth" | "pw" | "pass") && !quoted {
        return true;
    }
    if val.starts_with('=') || (sep_trim == ":" && val.starts_with(':')) {
        return true;
    }
    if val.starts_with('[') {
        let inner = val[1..val.len() - 1].trim();
        return inner.is_empty() || pats.rust_array_type.is_match(val);
    }
    if matches!(key_lower.as_str(), "credential" | "credentials") {
        let bare = val.trim_matches(&['"', '\''][..]).to_ascii_lowercase();
        if matches!(
            bare.as_str(),
            "include" | "omit" | "same-origin" | "true" | "false" | "null" | "none"
        ) {
            return true;
        }
    }
    if quoted {
        return false;
    }
    if is_identifier_like_value(val) && follows_as_call_path_or_generic(rest_after) {
        return true;
    }
    let stripped = val
        .trim_start_matches(['&', '*'])
        .strip_prefix("mut ")
        .unwrap_or_else(|| val.trim_start_matches(['&', '*']));
    if is_dotted_identifier_path(stripped)
        || stripped.eq_ignore_ascii_case(key_lower.trim_matches(&['"', '\''][..]))
        || is_variable_reference(stripped)
    {
        return true;
    }
    if sep_trim == ":" && is_camel_case_identifier(val) {
        let next = rest_after.trim_start_matches([' ', '\t']).chars().next();
        if next.is_some_and(|c| matches!(c, ',' | '>' | ';' | '{' | ')' | '=')) {
            return true;
        }
    }
    false
}

fn replace_regex<'a>(
    rx: &Regex,
    cur: Cow<'a, str>,
    f: impl FnMut(&Captures) -> String,
) -> Cow<'a, str> {
    match rx.replace_all(&cur, f) {
        Cow::Owned(s) => Cow::Owned(s),
        Cow::Borrowed(_) => cur,
    }
}

fn replace_regex_lazy<'a>(
    rx: &Regex,
    cur: Cow<'a, str>,
    mut f: impl FnMut(&Captures) -> Option<String>,
) -> Cow<'a, str> {
    let text: &str = &cur;
    let mut out: Option<String> = None;
    let mut last_end = 0usize;
    for caps in rx.captures_iter(text) {
        let m = caps.get(0).unwrap();
        if let Some(rep) = f(&caps) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_end..m.start()]);
            buf.push_str(&rep);
            last_end = m.end();
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&text[last_end..]);
            Cow::Owned(buf)
        }
        None => cur,
    }
}

fn marker_with_lines(matched: &str, keep_lines: bool) -> String {
    if keep_lines {
        let n = matched.bytes().filter(|&b| b == b'\n').count();
        format!("{REDACTED_MARKER}{}", "\n".repeat(n))
    } else {
        REDACTED_MARKER.to_string()
    }
}

fn split_diff_prefix(diff_mode: bool, s: &str) -> (&str, &str) {
    if diff_mode && s.starts_with(['+', '-', ' ']) {
        s.split_at(1)
    } else {
        ("", s)
    }
}

#[derive(Default, Clone, Copy)]
struct YamlBlock {
    key: Option<(usize, bool)>,
}

impl YamlBlock {
    fn payload<'a>(&mut self, body: &'a str) -> Option<(&'a str, bool, &'a str)> {
        let trimmed = body.trim_start();
        if let Some((key_indent, has_indicator)) = self.key {
            if trimmed.is_empty() && has_indicator {
                return None;
            }
            let indent_str = &body[..body.len() - trimmed.len()];
            let indent = indent_str.chars().count();
            let is_item = trimmed == "-" || trimmed.starts_with("- ");
            let payload = if is_item {
                trimmed[1..].trim_start()
            } else {
                trimmed
            };
            let in_block =
                indent > key_indent || (!has_indicator && is_item && indent >= key_indent);
            if !trimmed.is_empty()
                && in_block
                && (has_indicator
                    || !(payload.contains(": ") || payload.ends_with([':', ',', ';', '(', '{'])))
            {
                return Some((indent_str, is_item, payload));
            }
            self.key = None;
        }
        let pats = patterns();
        if let Some(caps) = pats.yaml_key_line.captures(body)
            && pats.secret_word.is_match(&caps[2])
            && !is_non_secret_key_name(&caps[2])
        {
            self.key = Some((caps[1].chars().count(), caps.get(3).is_some()));
        }
        None
    }
}

fn redact_yaml_blocks<'a>(input: Cow<'a, str>, count: &mut usize) -> Cow<'a, str> {
    let diff_mode = input
        .lines()
        .any(|l| l.starts_with("@@ -") && l[4..].contains(" +") && l.contains(" @@"));
    let mut block = YamlBlock::default();
    let mut out: Option<String> = None;
    let mut offset = 0;
    for line in input.split_inclusive('\n') {
        let full_body = line.trim_end_matches(['\r', '\n']);
        let eol = &line[full_body.len()..];
        let (diff_prefix, body) = split_diff_prefix(diff_mode, full_body);
        if let Some((indent, is_item, payload)) = block.payload(body)
            && payload != REDACTED_MARKER
        {
            let out = out.get_or_insert_with(|| input[..offset].to_string());
            out.push_str(diff_prefix);
            out.push_str(indent);
            if is_item {
                out.push_str("- ");
            }
            out.push_str(REDACTED_MARKER);
            out.push_str(eol);
            *count += 1;
        } else if let Some(out) = &mut out {
            out.push_str(line);
        }
        offset += line.len();
    }
    out.map(Cow::Owned).unwrap_or(input)
}

fn redact_core(input: &str, keep_lines: bool) -> (Cow<'_, str>, usize) {
    let pats = patterns();
    if !pats.prefilter.is_match(input) {
        return (Cow::Borrowed(input), 0);
    }
    let mut count = 0usize;
    let mut cur: Cow<str> = Cow::Borrowed(input);

    cur = replace_regex(&pats.pem_block, cur, |c| {
        count += 1;
        marker_with_lines(&c[0], keep_lines)
    });
    cur = replace_regex(&pats.pem_truncated, cur, |c| {
        count += 1;
        marker_with_lines(&c[0], keep_lines)
    });
    cur = replace_regex_lazy(&pats.url_credentials, cur, |caps| {
        if caps[2].contains(REDACTED_MARKER) {
            None
        } else {
            count += 1;
            Some(format!("{}{}{}", &caps[1], REDACTED_MARKER, &caps[3]))
        }
    });
    for rx in &pats.direct_tokens {
        cur = replace_regex(rx, cur, |_| {
            count += 1;
            REDACTED_MARKER.to_string()
        });
    }
    cur = replace_regex(&pats.auth_header, cur, |caps| {
        count += 1;
        format!("{}{}", &caps[1], REDACTED_MARKER)
    });
    cur = replace_regex_lazy(&pats.auth_digest, cur, |caps| {
        if caps[2].contains(REDACTED_MARKER) {
            None
        } else {
            count += 1;
            Some(format!("{}{}", &caps[1], REDACTED_MARKER))
        }
    });

    cur = replace_regex_lazy(&pats.xml_element, cur, |caps| {
        let local = &caps[2];
        let value = caps[3].trim();
        let closing_ok = caps[4]
            .to_ascii_lowercase()
            .contains(&local.to_ascii_lowercase());
        if !closing_ok
            || !pats.secret_word.is_match(local)
            || is_non_secret_key_name(local)
            || value.is_empty()
            || value.contains(REDACTED_MARKER)
            || value.starts_with(['$', '%', '{'])
        {
            return None;
        }
        count += 1;
        Some(format!("{}{}{}", &caps[1], REDACTED_MARKER, &caps[4]))
    });
    cur = replace_regex_lazy(&pats.xml_attr, cur, |caps| {
        let value = caps[4].trim();
        if is_non_secret_key_name(&caps[2])
            || value.is_empty()
            || value.contains(REDACTED_MARKER)
            || value.starts_with(['$', '%', '{'])
        {
            return None;
        }
        count += 1;
        Some(format!(
            "{}{}{}{}{}",
            &caps[1], &caps[2], &caps[3], REDACTED_MARKER, &caps[5]
        ))
    });

    cur = replace_regex_lazy(&pats.cli_flag, cur, |caps| {
        let val = &caps[2];
        let first = val.trim_start_matches(['"', '\'']);
        if first.starts_with(['-', '$', '<']) || val.contains(REDACTED_MARKER) {
            return None;
        }
        count += 1;
        Some(format!("{}{}", &caps[1], REDACTED_MARKER))
    });
    for rx in [&pats.cli_mysql, &pats.cli_curl, &pats.cli_sshpass] {
        cur = replace_regex_lazy(rx, cur, |caps| {
            if caps[2].contains(REDACTED_MARKER) {
                return None;
            }
            count += 1;
            Some(format!("{}{}", &caps[1], REDACTED_MARKER))
        });
    }

    let kv_result = {
        let text: &str = &cur;
        let mut kv_count = 0usize;
        let mut out: Option<String> = None;
        let mut last_end = 0usize;
        for caps in pats.kv_secret.captures_iter(text) {
            let value = caps.get(6).unwrap_or_else(|| caps.get(5).unwrap());
            let rest_after = &text[value.end()..];
            let key = &caps[2];
            if kv_should_skip(pats, key, &caps[4], value.as_str(), rest_after) {
                continue;
            }
            let m = caps.get(0).unwrap();
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_end..m.start()]);
            buf.push_str(&caps[1]);
            buf.push_str(key);
            buf.push_str(&caps[3]);
            buf.push_str(&caps[4]);
            buf.push_str(REDACTED_MARKER);
            last_end = m.end();
            kv_count += 1;
        }
        out.map(|mut buf| {
            buf.push_str(&text[last_end..]);
            (buf, kv_count)
        })
    };
    if let Some((s, n)) = kv_result {
        count += n;
        cur = Cow::Owned(s);
    }

    cur = redact_yaml_blocks(cur, &mut count);
    (cur, count)
}

/// Borrow-preserving [`redact_secrets`] that avoids allocating a `String` when no secret matches.
pub fn redact_secrets_cow(input: &str) -> (Cow<'_, str>, usize) {
    redact_core(input, false)
}

/// Borrow-preserving [`redact_secrets_keep_lines`] that avoids allocating a `String` when no secret matches.
pub fn redact_secrets_keep_lines_cow(input: &str) -> (Cow<'_, str>, usize) {
    redact_core(input, true)
}

/// Redacts private keys, URL credentials, cloud AK/SK, API tokens, JWTs, and credential assignments.
pub fn redact_secrets(input: &str) -> (String, usize) {
    let (out, count) = redact_core(input, false);
    (out.into_owned(), count)
}

/// Same detection as [`redact_secrets`], but multi-line matches keep their newline count so the
/// output has exactly as many lines as the input.
pub fn redact_secrets_keep_lines(input: &str) -> (String, usize) {
    let (out, count) = redact_core(input, true);
    (out.into_owned(), count)
}

/// Redacts a sequence of independent text lines as one document (so multi-line secrets are
/// caught), returning one output string per input line.
pub fn redact_line_texts<S: AsRef<str>>(lines: &[S]) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let joined = lines
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join("\n");
    let (safe, count) = redact_secrets_keep_lines_cow(&joined);
    if count == 0 {
        return lines.iter().map(|l| l.as_ref().to_string()).collect();
    }
    let safe_lines: Vec<&str> = safe.split('\n').collect();
    if safe_lines.len() == lines.len() {
        safe_lines.into_iter().map(str::to_string).collect()
    } else {
        lines.iter().map(|l| redact_secrets(l.as_ref()).0).collect()
    }
}

/// Re-redacts a match line using up to `context` preceding file lines, so values that belong to
/// a multi-line secret (YAML block scalars, list items) are caught. Returns the replacement text
/// only when the context-aware pass changes the line.
pub fn redact_line_in_context<S: AsRef<str>>(
    lines: &[S],
    line_no: usize,
    context: usize,
) -> Option<String> {
    if line_no == 0 || line_no > lines.len() {
        return None;
    }
    let start = line_no.saturating_sub(context + 1);
    let mut window = String::new();
    for (i, line) in lines[start..line_no].iter().enumerate() {
        if i > 0 {
            window.push('\n');
        }
        window.push_str(line.as_ref());
    }
    let (redacted, count) = redact_secrets_keep_lines_cow(&window);
    if count == 0 {
        return None;
    }
    let last = redacted.rsplit('\n').next()?;
    (last != lines[line_no - 1].as_ref()).then(|| last.to_string())
}

/// Applies [`redact_secrets`] to every string leaf (never object keys), returning the redaction count.
pub fn redact_json_strings(value: &mut serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => {
            let (out, n) = redact_core(s, false);
            if n > 0 {
                *s = out.into_owned();
            }
            n
        }
        serde_json::Value::Array(items) => items.iter_mut().map(redact_json_strings).sum(),
        serde_json::Value::Object(map) => map.values_mut().map(redact_json_strings).sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POSITIVE_SINGLE: &[(&str, &str)] = &[
        (r#"password := "LEAK_go_walrus_01""#, "LEAK_go_walrus_01"),
        (
            r#"os.environ["DB_PASSWORD"] = "LEAK_subscript_02""#,
            "LEAK_subscript_02",
        ),
        (
            "config['api_key'] = 'LEAK_subscript_03'",
            "LEAK_subscript_03",
        ),
        (r#""password" => "LEAK_rocket_04""#, "LEAK_rocket_04"),
        (":password => 'LEAK_rocket_05'", "LEAK_rocket_05"),
        ("<password>LEAK_xml_06</password>", "LEAK_xml_06"),
        ("<db:Password>LEAK_xml_07</db:Password>", "LEAK_xml_07"),
        (r#"<add key="ApiKey" value="LEAK_xml_08"/>"#, "LEAK_xml_08"),
        (
            r#"<property name="db.password" value="LEAK_xml_09"/>"#,
            "LEAK_xml_09",
        ),
        (
            r#"<connection password="LEAK_xmlattr_10" user="x"/>"#,
            "LEAK_xmlattr_10",
        ),
        ("mysql -u root -pLEAK_mysql_11 mydb", "LEAK_mysql_11"),
        ("mysqldump -uroot -pLEAK_mysql_12 db", "LEAK_mysql_12"),
        (
            "curl -u admin:LEAK_curl_13 https://example.com",
            "LEAK_curl_13",
        ),
        (
            "curl --user admin:LEAK_curl_14 https://example.com",
            "LEAK_curl_14",
        ),
        ("tool --password LEAK_cli_15 --verbose", "LEAK_cli_15"),
        ("tool --api-key LEAK_cli_16", "LEAK_cli_16"),
        (r#"tool --token "LEAK_cli_17""#, "LEAK_cli_17"),
        ("sshpass -p LEAK_sshpass_18 ssh host", "LEAK_sshpass_18"),
        ("PASSPHRASE=LEAK_passphrase_19", "LEAK_passphrase_19"),
        ("ENCRYPTION_KEY=LEAK_enc_20", "LEAK_enc_20"),
        (
            "STRIPE=sk_live_4eC39HqLyjWDarjtT1zdp7dc",
            "4eC39HqLyjWDarjtT1zdp7dc",
        ),
        (
            "maps: AIzaSyA1234567890abcdefghijklmnopqrstuvw",
            "SyA1234567890abcdefghijklmnopqrstuvw",
        ),
        ("GITLAB=glpat-ABCDEFGHIJKLMNOPQRST", "ABCDEFGHIJKLMNOPQRST"),
        (
            "npm_abcdefghijklmnopqrstuvwxyz0123456789",
            "abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "Authorization: Basic dXNlcjpMRUFLX2Jhc2ljXzIx",
            "dXNlcjpMRUFLX2Jhc2ljXzIx",
        ),
        (
            r#""Authorization": "Basic dXNlcjpMRUFLX2Jhc2ljXzIy""#,
            "dXNlcjpMRUFLX2Jhc2ljXzIy",
        ),
        (r#"session_cookie = "LEAK_cookie_23""#, "LEAK_cookie_23"),
        (r#"credentials: "LEAK_cred_24""#, "LEAK_cred_24"),
        (r#""auth": "LEAK_auth_25""#, "LEAK_auth_25"),
        (r#"pw = "LEAK_pw_26""#, "LEAK_pw_26"),
        (
            r#"passwords: ["LEAK_list_27", "LEAK_list_28"]"#,
            "LEAK_list_27",
        ),
        (
            "api_tokens_secret: [LEAK_list_29, LEAK_list_30]",
            "LEAK_list_29",
        ),
        ("DB_PASSWORD=LEAK_env_31", "LEAK_env_31"),
        (r#"db_password = "LEAK_toml_32""#, "LEAK_toml_32"),
        (r#""client_secret":"LEAK_json_33""#, "LEAK_json_33"),
        (r#""apiKey": "LEAK_json_34""#, "LEAK_json_34"),
        ("GITHUB_TOKEN: LEAK_yaml_35abc", "LEAK_yaml_35abc"),
        ("token: LEAK_yaml_36abc", "LEAK_yaml_36abc"),
        (
            "postgres://admin:LEAK_url_37@db.internal/app",
            "LEAK_url_37",
        ),
        (
            "export AWS_SECRET_ACCESS_KEY=LEAK_export_38abcdef",
            "LEAK_export_38abcdef",
        ),
        ("password=LEAK_semi_39;", "LEAK_semi_39"),
        ("password: Hunter2LEAK40", "Hunter2LEAK40"),
        (
            "DISCORD_TOKEN=MTk4NjIyNDgzNDcxOTI1MjQ4.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs",
            "ZnCjm1XVW7vRze4b7Cq4se7kKWs",
        ),
        ("PASSWORD=p@ss(word#LEAK60", "LEAK60"),
        ("SECRET_KEY=abcd<LEAK61>xyz", "LEAK61"),
    ];

    const NEGATIVE_SINGLE: &[&str] = &[
        "Token::And",
        "Token::Ident(name) => name,",
        "let token = parse_token(input);",
        "let token = self.peek_token();",
        "token_usage: usage.total,",
        "bytes_per_token: 4.0,",
        r#"pub const TOKEN_PREFIX: &str = "tok_";"#,
        "let password_hash = hash_password(&input.password);",
        "fn parse_token(input: &str) -> Token {",
        "pub token: Option<String>,",
        "pub password: String,",
        "pub secret: SecretString,",
        "token: TokenKind,",
        "let token: Token = lexer.next_token();",
        r#"let secret_key = env::var("SECRET_KEY")?;"#,
        "const apiKey = process.env.API_KEY;",
        "password: password,",
        "token = token.trim();",
        "if token == expected_value {",
        "if token==expected_value {",
        r#"credentials: "include","#,
        "credentials: 'same-origin',",
        "withCredentials: true,",
        "secretName: my-tls-secret",
        "max_tokens: 4096",
        "tokenizer = Tokenizer::new()",
        "cancel_token: CancellationToken,",
        r#"password_field: "password","#,
        r#""token_count": 1234,"#,
        "API_KEY=$API_KEY_FROM_VAULT",
        "password: ${{ secrets.DB_PASSWORD }}",
        r#"password = os.environ["DB_PASSWORD"]"#,
        "PASSWORD=",
        r#"password: """#,
        "let next_token = tokens.next();",
        "match self.token {",
        "auth = Auth::new(config)",
        "pass",
        "password: [u8; 32],",
        "token: req.headers.authToken,",
        "let password = this.config.dbPassword;",
        "password = input.password;",
    ];

    const POSITIVE_YAML: &str = "service:\n  password: |\n    LEAK_block_41\n    LEAK_block_42\n  api_key: >-\n    LEAK_fold_43\n  secret:\n    LEAK_nextline_44\n  db_passwords:\n    - LEAK_item_45\n    - \"LEAK_item_46\"\n  port: 8080\n";

    const NEGATIVE_YAML: &[&str] = &[
        "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: my-secret\n        key: password\n",
        "secret:\n  name: my-secret\n  namespace: default\n",
    ];

    const POSITIVE_DIFF: &str = "@@ -1,3 +1,6 @@\n service:\n+  password: |\n+    LEAK_diffblock_62\n-  api_key: >-\n-    LEAK_diffblock_63\n   port: 1\n";

    #[test]
    fn yaml_blocks_inside_unified_diffs_are_redacted_with_prefix_preserved() {
        for f in [redact_secrets, redact_secrets_keep_lines] {
            let (out, _) = f(POSITIVE_DIFF);
            assert!(!out.contains("LEAK_diffblock_62") && !out.contains("LEAK_diffblock_63"));
            assert_eq!(out.lines().count(), POSITIVE_DIFF.lines().count());
            assert!(out.contains("\n service:\n"));
            assert!(out.contains("\n   port: 1\n"));
            assert!(out.contains("+    <REDACTED_SECRET>"));
            assert!(out.contains("-    <REDACTED_SECRET>"));
            assert_eq!(f(&out).0, out);
        }
    }

    fn pem_text() -> String {
        let mut lines: Vec<String> = (1..=12).map(|i| format!("plain line {i}")).collect();
        lines[2] = "-----BEGIN RSA PRIVATE KEY-----".into();
        lines[3] = "MIIEowIBAAKCAQEAxLEAKPEM47abcdefghijklmnop".into();
        lines[4] = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIz".into();
        lines[5] = "NDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz".into();
        lines[6] = "NDU2Nzg5MDEyMzQ1Njc4OTA=".into();
        lines[7] = "-----END RSA PRIVATE KEY-----".into();
        lines.join("\n") + "\n"
    }

    fn truncated_pem_text() -> String {
        "head line\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\nLEAKPEM48QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\nNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0\ntail line\n".to_string()
    }

    #[test]
    fn positive_single_line_corpus_is_redacted_individually_and_joined() {
        for (line, leak) in POSITIVE_SINGLE {
            let (out, n) = redact_secrets(line);
            assert!(
                !out.contains(leak),
                "leak `{leak}` survived in `{line}` => `{out}`"
            );
            assert!(
                out.contains(REDACTED_MARKER),
                "no marker for `{line}` => `{out}`"
            );
            assert!(n >= 1, "count 0 for `{line}`");
        }
        let joined: String = POSITIVE_SINGLE
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>()
            .join("\n");
        let (out, _) = redact_secrets(&joined);
        for (line, leak) in POSITIVE_SINGLE {
            assert!(
                !out.contains(leak),
                "leak `{leak}` survived joined run (line `{line}`):\n{out}"
            );
        }
        assert!(out.contains(REDACTED_MARKER));
    }

    #[test]
    fn negative_single_line_corpus_is_untouched() {
        for line in NEGATIVE_SINGLE {
            let (out, n) = redact_secrets(line);
            assert_eq!(&out, line, "false positive on `{line}`");
            assert_eq!(n, 0, "count for `{line}`");
        }
        let joined = NEGATIVE_SINGLE.join("\n");
        let (out, n) = redact_secrets(&joined);
        assert_eq!(out, joined);
        assert_eq!(n, 0);
    }

    #[test]
    fn multiline_corpora_are_redacted_and_keep_lines_preserves_layout() {
        for leak in [
            "LEAK_block_41",
            "LEAK_block_42",
            "LEAK_fold_43",
            "LEAK_nextline_44",
            "LEAK_item_45",
            "LEAK_item_46",
        ] {
            let (out, _) = redact_secrets(POSITIVE_YAML);
            assert!(!out.contains(leak), "{leak} survived:\n{out}");
            let (out_k, _) = redact_secrets_keep_lines(POSITIVE_YAML);
            assert!(
                !out_k.contains(leak),
                "{leak} survived (keep_lines):\n{out_k}"
            );
        }
        let (out_k, _) = redact_secrets_keep_lines(POSITIVE_YAML);
        assert_eq!(out_k.lines().count(), POSITIVE_YAML.lines().count());
        for (a, b) in POSITIVE_YAML.lines().zip(out_k.lines()) {
            if !a.contains("LEAK") {
                assert_eq!(a, b);
            }
        }
        assert!(out_k.contains("  port: 8080"));

        let pem = pem_text();
        let (plain, n) = redact_secrets(&pem);
        assert!(!plain.contains("LEAKPEM47") && n >= 1);
        assert!(plain.lines().count() < pem.lines().count());
        let (kept, _) = redact_secrets_keep_lines(&pem);
        assert!(!kept.contains("LEAKPEM47"));
        assert_eq!(kept.lines().count(), pem.lines().count());
        for (idx, (a, b)) in pem.lines().zip(kept.lines()).enumerate() {
            if !(2..=7).contains(&idx) {
                assert_eq!(a, b, "line {idx} changed");
            }
        }

        let trunc = truncated_pem_text();
        let (plain, _) = redact_secrets(&trunc);
        assert!(!plain.contains("LEAKPEM48"));
        let (kept, _) = redact_secrets_keep_lines(&trunc);
        assert!(!kept.contains("LEAKPEM48"));
        assert_eq!(kept.lines().count(), trunc.lines().count());
        assert!(kept.starts_with("head line\n"));
        assert!(kept.ends_with("tail line\n"));
    }

    #[test]
    fn negative_multiline_corpora_are_untouched() {
        for text in NEGATIVE_YAML {
            for f in [redact_secrets, redact_secrets_keep_lines] {
                let (out, n) = f(text);
                assert_eq!(&out, text);
                assert_eq!(n, 0);
            }
        }
    }

    #[test]
    fn redaction_is_idempotent() {
        let mut corpora: Vec<String> = POSITIVE_SINGLE.iter().map(|(l, _)| l.to_string()).collect();
        corpora.push(
            POSITIVE_SINGLE
                .iter()
                .map(|(l, _)| *l)
                .collect::<Vec<_>>()
                .join("\n"),
        );
        corpora.push(POSITIVE_YAML.to_string());
        corpora.push(pem_text());
        corpora.push(truncated_pem_text());
        for c in corpora {
            for f in [redact_secrets, redact_secrets_keep_lines] {
                let (once, _) = f(&c);
                let (twice, n2) = f(&once);
                assert_eq!(once, twice, "not idempotent for `{c}`");
                assert_eq!(n2, 0, "second pass counted redactions for `{c}`");
            }
        }
    }

    #[test]
    fn redact_json_strings_hits_string_leaves_only() {
        let mut v = serde_json::json!({
            "password": "plain value",
            "items": ["ok", "password: LEAK_json_leaf_49", {"nested": "token: LEAK_json_leaf_49b"}],
            "n": 5,
            "flag": true,
            "none": null,
            "password: LEAK_key_name": "fine"
        });
        let n = redact_json_strings(&mut v);
        assert_eq!(n, 2);
        let rendered = v.to_string();
        assert!(!rendered.contains("LEAK_json_leaf_49"));
        assert!(rendered.contains("plain value"));
        assert!(rendered.contains("password: LEAK_key_name"));
        assert_eq!(v["n"], 5);
        assert_eq!(v["flag"], true);
    }

    #[test]
    #[ignore]
    fn redaction_fp_survey() {
        use std::path::{Path, PathBuf};
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        walk(&crates, &mut files);
        files.sort();
        let (mut total, mut changed) = (0usize, 0usize);
        let mut report = String::new();
        for f in &files {
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            let rel = f.strip_prefix(&crates).unwrap_or(f).display().to_string();
            for (i, line) in text.lines().enumerate() {
                total += 1;
                let (out, _) = redact_secrets(line);
                if out != line {
                    changed += 1;
                    report.push_str(&format!(
                        "{rel}:{}: {} => {}\n",
                        i + 1,
                        line.trim(),
                        out.trim()
                    ));
                }
            }
        }
        eprintln!("SURVEY total_lines={total} changed_lines={changed}");
        eprint!("{report}");
    }

    #[test]
    fn non_ascii_text_does_not_collapse_redaction_throughput() {
        let block = "pub fn tokenize(input: &str) -> Vec<Token> {\n    let token = lexer.next_token();\n    let password_hash = hash_password(&input.password);\n    let api_key_len = key.len();\n    // secret handling is elsewhere, see parse_token(input)\n    token_usage: usage.total,\n}\n";
        let mut ascii = String::new();
        while ascii.len() < 200_000 {
            ascii.push_str(block);
        }
        let mut mixed = String::new();
        for (i, chunk) in ascii.as_bytes().chunks(10_000).enumerate() {
            let _ = i;
            mixed.push_str(&String::from_utf8_lossy(chunk));
            mixed.push_str("\n// \u{2192} \u{e9} \u{4e2d}\n");
        }
        let best_of_five = |text: &str| {
            (0..5)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(redact_secrets(text));
                    start.elapsed()
                })
                .min()
                .unwrap()
        };
        let t_ascii = best_of_five(&ascii);
        let t_mixed = best_of_five(&mixed);
        assert!(
            t_mixed.as_secs_f64() < t_ascii.as_secs_f64() * 4.0,
            "non-ascii variant too slow: ascii={t_ascii:?} mixed={t_mixed:?}"
        );
    }

    fn head_redact_yaml_blocks(input: &str, count: &mut usize) -> String {
        let pats = patterns();
        let lines: Vec<&str> = input.split_inclusive('\n').collect();
        let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        let diff_mode = lines
            .iter()
            .any(|l| l.starts_with("@@ -") && l[4..].contains(" +") && l.contains(" @@"));
        fn split_prefix(diff_mode: bool, s: &str) -> (&str, &str) {
            if diff_mode && s.starts_with(['+', '-', ' ']) {
                s.split_at(1)
            } else {
                ("", s)
            }
        }
        let mut i = 0usize;
        while i < lines.len() {
            let raw = lines[i];
            let (_, content) = split_prefix(diff_mode, raw.trim_end_matches(['\r', '\n']));
            let Some(caps) = pats.yaml_key_line.captures(content) else {
                i += 1;
                continue;
            };
            let key = &caps[2];
            if !pats.secret_word.is_match(key) || is_non_secret_key_name(key) {
                i += 1;
                continue;
            }
            let key_indent = caps[1].chars().count();
            let has_indicator = caps.get(3).is_some();
            let mut j = i + 1;
            while j < lines.len() {
                let l = lines[j];
                let full_body = l.trim_end_matches(['\r', '\n']);
                let eol = &l[full_body.len()..];
                let (diff_prefix, body) = split_prefix(diff_mode, full_body);
                let trimmed = body.trim_start();
                if trimmed.is_empty() {
                    if has_indicator {
                        j += 1;
                        continue;
                    }
                    break;
                }
                let indent_str = &body[..body.len() - trimmed.len()];
                let indent = indent_str.chars().count();
                let is_item = trimmed == "-" || trimmed.starts_with("- ");
                let payload = if is_item {
                    trimmed[1..].trim_start()
                } else {
                    trimmed
                };
                let in_block = if has_indicator {
                    indent > key_indent
                } else {
                    indent > key_indent || (is_item && indent >= key_indent)
                };
                if !in_block {
                    break;
                }
                if !has_indicator
                    && (payload.contains(": ")
                        || payload.ends_with(':')
                        || payload.ends_with([',', ';', '(', '{']))
                {
                    break;
                }
                if payload != REDACTED_MARKER {
                    out[j] = format!(
                        "{diff_prefix}{indent_str}{}{REDACTED_MARKER}{eol}",
                        if is_item { "- " } else { "" }
                    );
                    *count += 1;
                }
                j += 1;
            }
            i = j.max(i + 1);
        }
        out.concat()
    }

    fn assert_yaml_blocks_match_head(doc: &str) {
        let (mut new_count, mut head_count) = (0, 0);
        let new = redact_yaml_blocks(Cow::Borrowed(doc), &mut new_count);
        let head = head_redact_yaml_blocks(doc, &mut head_count);
        assert_eq!(new, head, "input: {doc:?}");
        assert_eq!(new_count, head_count, "input: {doc:?}");
    }

    #[test]
    fn yaml_block_redaction_matches_head_algorithm() {
        let cases = [
            "password: |\n  LEAK_a\n  LEAK_b\nport: 1\n",
            "api_key: >-\n    LEAK_a\n\n    LEAK_b\n\nnext: 1\n",
            "secret:\n  LEAK_a\n\n  not_in_block\n",
            "db_passwords:\n- LEAK_a\n- \"LEAK_b\"\n-\n  - LEAK_c\nport: 1\n",
            "password: |\n- not_an_item_under_indicator\n",
            "outer:\n  token:\n    LEAK_a\n    nested: value\n    LEAK_not\n  secret: |+\n      LEAK_b\n   LEAK_c\n  LEAK_not\n",
            "password:\napi_key: |\n  LEAK_a\n",
            "password: |\n  api_key: |\n    LEAK_a\n",
            "password:\n  api_key:\n    LEAK_a\n",
            "password: |\n  LEAK_no_trailing_newline",
            "password: |",
            "password: |\n  <REDACTED_SECRET>\n  LEAK_a\n  - <REDACTED_SECRET>\n",
            "tokens:\n  - <REDACTED_SECRET>\n  - LEAK_a\n",
            "@@ -1,3 +1,4 @@\n svc:\n+  password: |\n+    LEAK_a\n-  api_key: >\n-    LEAK_b\n \n     LEAK_c\n   port: 1\n",
            "+password: |\n+  LEAK_a\n@@ -1 +1 @@\n",
            "password: |\n  LEAK_a\n@@ -1 +1 @@\n+  LEAK_b\n",
            "password: | # comment\n\tLEAK_tab\n \tLEAK_mixed\n",
            "- password: |\n    LEAK_a\n- name: x\n",
            "\"client_secret\":\n  LEAK_a,\n  LEAK_b\n",
            "secret:\n  call(\n  LEAK_a\n",
            "\u{a0}password: |\n\u{a0}\u{a0}LEAK_a\n",
            "",
            "\n\n",
        ];
        for case in cases {
            assert_yaml_blocks_match_head(case);
            assert_yaml_blocks_match_head(&case.replace('\n', "\r\n"));
            assert_yaml_blocks_match_head(case.trim_end_matches('\n'));
        }

        let alphabet = [
            "password: |",
            "  password: |",
            "api_key: >-",
            "    token:",
            "secret:",
            "  secrets:",
            "- password:",
            "  - token: |",
            "name: x",
            "port:",
            "  LEAK_a",
            "    LEAK_b",
            "LEAK_c",
            "  - LEAK_d",
            "- LEAK_e",
            "-",
            "  -",
            "",
            "  ",
            "  key: value",
            "  call(",
            "  trailing,",
            "  <REDACTED_SECRET>",
            "- <REDACTED_SECRET>",
            "\tLEAK_f",
            "      LEAK_g:",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let mut redacted = 0;
        for _ in 0..4000 {
            let diff = next(3) == 0;
            let eol = if next(4) == 0 { "\r\n" } else { "\n" };
            let mut doc = String::new();
            let len = 1 + next(12);
            for i in 0..len {
                if diff {
                    if next(8) == 0 {
                        doc.push_str("@@ -1,2 +1,2 @@");
                        doc.push_str(eol);
                    }
                    doc.push_str(["+", "-", " ", ""][next(4)]);
                }
                doc.push_str(alphabet[next(alphabet.len())]);
                if i + 1 < len || next(3) != 0 {
                    doc.push_str(eol);
                }
            }
            assert_yaml_blocks_match_head(&doc);
            redact_yaml_blocks(Cow::Borrowed(&doc), &mut redacted);
        }
        assert!(
            redacted > 2000,
            "generator produced too few redactions: {redacted}"
        );
    }

    #[test]
    fn clean_inputs_with_prefilter_words_borrow_without_allocating() {
        for clean in [
            "plain text without sensitive words\n",
            "let token_count: usize = 42;\nlet password_field = \"enter password\";\n",
            "<div>hello</div><secret_name>arn:aws:secrets:1</secret_name>\n",
            "postgres://user:<REDACTED_SECRET>@localhost/db\n",
            "curl -u user:<REDACTED_SECRET> https://example.com\n",
        ] {
            let (out, n) = redact_secrets_cow(clean);
            assert_eq!(n, 0, "unexpected redaction in {clean:?}");
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "clean input should stay Cow::Borrowed: {clean:?}"
            );
            let (out_k, nk) = redact_secrets_keep_lines_cow(clean);
            assert_eq!(nk, 0);
            assert!(matches!(out_k, Cow::Borrowed(_)));
        }
    }
}
