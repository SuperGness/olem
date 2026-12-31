//! Shared credential filtering for history, source excerpts and process output.
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::sync::LazyLock;

pub const REDACTED_MARKER: &str = "<REDACTED_SECRET>";

/// Collapse terminal progress updates before detecting credentials.
pub fn normalize_ansi_and_cr(raw_input: &str) -> Cow<'_, str> {
    let clean = crate::encoding::strip_ansi_sequences(raw_input);
    if clean
        .match_indices('\r')
        .all(|(i, _)| clean.as_bytes().get(i + 1) == Some(&b'\n'))
    {
        return clean;
    }
    let mut out = String::with_capacity(clean.len());
    for line in clean.split_inclusive('\n') {
        let mut parts = line.trim_end_matches(['\r', '\n']).rsplit('\r');
        let visible = parts.next().unwrap();
        if let Some(prefix) = parts
            .find(|s| !s.trim().is_empty())
            .filter(|s| is_credential_prompt(s))
        {
            out.push_str(prefix);
            if !prefix.ends_with(['"', '\'']) {
                out.push(' ');
            }
        }
        out.push_str(visible);
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    Cow::Owned(out)
}

const SECRET_WORDS: &str = r"api[_-]?key|secret(?:[_-]?key)?|access[_-]?key|aws_secret_access_key|token|client[_-]?secret|password|passwd|pwd|salt|database_url|connection[_-]?string|conn[_-]?str|webhook[_-]?secret|signing[_-]?key|private[_-]?key|passphrase|encryption[_-]?key|session[_-]?(?:cookie|secret|key)|cookie[_-]?secret|credentials?";

// Initialize a rule only when its input category is present. Ordinary source
// excerpts should not have to compile every provider, XML and CLI expression.
static PREFILTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r"(?i-u)pass(?:word|wd|phrase|(?-u:\b))|pw|secret|token|key|salt|auth|cred|cookie|database_url|conn|bearer|sshpass|curl|mysql|://|-----BEGIN|AKIA|ASIA|eyJ|xox|gh[pousr]_|github_pat|npm_|SG\.|AIza|glpat|hooks\.slack|sk-|sk_|rk_",
        )
        .unwrap()
});

static PEM_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    // Only cross real or JSON-escaped line breaks followed by PEM content.
    // A diff can mix removed, added and unchanged lines within a single key.
    let newline = r"(?:\r?\n|(?:\\r)?\\n)";
    let gap = format!(r"(?:[ \t]*{newline}[+-]?[ \t]*)+");
    let header = r#"(?:Proc-Type|DEK-Info):[^\r\n\\"']*"#;
    let data = r"(?:[A-Za-z0-9+/]|\\/)";
    let complete =
        format!(r"(?:{gap}(?:{header}|{data}+={{0,2}}))*{gap}-----END [A-Z0-9 ]*PRIVATE KEY-----");
    // Require a delimiter after a truncated block so a source identifier on
    // the next line cannot be mistaken for part of the last base64 line.
    let truncated = format!(
        r#"(?:{gap}(?:{header}|{data}{{8,}}={{0,2}}|{data}{{2,}}={{1,2}}))+([ \t]*(?:{newline}|["']|$))"#
    );
    Regex::new(&format!(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:{complete}|{truncated})?"
    ))
    .unwrap()
});

static URL_CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@"'<>]*:)([^@\s/"'<>]+)(@)"#).unwrap()
});
static DIRECT_TOKEN_PREFILTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r"(?-u)AKIA|ASIA|sk-|gh[pousr]_|github_pat_|xox[baprs]-|eyJ|[Bb][Ee][Aa][Rr][Ee][Rr]\s|[sr]k_(?:live|test)_|AIza|glpat-|npm_|SG\.|hooks\.slack\.com",
        )
        .unwrap()
});
static DIRECT_TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?-u:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)",
        r"|(?-u:\b)sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}(?-u:\b)",
        r"|(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?-u:\b)",
        r"|(?-u:\b)xox[baprs]-[A-Za-z0-9-]{10,}(?-u:\b)",
        r"|(?-u:\b)eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?-u:\b)",
        r"|(?-u:\b)[sr]k_(?:live|test)_[A-Za-z0-9]{16,}(?-u:\b)",
        r"|(?-u:\b)AIza[0-9A-Za-z_-]{35,}",
        r"|(?-u:\b)glpat-[A-Za-z0-9_-]{20,}(?-u:\b)",
        r"|(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)",
        r"|(?-u:\b)SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"|https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+",
    ))
    .unwrap()
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?-u:\b)Bearer\s+([A-Za-z0-9._~+/=-]{16,})").unwrap());
static AUTH_PREFILTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)authorization").unwrap());
static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r#"(?i)(authorization["']?[ \t]*[:=][ \t]*["']?(?:Basic|Token)[ \t]+)([A-Za-z0-9+/=._~-]{6,})"#,
        )
        .unwrap()
});
static AUTH_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(authorization["']?[ \t]*[:=][ \t]*["']?Digest[ \t]+)([^"'\r\n]{6,})"#)
        .unwrap()
});
static XML_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(<(?:[A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)(?:[ \t][^<>]*)?>)([^<>\r\n]+)(</[^<>]+>)",
    )
    .unwrap()
});
static XML_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
            r#"(?i)(<[A-Za-z_][\w:.-]*[ \t][^<>]*?(?-u:\b)(?:key|name)[ \t]*=[ \t]*")([^"\r\n]*(?:{SECRET_WORDS})[^"\r\n]*)("[^<>]*?(?-u:\b)value[ \t]*=[ \t]*")([^"\r\n]*)(")"#
        ))
        .unwrap()
});
static CLI_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r#"(?i)(--[A-Za-z0-9-]*?(?:password|passwd|passphrase|token|secret|api-key|apikey)[ \t]+)("[^"\r\n]{3,}"|'[^'\r\n]{3,}'|[^\s"']{4,})"#,
        )
        .unwrap()
});
static CLI_TOOLS_PREFILTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)\b(?:mysql|mysqldump|mysqladmin|curl|sshpass)\b").unwrap());
static CLI_MYSQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?-u:\b)(?:mysql|mysqldump|mysqladmin)(?-u:\b)[^\n]*?[ \t]-p)([^\s"'<$-][^\s"']*)"#,
    )
    .unwrap()
});
static CLI_CURL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r#"(?i)((?-u:\b)curl(?-u:\b)[^\n]*?[ \t](?:-u|--user)[ \t=]+["']?[^\s:"'$<]+:)([^\s"'$<][^\s"']*)"#,
        )
        .unwrap()
});
static CLI_SSHPASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
            r#"(?i)((?-u:\b)sshpass(?-u:\b)[^\n]*?[ \t]-p[ \t]*)("[^"\r\n]+"|'[^'\r\n]+'|[^\s"'$<-][^\s"']*)"#,
        )
        .unwrap()
});
static KV_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
            r#"(["']?)((?-u:\b)(?i-u:[A-Za-z0-9_.-]{{0,48}}?(?:{SECRET_WORDS})[A-Za-z0-9_.-]{{0,32}})|(?-u:\b)(?i-u:auth|_auth|pw|pass))(["']?\]?)([ \t]*(?::=|=>|=|:)[ \t]*)("[^"\r\n]{{3,}}"|'[^'\r\n]{{3,}}'|\[[^\]\r\n]*\]|([^\s"',;#()\[\]{{}}<>`]{{4,}})([^\s,;)}}\]"'`]*))"#
        ))
        .unwrap()
});
static SECRET_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i-u)^[A-Za-z0-9_.-]*(?:{SECRET_WORDS})[A-Za-z0-9_.-]*$"
    ))
    .unwrap()
});
static YAML_KEY_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?:[ \t]*([|>][+\-0-9]*)?[ \t]*(?:#.*)?$"#,
    )
    .unwrap()
});
static RUST_ARRAY_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[\s*[A-Za-z_][A-Za-z0-9_:<>&' ]*;\s*[A-Za-z0-9_:]+\s*\]$").unwrap()
});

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
    const GENERIC_CLOSE_LOOKAHEAD_BYTES: usize = 512;
    let window = &generic.as_bytes()[..generic.len().min(GENERIC_CLOSE_LOOKAHEAD_BYTES)];
    match window.iter().position(|&b| b == b'>') {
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
        let identifier = match name.split_once(':') {
            Some((scope, key)) if scope.eq_ignore_ascii_case("env") => key,
            _ => name,
        };
        return is_identifier(identifier);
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

fn kv_should_skip(key: &str, sep: &str, val: &str, rest_after: &str) -> bool {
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
        return inner.is_empty() || RUST_ARRAY_TYPE.is_match(val);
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

fn marker_with_lines(matched: &str, keep_lines: bool, diff_mode: bool) -> String {
    let mut marker = REDACTED_MARKER.to_owned();
    if keep_lines {
        for line in matched.split('\n').skip(1) {
            marker.push('\n');
            let (prefix, body) = split_diff_prefix(diff_mode, line);
            marker.push_str(prefix);
            if !body.trim().is_empty() {
                marker.push_str(REDACTED_MARKER);
            }
        }
    }
    marker
}

/// Tracks multi-line secret redaction state across evicted middle lines of an exec stream so
/// secrets split across the head/tail truncation boundary are still redacted without leaking
/// synthetic context lines (`Bearer`, `password: |`, `@@ -1 +1 @@`, PEM headers) into output.
const MAX_HIDDEN_FRAGMENT_BYTES: usize = 4096;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LogTailContext {
    diff_mode: bool,
    in_pem: bool,
    yaml_block: YamlBlock,
    trailing_bearer: bool,
    hidden_fragment: bool,
    partial_line: String,
}

impl LogTailContext {
    fn is_empty(&self) -> bool {
        !self.diff_mode
            && !self.in_pem
            && self.yaml_block.key.is_none()
            && !self.trailing_bearer
            && (self.hidden_fragment || self.partial_line.is_empty())
    }

    fn keep_fragment_tail(text: &str) -> String {
        let start = text.ceil_char_boundary(text.len().saturating_sub(MAX_HIDDEN_FRAGMENT_BYTES));
        text[start..].to_owned()
    }

    /// One discarded line or line fragment from a bounded process stream.
    pub fn observe_evicted_bytes(&mut self, bytes: &[u8]) {
        const OVERLAP: usize = 256;
        let complete = bytes.ends_with(b"\n");
        if self.hidden_fragment {
            let raw = String::from_utf8_lossy(bytes);
            let mut line = std::mem::take(&mut self.partial_line);
            line.push_str(&raw);
            let clean = normalize_ansi_and_cr(&line);
            if complete {
                self.hidden_fragment = false;
                self.observe_evicted_line(clean.as_ref());
                self.partial_line.clear();
            } else {
                self.partial_line = Self::keep_fragment_tail(clean.as_ref());
            }
            return;
        }
        let raw = String::from_utf8_lossy(bytes);
        let combined = if self.partial_line.is_empty() {
            raw
        } else {
            let mut line = std::mem::take(&mut self.partial_line);
            line.push_str(&raw);
            Cow::Owned(line)
        };
        if complete {
            self.observe_evicted_line(&combined);
            return;
        }

        // Scan the entire new fragment before retaining just enough of its end
        // to recognize an assignment that crosses the next read boundary.
        let clean = normalize_ansi_and_cr(&combined);
        self.hidden_fragment = is_credential_prompt(&clean)
            || clean
                .rsplit_once(['"', '\''])
                .is_some_and(|(label, _)| is_credential_prompt(label))
            || redact_tail_with_context(self, clean.as_ref()).contains(REDACTED_MARKER);
        if self.hidden_fragment {
            // Keep only a bounded suffix. The complete line is replayed when the
            // next fragment arrives, so state is derived from the real line boundary.
            self.partial_line = Self::keep_fragment_tail(clean.as_ref());
        } else {
        let start = clean.ceil_char_boundary(clean.len().saturating_sub(OVERLAP));
        self.partial_line = Self::keep_fragment_tail(&clean[start..]);
        }
    }

    pub fn observe_evicted_line(&mut self, raw_line: &str) {
        let line = normalize_ansi_and_cr(raw_line);
        let full_body = line.trim_end_matches(['\r', '\n']);
        self.diff_mode |= is_diff_header(full_body);

        // Track PEM private key blocks.
        if full_body.contains("-----BEGIN") && full_body.contains("PRIVATE KEY-----") {
            self.in_pem = !full_body.contains("-----END");
            self.yaml_block = YamlBlock::default();
            self.trailing_bearer = false;
            return;
        }
        let (_, body) = split_diff_prefix(self.diff_mode, full_body);
        if self.in_pem {
            let trimmed = body.trim();
            if trimmed.contains("-----END") || !is_pem_continuation_line(trimmed) {
                self.in_pem = false;
            }
        }

        // Track trailing `Bearer` header whose token may appear on the next non-blank line.
        let trimmed_end = full_body.trim_end_matches([' ', '\t']);
        if trimmed_end.is_empty() {
            // Preserve `trailing_bearer` across blank lines because `Bearer\s+` matches newlines.
        } else {
            self.trailing_bearer = ends_with_bearer_word(trimmed_end);
        }

        self.yaml_block.payload(body);
    }
}

pub fn is_pem_continuation_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("Proc-Type:") || trimmed.starts_with("DEK-Info:") {
        return true;
    }
    trimmed.len() >= 2
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn is_credential_prompt(text: &str) -> bool {
    let end = text.trim_end();
    let Some(label) = end.trim_end_matches(['"', '\'']).strip_suffix([':', '=']) else {
        if ends_with_bearer_word(end) {
            return true;
        }
        let Some(last) = end.split_whitespace().next_back() else {
            return false;
        };
        return (last.starts_with("--") && SECRET_WORD.is_match(last))
            || (["basic", "digest", "token"]
                .iter()
                .any(|s| last.eq_ignore_ascii_case(s))
                && AUTH_PREFILTER.is_match(end));
    };
    let key = label
        .trim_end()
        .trim_end_matches(['"', '\''])
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
        .next()
        .unwrap();
    SECRET_WORD.is_match(key) && !is_non_secret_key_name(key)
}


fn ends_with_bearer_word(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    let start = bytes.len() - 6;
    if !bytes[start..].eq_ignore_ascii_case(b"bearer") {
        return false;
    }
    start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
}

/// Seed the redactor with the state at the head of the retained tail.
/// Discard synthetic context lines and any evicted part of the first real line.
pub fn redact_tail_with_context(ctx: &LogTailContext, tail: &str) -> String {
    let clean = normalize_ansi_and_cr(tail);
    let mut tail = clean.as_ref();
    let mut output = String::new();
    let mut ctx = ctx.clone();
    if ctx.hidden_fragment && !tail.is_empty() {
        // The first retained line is the continuation of the hidden fragment.
        // Hide it unconditionally, then replay the complete line only to update
        // the state machine for the following visible lines.
        let first_end = tail.find('\n').map_or(tail.len(), |i| i + 1);
        let first = &tail[..first_end];
        output.push_str(REDACTED_MARKER);
        let has_newline = first.ends_with('\n');
        if has_newline {
            output.push('\n');
        }
        let mut full_line = std::mem::take(&mut ctx.partial_line);
        full_line.push_str(first);
        ctx.hidden_fragment = false;
        if has_newline {
            ctx.observe_evicted_line(&full_line);
        }
        if first_end == tail.len() {
            return output;
        }
        tail = &tail[first_end..];
    }
    if ctx.is_empty() || tail.is_empty() {
        output.push_str(&redact_secrets_cow(tail).0);
        return output;
    }
    let mut body = String::new();
    if ctx.diff_mode {
        body.push_str("@@ -1 +1 @@\n");
    }
    if ctx.in_pem {
        body.push_str("-----BEGIN RSA PRIVATE KEY-----\n");
    } else if let Some((indent, indicator)) = ctx.yaml_block.key {
        body.extend(std::iter::repeat_n(
            ' ',
            indent + usize::from(ctx.diff_mode),
        ));
        body.push_str(if indicator {
            "password: |\n"
        } else {
            "password:\n"
        });
    }
    if ctx.trailing_bearer {
        body.push_str("Bearer\n");
    }
    let prefix_lines = body.lines().count();
    let partial_line = if ctx.hidden_fragment {
        ""
    } else {
        ctx.partial_line.as_str()
    };
    body.push_str(partial_line);
    body.push_str(tail);
    let (safe, _) = redact_secrets_keep_lines_cow(&body);
    let mut visible = safe.split_inclusive('\n').skip(prefix_lines);
    if let Some(first) = visible.next() {
        if let Some(suffix) = first.strip_prefix(partial_line) {
            output.push_str(suffix);
        } else {
            // A replacement overlaps the cut, so its original byte offset is lost.
            output.push_str(REDACTED_MARKER);
            if first.ends_with('\n') {
                output.push('\n');
            }
        }
    }
    output.extend(visible);
    output
}

fn is_diff_header(line: &str) -> bool {
    line.starts_with("@@ -") && line[4..].contains(" +") && line.contains(" @@")
}

fn split_diff_prefix(diff_mode: bool, s: &str) -> (&str, &str) {
    if diff_mode && s.starts_with(['+', '-', ' ']) {
        s.split_at(1)
    } else {
        ("", s)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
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
        if !body.contains(':') {
            return None;
        }
        if let Some(caps) = YAML_KEY_LINE.captures(body)
            && SECRET_WORD.is_match(&caps[2])
            && !is_non_secret_key_name(&caps[2])
        {
            self.key = Some((caps[1].chars().count(), caps.get(3).is_some()));
        }
        None
    }
}

fn redact_yaml_blocks<'a>(input: Cow<'a, str>, count: &mut usize) -> Cow<'a, str> {
    let diff_mode = input.lines().any(is_diff_header);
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

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn redact_core(input: &str, keep_lines: bool) -> (Cow<'_, str>, usize) {
    if !PREFILTER.is_match(input) {
        return (Cow::Borrowed(input), 0);
    }
    let mut count = 0usize;
    let mut cur: Cow<str> = Cow::Borrowed(input);

    if cur.contains("-----BEGIN") {
        let diff_mode = keep_lines && cur.lines().any(is_diff_header);
        cur = replace_regex(&PEM_BLOCK, cur, |caps| {
            count += 1;
            let delimiter = caps.get(1).map_or("", |m| m.as_str());
            let block = &caps[0][..caps[0].len() - delimiter.len()];
            let mut marker = marker_with_lines(block, keep_lines, diff_mode);
            marker.push_str(delimiter);
            marker
        });
    }
    if cur.contains("://") {
        cur = replace_regex(&URL_CREDENTIALS, cur, |caps| {
            count += 1;
            format!("{}{}{}", &caps[1], REDACTED_MARKER, &caps[3])
        });
    }
    if DIRECT_TOKEN_PREFILTER.is_match(&cur) {
        cur = replace_regex(&DIRECT_TOKENS, cur, |caps| {
            count += 1;
            marker_with_lines(&caps[0], keep_lines, false)
        });
        cur = replace_regex_lazy(&BEARER, cur, |caps| {
            // Compare the entire credential, including any suffix or signature.
            if matches!(
                &caps[1],
                "YOUR_ACCESS_TOKEN" | "YOUR_BEARER_TOKEN" | "YOUR_ACCESS_TOKEN_HERE"
            ) {
                return None;
            }
            count += 1;
            Some(marker_with_lines(&caps[0], keep_lines, false))
        });
    }
    if AUTH_PREFILTER.is_match(&cur) {
        cur = replace_regex(&AUTH_HEADER, cur, |caps| {
            count += 1;
            format!("{}{}", &caps[1], REDACTED_MARKER)
        });
        cur = replace_regex_lazy(&AUTH_DIGEST, cur, |caps| {
            if caps[2].contains(REDACTED_MARKER) {
                None
            } else {
                count += 1;
                Some(format!("{}{}", &caps[1], REDACTED_MARKER))
            }
        });
    }

    if cur.contains("</") {
        cur = replace_regex_lazy(&XML_ELEMENT, cur, |caps| {
            let local = &caps[2];
            let value = caps[3].trim();
            if !SECRET_WORD.is_match(local)
                || is_non_secret_key_name(local)
                || value.is_empty()
                || value.contains(REDACTED_MARKER)
                || value.starts_with(['$', '%', '{'])
                || !contains_ascii_ci(&caps[4], local)
            {
                return None;
            }
            count += 1;
            Some(format!("{}{}{}", &caps[1], REDACTED_MARKER, &caps[4]))
        });
    }
    if cur.contains('<') && cur.contains('=') {
        cur = replace_regex_lazy(&XML_ATTR, cur, |caps| {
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
    }

    if cur.contains("--") {
        cur = replace_regex_lazy(&CLI_FLAG, cur, |caps| {
            let val = &caps[2];
            let first = val.trim_start_matches(['"', '\'']);
            if first.starts_with(['-', '$', '<']) || val.contains(REDACTED_MARKER) {
                return None;
            }
            count += 1;
            Some(format!("{}{}", &caps[1], REDACTED_MARKER))
        });
    }
    if cur.contains('-') && CLI_TOOLS_PREFILTER.is_match(&cur) {
        for rx in [&CLI_MYSQL, &CLI_CURL, &CLI_SSHPASS] {
            cur = replace_regex_lazy(rx, cur, |caps| {
                if caps[2].contains(REDACTED_MARKER) {
                    return None;
                }
                count += 1;
                Some(format!("{}{}", &caps[1], REDACTED_MARKER))
            });
        }
    }

    let kv_result = if cur.contains('=') || cur.contains(':') {
        let text: &str = &cur;
        let mut kv_count = 0usize;
        let mut out: Option<String> = None;
        let mut last_end = 0usize;
        for caps in KV_SECRET.captures_iter(text) {
            let value = caps.get(6).unwrap_or_else(|| caps.get(5).unwrap());
            let rest_after = &text[value.end()..];
            let key = &caps[2];
            if kv_should_skip(key, &caps[4], value.as_str(), rest_after) {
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
    } else {
        None
    };
    if let Some((s, n)) = kv_result {
        count += n;
        cur = Cow::Owned(s);
    }

    if cur.contains(':') {
        cur = redact_yaml_blocks(cur, &mut count);
    }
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

/// Matches an arbitrary regex using `olem-proto`'s `regex` dependency so downstream crates
/// like `olem-host` do not need a direct `regex` dependency for rare user-supplied patterns.
pub fn regex_is_match(pattern: &str, text: &str) -> Result<bool, regex::Error> {
    Ok(Regex::new(pattern)?.is_match(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_bearer_examples_do_not_exempt_lookalike_credentials() {
        let config = r#"const headers = { Authorization: "Bearer YOUR_ACCESS_TOKEN" };
headers.Authorization = `Bearer ${token}`;
headers.Authorization = "Bearer " + getToken();
headers.Authorization = process.env.AUTH_HEADER;
headers.Authorization = f"Bearer {token}";"#;
        assert_eq!(redact_secrets(config), (config.to_owned(), 0));
        for value in [
            "YOUR_ACCESS_TOKEN_SUFFIX",
            "YOUR_ACCESS_TOKEN.signature",
            "YOUR_ACCESS_TOKEN=",
            "OTHER_ACCESS_TOKEN",
            "fixture_45678_abcdef123456789",
        ] {
            let input =
                format!("{config}\nAuthorization: Bearer {value}\nauthorization: bearer\n{value}");
            let (output, count) = redact_secrets_keep_lines(&input);
            assert_eq!(count, 2, "{output}");
            assert!(output.starts_with(config), "{output}");
            assert!(!output.contains(value), "{output}");
            assert_eq!(output.lines().count(), input.lines().count());
        }
    }

    #[test]
    fn dollar_values_with_multibyte_text_are_handled_without_slicing_a_character() {
        let (safe, count) = redact_secrets("password=$中文变量");
        assert!(count > 0 && !safe.contains("中文变量"), "{safe}");
        assert_eq!(redact_secrets("password=$env:NAME").1, 0);
    }

    #[test]
    fn redacts_tokens_pem_and_multiline_yaml_secrets() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n";
        let (out, n) = redact_secrets(pem);
        assert!(n >= 1 && !out.contains("MIIEvQ"));
        let yaml = "db:\n  password: |\n    super-secret-value-12345\n  port: 5432\n";
        let (y_out, yn) = redact_secrets_keep_lines(yaml);
        assert!(yn >= 1 && !y_out.contains("super-secret-value") && y_out.contains("port: 5432"));
    }

    #[test]
    fn prefilter_borrows_clean_passing_test_logs_and_catches_all_pass_variants() {
        let mut clean_log = String::new();
        for i in 0..500 {
            clean_log.push_str(&format!("test suite::case_{i} ... ok\n"));
        }
        clean_log
            .push_str("test result: ok. 500 passed; 0 failed; 0 ignored\n500 passing (12ms)\n");
        let (cow, count) = redact_secrets_cow(&clean_log);
        assert_eq!(count, 0);
        assert!(
            matches!(cow, Cow::Borrowed(_)),
            "clean 'passed'/'passing' log must borrow without regex allocation"
        );

        for sample in [
            "pass = \"s3cr3t-value-99\"",
            "passwd = \"s3cr3t-value-99\"",
            "password = \"s3cr3t-value-99\"",
            "passphrase = \"s3cr3t-value-99\"",
            "sshpass -p hunter2222 ssh user@host",
            "--password my-super-secret",
            "<password>xml-secret-value</password>",
            "postgres://admin:urlsecret123@db.internal:5432/app",
            "Authorization: Bearer sk-proj-1234567890abcdefghijklmnop",
        ] {
            let (redacted, n) = redact_secrets(sample);
            assert!(
                n >= 1 && redacted.contains(REDACTED_MARKER),
                "failed to redact: {sample} -> {redacted}"
            );
        }
    }

    #[test]
    fn type_annotations_with_generics_are_not_redacted() {
        let (_, n) = redact_secrets("token: Vec<u8>,\n");
        assert_eq!(n, 0);
        let (_, n) =
            redact_secrets("    token: HashMap<\n        String,\n        Value,\n    >,\n");
        assert_eq!(n, 0);
    }

    #[test]
    fn unclosed_generic_does_not_mask_later_secret() {
        let (out, n) = redact_secrets("token: Foo<bar\npassword = \"hunter2-secret\"\n");
        assert!(n >= 1);
        assert!(!out.contains("hunter2-secret"));
    }

    #[test]
    fn unclosed_generic_lines_redact_in_bounded_time() {
        let input: String = (0..60_000)
            .map(|i| format!("token: Foo{i}<bar\n"))
            .collect();
        let started = std::time::Instant::now();
        let (out, n) = redact_secrets(&input);
        assert!(
            started.elapsed().as_secs() < 5,
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(n, 0);
        assert_eq!(out, input);
    }

    #[test]
    fn pem_block_does_not_wipe_source_code_between_literal_markers() {
        let input = "const BEGIN = \"-----BEGIN PRIVATE KEY-----\";\n\
                     fn important_business_logic() { return 42; }\n\
                     const END = \"-----END PRIVATE KEY-----\";\n";
        for redact in [redact_secrets, redact_secrets_keep_lines] {
            let (out, _) = redact(input);
            assert!(out.contains("fn important_business_logic()"), "{out}");
        }
    }

    #[test]
    fn pem_diff_keeps_neighboring_lines_and_hunk_prefixes() {
        let input = "@@ -1,6 +1,6 @@\n before\n -----BEGIN PRIVATE KEY-----\n-RemovedData1234==\n+AddedData56789==\n SharedDataabcd==\n -----END PRIVATE KEY-----\n after\n";
        let (compact, count) = redact_secrets(input);
        assert_eq!(count, 1);
        assert_eq!(
            compact,
            format!("@@ -1,6 +1,6 @@\n before\n {REDACTED_MARKER}\n after\n")
        );
        let (numbered, count) = redact_secrets_keep_lines(input);
        assert_eq!(count, 1);
        assert_eq!(
            numbered,
            format!(
                "@@ -1,6 +1,6 @@\n before\n {0}\n-{0}\n+{0}\n {0}\n {0}\n after\n",
                REDACTED_MARKER
            )
        );
    }

    #[test]
    fn escaped_pem_keeps_other_json_fields() {
        for newline in [r"\n", r"\r\n"] {
            for end in ["-----END RSA PRIVATE KEY-----", ""] {
                let body = [
                    "-----BEGIN RSA PRIVATE KEY-----",
                    "Proc-Type: 4,ENCRYPTED",
                    "DEK-Info: AES-128-CBC,01234567",
                    "",
                    "ExampleData123==",
                    end,
                ]
                .join(newline);
                let input = format!(r#"{{"blob":"{body}","port":8080}}"#);
                for redact in [redact_secrets, redact_secrets_keep_lines] {
                    let (safe, count) = redact(&input);
                    assert_eq!(count, 1, "{safe}");
                    let json: serde_json::Value = serde_json::from_str(&safe).unwrap();
                    assert_eq!(json["port"], 8080);
                    assert_eq!(json["blob"].as_str().unwrap().trim_end(), REDACTED_MARKER);
                }
            }
        }
    }

    #[test]
    fn truncated_pem_in_diff_stops_before_source() {
        for prefix in ["-", "+", " ", ""] {
            let input = format!(
                "{prefix}-----BEGIN PRIVATE KEY-----\r\n{prefix}  ExampleData123==\r\n{prefix}unrelated_function();\r\n"
            );
            for redact in [redact_secrets, redact_secrets_keep_lines] {
                let (safe, count) = redact(&input);
                assert_eq!(count, 1);
                assert!(!safe.contains("ExampleData"), "{safe}");
                assert!(
                    safe.ends_with(&format!("\r\n{prefix}unrelated_function();\r\n")),
                    "{safe}"
                );
            }
        }
    }

    #[test]
    fn truncated_encrypted_pem_key_redacts_body() {
        let input = "-----BEGIN RSA PRIVATE KEY-----\n\
                     Proc-Type: 4,ENCRYPTED\n\
                     DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\
                     \n\
                     MIIEowIBAAKCAQEAv1234567890ABCDEF1234567890ABCDEF";
        let (out, _) = redact_secrets(input);
        assert!(!out.contains("MIIEowIBAAKCAQEA"), "{out}");
    }

    #[test]
    fn long_url_credentials_are_redacted_without_hiding_next_lines() {
        for value in ["a".repeat(4096), "b".repeat(4097), "密".repeat(16_384)] {
            let input = format!("fetch https://reader:{value}@example.invalid/repo\nnext line");
            let expected =
                format!("fetch https://reader:{REDACTED_MARKER}@example.invalid/repo\nnext line");
            for redact in [redact_secrets, redact_secrets_keep_lines] {
                let (safe, count) = redact(&input);
                assert_eq!(count, 1, "credential length {}", value.chars().count());
                assert!(safe == expected, "only the credential should be replaced");
            }
        }
    }

    #[test]
    fn url_credentials_redacts_jwt_longer_than_128_chars() {
        let token = "eyJhbGciOiJSUzI1NiJ9.".repeat(10);
        let input = format!("https://oauth2:{token}@git.example.com/org/repo.git");
        let (out, n) = redact_secrets(&input);
        assert!(n >= 1);
        assert!(!out.contains("eyJhbGciOiJSUzI1NiJ9"), "{out}");
    }

    #[test]
    fn log_tail_masks_late_assignments_and_split_keys_until_newline() {
        let padding = "例".repeat(200);
        for chunks in [
            vec![format!("{padding} password=example{padding}")],
            vec![format!("{padding} password=\"example{padding}")],
            vec![padding.clone(), " password=example".to_owned()],
            vec![
                format!("{padding} my_api_"),
                "key".to_owned(),
                "=".to_owned(),
            ],
            vec![format!("{padding} my_api_key=ab")],
        ] {
            let mut ctx = LogTailContext::default();
            for chunk in chunks {
                ctx.observe_evicted_bytes(chunk.as_bytes());
            }
            assert_eq!(
                redact_tail_with_context(&ctx, "retained123\nvisible\n"),
                format!("{REDACTED_MARKER}\nvisible\n")
            );
            ctx.observe_evicted_bytes(b"discarded\n");
            assert_eq!(redact_tail_with_context(&ctx, "visible"), "visible");
        }
    }

    #[test]
    fn log_tail_uses_only_the_rolling_overlap_at_the_retained_boundary() {
        let mut ctx = LogTailContext::default();
        let prefix = format!("{} passw", "例".repeat(200));
        ctx.observe_evicted_bytes(prefix.as_bytes());
        assert!(ctx.partial_line.len() <= 256 && prefix.ends_with(&ctx.partial_line));
        assert_eq!(
            redact_tail_with_context(&ctx, "ord=retained123\nvisible\n"),
            format!("ord={REDACTED_MARKER}\nvisible\n")
        );
        assert_eq!(
            redact_tail_with_context(&ctx, "ord instructions\nvisible\n"),
            "ord instructions\nvisible\n"
        );
    }

    #[test]
    fn log_tail_keeps_pem_context_across_removed_diff_lines() {
        let mut ctx = LogTailContext::default();
        for line in [
            "@@ -1,4 +1,0 @@\n",
            "------BEGIN PRIVATE KEY-----",
            "\n",
            "-DiscardedData123\n",
        ] {
            ctx.observe_evicted_bytes(line.as_bytes());
        }
        let safe = redact_tail_with_context(
            &ctx,
            "-RetainedData123\n------END PRIVATE KEY-----\n after\n",
        );
        assert_eq!(safe, format!("-{0}\n-{0}\n after\n", REDACTED_MARKER));
    }
    #[test]
    fn log_tail_keeps_bearer_and_yaml_state_across_hidden_fragment_boundaries() {
        let mut bearer = LogTailContext::default();
        bearer.observe_evicted_bytes(b"Authorization: Bearer");
        bearer.observe_evicted_bytes(b"\n");
        let token = "token".to_owned() + &"1234567890".repeat(3);
        let safe = redact_tail_with_context(&bearer, &format!("{token}\nvisible\n"));
        assert!(!safe.contains(&token), "{safe}");
        assert!(safe.contains("visible"), "{safe}");

        let mut yaml = LogTailContext::default();
        yaml.observe_evicted_bytes(b"password: ");
        yaml.observe_evicted_bytes(b"|\n");
        let safe = redact_tail_with_context(&yaml, "  list-value\nvisible\n");
        assert!(!safe.contains("list-value"), "{safe}");
        assert!(safe.contains("visible"), "{safe}");

        let mut ansi = LogTailContext::default();
        ansi.observe_evicted_bytes(b"Authorization: Bearer\x1b[0m");
        ansi.observe_evicted_bytes(b"\n");
        let ansi_token = "token456789012345678901234";
        let safe = redact_tail_with_context(&ansi, &format!("{ansi_token}\nvisible\n"));
        assert!(!safe.contains(ansi_token), "{safe}");
    }

    #[test]
    fn log_tail_replays_pem_yaml_and_bearer_hidden_boundaries() {
        let mut pem = LogTailContext::default();
        pem.observe_evicted_bytes(b"-----BEGIN RSA PRIVATE KEY-----");
        let pem_tail =
            "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\nvisible pem log\n";
        let pem_safe = redact_tail_with_context(&pem, pem_tail);
        assert!(!pem_safe.contains("MIIEowIBAAKCAQEA"), "{pem_safe}");
        assert!(!pem_safe.contains("PRIVATE KEY"), "{pem_safe}");
        assert!(pem_safe.contains("visible pem log"), "{pem_safe}");

        let mut yaml = LogTailContext::default();
        yaml.observe_evicted_bytes(b"password: ");
        yaml.observe_evicted_bytes(b"|\n");
        let yaml_safe = redact_tail_with_context(&yaml, "  hidden yaml value\nnormal yaml log\n");
        assert!(!yaml_safe.contains("hidden yaml value"), "{yaml_safe}");
        assert!(yaml_safe.contains("normal yaml log"), "{yaml_safe}");

        let mut bearer = LogTailContext::default();
        bearer.observe_evicted_bytes(b"Authorization: Bearer");
        let bearer_safe = redact_tail_with_context(&bearer, "\nnext normal log line\n");
        assert_eq!(bearer_safe, format!("{REDACTED_MARKER}\nnext normal log line\n"));
    }
}
