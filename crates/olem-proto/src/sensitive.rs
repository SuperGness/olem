use std::path::{Component, Path};

const ENV_TEMPLATE_NAMES: &[&str] = &[".env.example", ".env.sample", ".env.template", ".env.dist"];
const ENV_SUFFIX_TEMPLATES: &[&str] = &["example.env", "sample.env", "template.env"];
const ENV_DOT_SUFFIXES: &[&str] = &[
    "production",
    "prod",
    "staging",
    "stage",
    "development",
    "dev",
    "local",
    "test",
    "secret",
    "secrets",
    "private",
];
const EXACT_NAMES: &[&str] = &[
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials",
    "credentials.json",
    "credentials.toml",
    "credentials.yaml",
    "credentials.yml",
    "credentials.xml",
    "credentials.ini",
    ".git-credentials",
    ".vault-token",
    ".npmrc",
    ".netrc",
    ".pypirc",
    "master.key",
    ".htpasswd",
    ".pgpass",
    ".my.cnf",
    ".boto",
    ".s3cfg",
    ".dockercfg",
    "kubeconfig",
    ".terraformrc",
    "terraform.rc",
];
const SECRET_STEM_EXTS: &[&str] = &[
    "yaml",
    "yml",
    "json",
    "toml",
    "ini",
    "env",
    "txt",
    "properties",
    "xml",
    "conf",
    "cfg",
];
const SECRET_FILE_EXTS: &[&str] = &[
    "pem",
    "key",
    "p12",
    "pfx",
    "jks",
    "keystore",
    "kdbx",
    "tfvars",
    "tfstate",
    "ovpn",
    "keytab",
    "kubeconfig",
];
const SSH_KEY_PREFIXES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];
const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube"];
const BACKUP_SUFFIXES: &[&str] = &[
    ".bak", ".old", ".orig", ".backup", ".save", ".swp", ".tmp", "~",
];

fn sensitive_file_name(name: &str) -> bool {
    if name == ".env" || (name.starts_with(".env.") && !ENV_TEMPLATE_NAMES.contains(&name)) {
        return true;
    }
    if name == ".envrc" {
        return true;
    }
    if name.ends_with(".env") && !ENV_SUFFIX_TEMPLATES.contains(&name) {
        return true;
    }
    if let Some(s) = name.strip_prefix("env.")
        && ENV_DOT_SUFFIXES.contains(&s)
    {
        return true;
    }
    if EXACT_NAMES.contains(&name) {
        return true;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) => (stem, ext),
        None => (name, ""),
    };
    if (stem == "secret" || stem == "secrets") && SECRET_STEM_EXTS.contains(&ext) {
        return true;
    }
    if name.ends_with(".json")
        && (name.contains("service-account")
            || name.contains("service_account")
            || name.contains("serviceaccount")
            || name.starts_with("client_secret"))
    {
        return true;
    }
    if SECRET_FILE_EXTS.contains(&ext)
        || name.ends_with(".tfvars.json")
        || name.ends_with(".tfstate.backup")
    {
        return true;
    }
    SSH_KEY_PREFIXES.iter().any(|p| name.starts_with(p)) && !name.ends_with(".pub")
}

#[inline]
fn with_ascii_lower_str(raw: &str, f: impl FnOnce(&str) -> bool) -> bool {
    if !raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(raw);
    }
    if raw.len() <= 256 {
        let mut buf = [0u8; 256];
        buf[..raw.len()].copy_from_slice(raw.as_bytes());
        buf[..raw.len()].make_ascii_lowercase();
        // SAFETY: `raw` is valid UTF-8 and ASCII lowercasing preserves all UTF-8 byte boundaries.
        let lowered = unsafe { std::str::from_utf8_unchecked(&buf[..raw.len()]) };
        return f(lowered);
    }
    let owned = raw.to_ascii_lowercase();
    f(&owned)
}

/// Returns true if a path targets credentials or secrets that must never enter model context.
///
/// Security classification notes:
/// - Evaluates non-UTF-8 OS path components lossily (`to_string_lossy`) so invalid UTF-8 bytes
///   cannot bypass secret-extension or `.env` checks (fail-closed for matching patterns).
/// - Treats any ancestor directory matching `SECRET_DIRS` (`.ssh`, `.aws`, `.gnupg`, `.kube`) as
///   sensitive at arbitrary nesting depth (e.g. `.ssh/sub/key`, `.aws/sso/cache/token.json`), plus
///   `.docker/config.json` (and backup suffixes thereof).
/// - Zero heap allocations for valid UTF-8 paths with filenames up to 256 bytes.
fn strip_windows_ads_and_trailing(name: &str) -> &str {
    // Windows NTFS Alternate Data Streams (`file.env::$DATA`, `.env:stream`) and Win32
    // silent stripping of trailing dots/spaces (`.env `, `server.pem.`) resolve to the base file.
    let base = match name.split_once(':') {
        Some((before, _)) if !before.is_empty() => before,
        _ => name,
    };
    base.trim_end_matches(['.', ' '])
}

pub fn is_sensitive_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(dir_os) = comp {
            let dir_raw = dir_os.to_string_lossy();
            let dir_name = strip_windows_ads_and_trailing(&dir_raw);
            if SECRET_DIRS
                .iter()
                .any(|secret_dir| dir_name.eq_ignore_ascii_case(secret_dir))
            {
                return true;
            }
        }
    }
    let Some(os_name) = path.file_name() else {
        return false;
    };
    let lossy_name = os_name.to_string_lossy();
    if lossy_name.is_empty() {
        return false;
    }
    let clean_name = strip_windows_ads_and_trailing(&lossy_name);
    if clean_name.is_empty() {
        return false;
    }
    with_ascii_lower_str(clean_name, |name| {
        if sensitive_file_name(name) {
            return true;
        }
        let mut rest = name;
        let mut stripped = false;
        while let Some(next) = BACKUP_SUFFIXES.iter().find_map(|s| rest.strip_suffix(s)) {
            rest = next.trim_end_matches(['.', ' ']);
            stripped = true;
        }
        if stripped && !rest.is_empty() && sensitive_file_name(rest) {
            return true;
        }
        if let Some(parent) = path.parent()
            && let Some(imm) = parent.file_name()
            && strip_windows_ads_and_trailing(&imm.to_string_lossy())
                .eq_ignore_ascii_case(".docker")
            && (name == "config.json" || (stripped && rest == "config.json"))
        {
            return true;
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_sensitive_paths() {
        for p in [
            ".env",
            ".env.production",
            ".envrc",
            "prod.env",
            "config/local.env",
            "env.production",
            "terraform.tfvars",
            "x.auto.tfvars",
            "prod.tfvars.json",
            "terraform.tfstate",
            "terraform.tfstate.backup",
            "secret.yaml",
            "secrets.toml",
            "secrets.yml",
            "service-account.json",
            "my-service_account-key.json",
            "client_secret_123.json",
            ".htpasswd",
            "kubeconfig",
            "dev.kubeconfig",
            ".kube/config",
            ".docker/config.json",
            ".ssh/known_hosts",
            ".aws/config",
            "id_rsa.bak",
            "id_ed25519_work",
            "server.key.bak",
            "server.pem.old",
            ".env.bak",
            ".env~",
            "certs/server.pem",
            "ssh/id_rsa",
            ".pgpass",
            "credentials.yml",
            "vpn.ovpn",
            ".ENV.LOCAL",
            "Config/PROD.ENV",
            ".SSH/known_hosts",
            ".ssh/nested/work/custom_identity",
            ".aws/sso/cache/abc123.txt",
            ".gnupg/private-keys-v1.d/key.grip",
            ".kube/clusters/prod/config",
            ".docker/config.json.bak",
            ".env::$DATA",
            ".env:secret",
            ".env ",
            ".env.",
            "certs/server.pem::$DATA",
            "certs/server.pem.",
            "certs/server.pem ",
            "credentials.json ",
            ".npmrc::$DATA",
            ".ssh /id_rsa",
            ".docker /config.json ",
            "id_rsa.bak ",
        ] {
            assert!(is_sensitive_path(Path::new(p)), "{p} should be sensitive");
        }
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            for raw in [
                &b"secret\xff.pem"[..],
                &b".env.\xfflocal"[..],
                &b".ssh/non_utf8_\xfe"[..],
            ] {
                let p = Path::new(OsStr::from_bytes(raw));
                assert!(
                    is_sensitive_path(p),
                    "non-UTF-8 path {raw:?} should be classified sensitive"
                );
            }
            let safe_non_utf8 = Path::new(OsStr::from_bytes(b"src/readme_\xff.md"));
            assert!(!is_sensitive_path(safe_non_utf8));
        }
    }

    #[test]
    fn allows_ordinary_paths() {
        for p in [
            ".env.example",
            ".env.dist",
            "example.env",
            "env.rs",
            "env.d.ts",
            "src/env.ts",
            "environment.ts",
            "secrets.rs",
            "secret.go",
            "secrets.py",
            "token.rs",
            "credentials.rs",
            "id_rsa.pub",
            "id_ed25519.pub",
            "config.json",
            "docker/config.json",
            "kube/config",
            "package.json",
            "Cargo.lock",
            "README.md",
            "src/main.rs",
            "src/key.rs",
            "keys.ts",
            "main.rs.bak",
        ] {
            assert!(!is_sensitive_path(Path::new(p)), "{p} should be allowed");
        }
    }

    #[test]
    fn flags_secret_directories_and_trailing_dot_leaves() {
        for p in [".ssh", ".aws", "/home/u/.ssh", ".ssh/...", ".aws/ "] {
            assert!(is_sensitive_path(Path::new(p)), "{p} should be sensitive");
        }
    }
}
