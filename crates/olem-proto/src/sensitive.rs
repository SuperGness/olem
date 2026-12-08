use std::path::Path;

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

/// Returns true if a path targets credentials or secrets that must never enter model context.
pub fn is_sensitive_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if name.is_empty() {
        return false;
    }
    if sensitive_file_name(&name) {
        return true;
    }
    if let Some(parent) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        && (SECRET_DIRS.contains(&parent.as_str())
            || (parent == ".docker" && name == "config.json"))
    {
        return true;
    }
    let mut rest = name.as_str();
    let mut stripped = false;
    while let Some(next) = BACKUP_SUFFIXES.iter().find_map(|s| rest.strip_suffix(s)) {
        rest = next;
        stripped = true;
    }
    stripped && !rest.is_empty() && sensitive_file_name(rest)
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
        ] {
            assert!(is_sensitive_path(Path::new(p)), "{p} should be sensitive");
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
}
