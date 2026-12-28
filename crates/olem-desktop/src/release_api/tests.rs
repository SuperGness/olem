use super::*;

const MAC: &str = "aarch64-apple-darwin";

#[test]
fn public_queries_share_the_origin_without_github_credentials() -> Result<()> {
    let cli = SemVer::parse("v0.1.16")?;
    for (request, path) in [
        (
            Request::DesktopUpdate(MAC),
            format!(
                "olem-desktop/updates/check?currentVersion={}&target={MAC}",
                env!("CARGO_PKG_VERSION")
            ),
        ),
        (
            Request::CliVersions {
                target: MAC,
                offset: 5,
            },
            format!("olem/versions?target={MAC}&limit=5&offset=5"),
        ),
        (Request::CliVersion(&cli), "olem/versions/0.1.16".into()),
    ] {
        for (origin, base) in [
            (None, "https://release.olemer.com"),
            (Some(""), "https://release.olemer.com"),
            (
                Some("https://codey-release-admin.kimzane9991.workers.dev/"),
                "https://codey-release-admin.kimzane9991.workers.dev",
            ),
            (
                Some("https://updates.example.org/"),
                "https://updates.example.org",
            ),
        ] {
            let cmd = request.command(origin)?;
            let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
            assert_eq!(args[0], "--disable");
            assert!(args.windows(2).any(|p| p == ["--proto", "=https"]));
            assert!(args.windows(2).any(|p| p == ["--retry", "2"]));
            assert!(args.contains(&"--max-time"));
            assert_eq!(
                *args.last().unwrap(),
                format!("{base}/api/public/projects/{path}")
            );
            for key in ["GH_TOKEN", "GITHUB_TOKEN"] {
                assert!(cmd.get_envs().any(|(k, v)| k == key && v.is_none()));
            }
        }
        assert!(request.command(Some("http://updates.example.org")).is_err());
        assert!(
            request
                .command(Some("https://user@updates.example.org"))
                .is_err()
        );
    }
    let rc = SemVer::parse("0.1.17-rc.1")?;
    assert!(Request::CliVersion(&rc).command(None).is_err());
    Ok(())
}
