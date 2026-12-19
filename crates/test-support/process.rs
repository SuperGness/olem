// Run the same test under a fresh environment. A lock in this process cannot
// protect dependency and background threads that read PATH or Cargo settings.
pub fn test_process(test: impl FnOnce()) -> tokio::process::Command {
    let name = std::any::type_name_of_val(&test)
        .rsplit("::")
        .next()
        .unwrap();
    let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", name, "--nocapture", "--color", "never"])
        .kill_on_drop(true);
    cmd
}

pub async fn run_process(cmd: &mut tokio::process::Command) {
    let result = cmd.output().await.unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "isolated test failed ({}): {stdout}{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
}

pub async fn rerun_with_env(test: impl FnOnce(), settings: &[(&str, Option<&str>)]) -> bool {
    if settings
        .iter()
        .all(|&(key, value)| std::env::var_os(key).as_deref() == value.map(std::ffi::OsStr::new))
    {
        return false;
    }
    let mut cmd = test_process(test);
    for &(key, value) in settings {
        if let Some(value) = value {
            cmd.env(key, value);
        } else {
            cmd.env_remove(key);
        }
    }
    run_process(&mut cmd).await;
    true
}
