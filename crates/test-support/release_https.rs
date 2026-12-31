//! Run these cases through scripts/test-release-https.py with a disposable CA.
use anyhow::Result;

pub fn exercise(fetch: impl Fn(&str, usize) -> Result<Vec<u8>>) {
    let port: u16 = std::env::var("OLEM_TEST_HTTPS_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let origin = format!("https://127.0.0.1:{port}");
    let expected = br#"{"version":"1.2.3"}"#;
    let check = |case| assert_eq!(fetch(&origin, case).unwrap(), expected, "case={case}");
    check(0); // Multiple short reads.
    for case in [1, 4, 5, 6] {
        assert!(
            fetch(&origin, case).is_err(),
            "accepted invalid response for case={case}"
        );
        check(0);
    }
    check(2); // Transient 503, then success.
    check(3); // Timeout after the first bytes, then success.
    check(0);
}
