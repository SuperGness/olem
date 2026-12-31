use anyhow::{Context, Result, ensure};
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use std::{fs::File, io::Write, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadProgress {
    Connecting,
    Receiving { received: u64, total: Option<u64> },
    Verifying,
}

fn allowed_redirect(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        )
}

// 在管理线程上为每次更新新建客户端，读取当前系统代理和环境变量。
#[tokio::main(flavor = "current_thread")]
pub(super) async fn release(
    url: &str,
    file: &Path,
    sha_url: &str,
    sha: &Path,
    mut progress: impl FnMut(DownloadProgress),
) -> Result<()> {
    progress(DownloadProgress::Connecting);
    let client = Client::builder()
        .user_agent(concat!("Olem-Desktop/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() < 5 && allowed_redirect(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("GitHub 发布文件重定向无效")
            }
        }))
        .build()
        .context("创建下载客户端失败")?;
    fetch(&client, sha_url, sha, 4096, 15, |_, _| {})
        .await
        .context("下载 SHA-256 校验文件失败")?;
    fetch(
        &client,
        url,
        file,
        64 * 1024 * 1024,
        180,
        |received, total| {
            progress(DownloadProgress::Receiving { received, total });
        },
    )
    .await
    .context("下载 GitHub 安装包失败")?;
    progress(DownloadProgress::Verifying);
    Ok(())
}

async fn fetch(
    client: &Client,
    url: &str,
    path: &Path,
    limit: u64,
    seconds: u64,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<()> {
    // 重试共用原有的 210 秒上限，避免慢连接让窗口关闭时长时间等待。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(210);
    let mut retries = 3;
    let mut response = loop {
        let result = client
            .get(url)
            .timeout(
                Duration::from_secs(seconds)
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
            )
            .send()
            .await
            .map_err(reqwest::Error::without_url);
        let transient = match &result {
            Ok(r) => matches!(
                r.status().as_u16(),
                408 | 429 | 500 | 502 | 503 | 504 | 522 | 524
            ),
            Err(e) => e.is_connect() || e.is_timeout(),
        };
        if !transient
            || retries == 0
            || tokio::time::Instant::now() + Duration::from_secs(1) >= deadline
        {
            break result.context("连接 GitHub 下载服务失败，请检查网络和系统代理")?;
        }
        retries -= 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    ensure!(
        response.status() == StatusCode::OK,
        "GitHub 返回 HTTP {}",
        response.status()
    );
    let total = response.content_length();
    ensure!(
        total.is_none_or(|n| n > 0 && n <= limit),
        "发布文件大小无效"
    );
    let mut file = File::create(path).with_context(|| format!("无法创建 {}", path.display()))?;
    let mut received = 0;
    progress(received, total);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("下载中断，请检查网络和系统代理")?
    {
        received += chunk.len() as u64;
        ensure!(received <= total.unwrap_or(limit), "发布文件超过大小限制");
        file.write_all(&chunk).context("写入下载文件失败")?;
        progress(received, total);
    }
    ensure!(
        received > 0 && total.is_none_or(|n| n == received),
        "发布文件下载不完整"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn redirects_stay_on_github_https() {
        for (url, allowed) in [
            ("https://release-assets.githubusercontent.com/pkg", true),
            ("http://github.com/pkg", false),
            ("https://github.com.example.org/pkg", false),
            ("https://github.com:8443/pkg", false),
        ] {
            assert_eq!(allowed_redirect(&Url::parse(url).unwrap()), allowed);
        }
    }

    #[tokio::test]
    async fn download_reports_bytes_and_rejects_incomplete_or_oversized_files() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/file", server.local_addr()?);
        let client = Client::builder().no_proxy().build()?;
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("download");
        for (header, expected) in [
            ("Content-Length: 4\r\n", Some(Some(4))),
            ("", Some(None)),
            ("Content-Length: 5\r\n", None),
            ("Content-Length: 9\r\n", None),
        ] {
            let socket = server.try_clone()?;
            let reply = std::thread::spawn(move || -> std::io::Result<()> {
                let (mut stream, _) = socket.accept()?;
                for line in BufReader::new(&stream).lines() {
                    if line?.is_empty() {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n{header}\r\ndata"
                )
            });
            let mut events = Vec::new();
            let result = fetch(&client, &url, &file, 8, 3, |n, total| {
                events.push((n, total))
            })
            .await;
            reply.join().unwrap()?;
            if let Some(total) = expected {
                result?;
                assert_eq!(std::fs::read(&file)?, b"data");
                assert_eq!(events.first(), Some(&(0, total)));
                assert_eq!(events.last(), Some(&(4, total)));
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }
}
