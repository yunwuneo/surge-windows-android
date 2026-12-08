use crate::write_atomic;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::future::Future;
use std::io::{self, Cursor, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelStatus {
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub geoip_srs_installed: bool,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

const GITHUB_RELEASES_LATEST_WEB: &str = "https://github.com/SagerNet/sing-box/releases/latest";
const GITHUB_RELEASES_LATEST_API: &str =
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
const GEOIP_CN_SRS_URLS: [&str; 2] = [
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
];

pub fn managed_bin_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("bin")
}

pub fn managed_ruleset_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("rulesets")
}

pub fn geoip_cn_srs_path(data_dir: &Path) -> PathBuf {
    managed_ruleset_dir(data_dir).join("geoip-cn.srs")
}

pub async fn ensure_geoip_cn_srs(data_dir: &Path) -> bool {
    let target = geoip_cn_srs_path(data_dir);
    if target.is_file() {
        return true;
    }
    if let Err(err) = fs::create_dir_all(managed_ruleset_dir(data_dir)) {
        tracing::warn!(%err, "Could not create the GeoIP ruleset directory");
        return false;
    }

    let client = match reqwest::Client::builder()
        .user_agent(concat!("surge-windows/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .timeout(std::time::Duration::from_secs(12))
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(%err, "Could not initialize the GeoIP download client");
            return false;
        }
    };

    for url in GEOIP_CN_SRS_URLS {
        let download = async {
            let bytes = client
                .get(url)
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            anyhow::ensure!(
                bytes.len() > 4 && bytes.starts_with(b"SRS"),
                "invalid SRS header"
            );
            write_atomic(&target, &bytes).context("writing geoip-cn.srs")
        };
        match download.await {
            Ok(()) => return true,
            Err(err) => {
                tracing::warn!(url, error = %format_args!("{err:#}"), "Could not provision geoip-cn.srs")
            }
        }
    }
    false
}

pub fn locate_singbox_binary(data_dir: &Path) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };

    let managed = managed_bin_dir(data_dir).join(exe_name);
    if managed.exists() {
        return Some(managed);
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

pub async fn probe_kernel_status(data_dir: &Path) -> KernelStatus {
    let geoip_srs_installed = geoip_cn_srs_path(data_dir).is_file();
    let Some(bin_path) = locate_singbox_binary(data_dir) else {
        return KernelStatus {
            installed: false,
            binary_path: None,
            version: None,
            geoip_srs_installed,
        };
    };

    let version = cached_kernel_version(&bin_path).await;

    KernelStatus {
        installed: true,
        binary_path: Some(bin_path.to_string_lossy().to_string()),
        version,
        geoip_srs_installed,
    }
}

type BinaryKey = (PathBuf, Option<SystemTime>, u64);

async fn cached_kernel_version(path: &Path) -> Option<String> {
    cached_version(path, || probe_version(path)).await
}

async fn cached_version<F: Future<Output = Option<String>>>(
    path: &Path,
    probe: impl FnOnce() -> F,
) -> Option<String> {
    static VERSIONS: LazyLock<Mutex<lru::LruCache<BinaryKey, String>>> =
        LazyLock::new(|| Mutex::new(lru::LruCache::new(NonZeroUsize::new(16).unwrap())));
    let metadata = fs::metadata(path).ok()?;
    let key = (path.to_owned(), metadata.modified().ok(), metadata.len());
    let mut versions = VERSIONS.lock().await;
    if let Some(version) = versions.get(&key) {
        return Some(version.clone());
    }
    let version = tokio::time::timeout(Duration::from_secs(3), probe())
        .await
        .ok()
        .flatten();
    if let Some(version) = &version {
        versions.put(key, version.clone());
    }
    version
}

async fn probe_version(path: &Path) -> Option<String> {
    let mut child = crate::driver::singbox_command(path)
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take().expect("version stdout piped");
    let mut bytes = Vec::new();
    (&mut stdout)
        .take(1024)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    tokio::io::copy(&mut stdout, &mut tokio::io::sink())
        .await
        .ok()?;
    if !child.wait().await.ok()?.success() {
        return None;
    }
    String::from_utf8_lossy(&bytes)
        .lines()
        .next()
        .map(str::trim)
        .map(str::to_owned)
}

const MAX_ZIP_SIZE: usize = 64 * 1024 * 1024;
const MAX_EXE_SIZE: u64 = 128 * 1024 * 1024;

fn allowed_download_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|host| host == "github.com" || host.ends_with(".githubusercontent.com"))
}

fn valid_tag(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    tag.len() <= 100
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

async fn read_download(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    anyhow::ensure!(
        response
            .content_length()
            .is_none_or(|bytes| bytes <= limit as u64),
        "GitHub 下载超出大小限制"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        anyhow::ensure!(
            chunk.len() <= limit - bytes.len(),
            "GitHub 下载超出大小限制"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Download the latest stable official `sing-box` release for Windows (`amd64` / `arm64`)
/// and optional `geoip-cn.srs` ruleset into `data_dir`.
pub async fn download_official_singbox(data_dir: &Path) -> Result<KernelStatus> {
    let bin_dir = managed_bin_dir(data_dir);
    let ruleset_dir = managed_ruleset_dir(data_dir);
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&ruleset_dir)?;

    let client = reqwest::Client::builder()
        .user_agent(concat!("surge-windows/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > 5 || !allowed_download_url(attempt.url()) {
                attempt.error("sing-box 下载重定向目标不受信任")
            } else {
                attempt.follow()
            }
        }))
        .timeout(Duration::from_secs(90))
        .build()?;

    let arch_suffix = if cfg!(target_arch = "aarch64") {
        "windows-arm64.zip"
    } else {
        "windows-amd64.zip"
    };

    let download_url = resolve_singbox_download_url(&client, arch_suffix).await?;

    let url = Url::parse(&download_url).context("无效的 sing-box 下载地址")?;
    anyhow::ensure!(allowed_download_url(&url), "sing-box 下载目标不受信任");
    let zip_resp = client
        .get(url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("下载 sing-box 压缩包失败")?;
    let zip_status = zip_resp.status();
    if !zip_status.is_success() {
        anyhow::bail!("下载 sing-box 压缩包返回 HTTP {zip_status}");
    }
    let zip_bytes = read_download(zip_resp, MAX_ZIP_SIZE)
        .await
        .context("读取 sing-box 压缩包数据失败")?;

    let target_exe = bin_dir.join("sing-box.exe");
    extract_singbox_exe(&zip_bytes, &target_exe)?;

    ensure_geoip_cn_srs(data_dir).await;

    Ok(probe_kernel_status(data_dir).await)
}

/// Resolve the latest stable sing-box release asset URL.
///
/// Prefers the GitHub web `releases/latest` 302 redirect (which is not subject
/// to the 60 req/hr unauthenticated `api.github.com` rate limit), and falls back
/// to the GitHub REST API if needed.
async fn resolve_singbox_download_url(
    client: &reqwest::Client,
    arch_suffix: &str,
) -> Result<String> {
    match resolve_via_web_redirect(arch_suffix).await {
        Ok(url) => Ok(url),
        Err(web_err) => resolve_via_github_api(client, arch_suffix)
            .await
            .map_err(|api_err| {
                anyhow::anyhow!(
                    "获取 sing-box 最新版本失败（页面跳转: {web_err}；GitHub API: {api_err}）"
                )
            }),
    }
}

async fn resolve_via_web_redirect(arch_suffix: &str) -> Result<String> {
    let no_redirect_client = reqwest::Client::builder()
        .user_agent(concat!("surge-windows/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    let resp = no_redirect_client
        .head(GITHUB_RELEASES_LATEST_WEB)
        .send()
        .await
        .context("请求 GitHub Releases 页面失败")?;

    anyhow::ensure!(
        resp.status().is_redirection(),
        "GitHub Releases 页面未返回版本跳转"
    );
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .with_context(|| format!("未收到版本跳转 Location（HTTP {}）", resp.status()))?;

    build_release_asset_url_from_tag_location(location, arch_suffix)
}

fn build_release_asset_url_from_tag_location(location: &str, arch_suffix: &str) -> Result<String> {
    let url = Url::parse(GITHUB_RELEASES_LATEST_WEB)?.join(location)?;
    anyhow::ensure!(
        allowed_download_url(&url) && url.host_str() == Some("github.com"),
        "无效的 GitHub 版本跳转目标"
    );
    let tag = url
        .path()
        .strip_prefix("/SagerNet/sing-box/releases/tag/")
        .filter(|tag| *tag != "latest" && valid_tag(tag))
        .context("无效的 sing-box 版本号")?;

    let version = tag.strip_prefix('v').unwrap_or(tag);
    Ok(format!(
        "https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{version}-{arch_suffix}"
    ))
}

async fn resolve_via_github_api(client: &reqwest::Client, arch_suffix: &str) -> Result<String> {
    let resp = client
        .get(GITHUB_RELEASES_LATEST_API)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .context("请求 GitHub Releases API 失败")?;

    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("GitHub API 返回 HTTP {status}");
    }

    let release: GithubRelease =
        serde_json::from_slice(&read_download(resp, 2 * 1024 * 1024).await?)
            .context("解析 GitHub Release JSON 失败")?;
    anyhow::ensure!(valid_tag(&release.tag_name), "无效的 sing-box 版本号");

    let asset = release
        .assets
        .iter()
        .find(|a| a.name.ends_with(arch_suffix) && !a.name.contains("legacy"))
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.ends_with(arch_suffix))
        })
        .with_context(|| {
            format!(
                "未在 sing-box {} 发布包中找到匹配的 {}",
                release.tag_name, arch_suffix
            )
        })?;

    let asset_url = Url::parse(&asset.browser_download_url)?;
    anyhow::ensure!(
        allowed_download_url(&asset_url),
        "sing-box 下载目标不受信任"
    );
    Ok(asset.browser_download_url.clone())
}

fn extract_singbox_exe(zip_bytes: &[u8], target_exe: &Path) -> Result<()> {
    let reader = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader).context("解压 sing-box ZIP 归档失败")?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().replace('\\', "/");
        if name.ends_with("/sing-box.exe") || name == "sing-box.exe" {
            anyhow::ensure!(entry.size() <= MAX_EXE_SIZE, "sing-box.exe 超出大小限制");
            let mut magic = [0u8; 2];
            entry.read_exact(&mut magic)?;
            anyhow::ensure!(&magic == b"MZ", "sing-box.exe 缺少 PE 文件头");
            let mut temporary = tempfile::NamedTempFile::new_in(
                target_exe.parent().context("无效的内核安装目录")?,
            )?;
            temporary.write_all(&magic)?;
            let size = io::copy(&mut entry.take(MAX_EXE_SIZE - 1), &mut temporary)? + 2;
            anyhow::ensure!(size <= MAX_EXE_SIZE, "sing-box.exe 超出大小限制");
            temporary.as_file().sync_all()?;
            temporary
                .persist(target_exe)
                .with_context(|| format!("无法替换 {}", target_exe.display()))?;
            return Ok(());
        }
    }

    anyhow::bail!("在下载的 ZIP 包中未找到 sing-box.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn caches_concurrent_version_probes_and_invalidates_replaced_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kernel");
        fs::write(&path, "first").unwrap();
        let runs = std::cell::Cell::new(0);
        let probe = || async {
            runs.set(runs.get() + 1);
            tokio::task::yield_now().await;
            Some(format!("version {}", runs.get()))
        };
        let (first, second) =
            tokio::join!(cached_version(&path, probe), cached_version(&path, probe));
        assert_eq!(first.as_deref(), Some("version 1"));
        assert_eq!(second, first);
        fs::write(&path, "a replaced kernel").unwrap();
        assert_eq!(
            cached_version(&path, probe).await.as_deref(),
            Some("version 2")
        );
        assert_eq!(runs.get(), 2);
    }

    #[tokio::test]
    async fn unsuccessful_version_probe_is_retried() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(cached_version(file.path(), || async { None }).await, None);
        assert_eq!(
            cached_version(file.path(), || async { Some("retry".into()) })
                .await
                .as_deref(),
            Some("retry")
        );
        assert_eq!(
            cached_version(file.path(), || async { None })
                .await
                .as_deref(),
            Some("retry")
        );
    }

    #[test]
    fn rejects_invalid_github_hosts_and_tags() {
        for url in [
            "http://github.com/a",
            "https://github.com.evil.test/a",
            "https://github.com@evil.test/a",
            "https://github.com:8443/a",
        ] {
            assert!(!allowed_download_url(&Url::parse(url).unwrap()), "{url}");
        }
        assert!(allowed_download_url(
            &Url::parse("https://release-assets.githubusercontent.com/file").unwrap()
        ));
        for tag in ["..", "v1%2Fother", "v1/other", "v1+metadata", " latest"] {
            assert!(!valid_tag(tag), "{tag}");
        }
        assert!(build_release_asset_url_from_tag_location(
            "https://evil.test/SagerNet/sing-box/releases/tag/v1.0",
            "windows-amd64.zip"
        )
        .is_err());
    }

    #[test]
    fn replaces_executable_only_after_archive_and_magic_validation() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("sing-box.exe");
        fs::write(&target, b"MZ previous").unwrap();
        let zip_with = |payload: &[u8]| {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            zip.start_file(
                "nested/sing-box.exe",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(payload).unwrap();
            zip.finish().unwrap().into_inner()
        };
        assert!(extract_singbox_exe(&zip_with(b"invalid"), &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"MZ previous");
        extract_singbox_exe(&zip_with(b"MZ candidate"), &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"MZ candidate");
    }

    #[tokio::test]
    async fn reuses_staged_geoip_ruleset() {
        let data = tempfile::tempdir().unwrap();
        fs::create_dir_all(managed_ruleset_dir(data.path())).unwrap();
        let staged = b"SRS\x01fixture";
        let path = geoip_cn_srs_path(data.path());
        fs::write(&path, staged).unwrap();
        assert!(ensure_geoip_cn_srs(data.path()).await);
        assert_eq!(fs::read(path).unwrap(), staged);
    }

    #[test]
    fn builds_asset_url_from_github_redirect_location() {
        let url = build_release_asset_url_from_tag_location(
            "https://github.com/SagerNet/sing-box/releases/tag/v1.14.7",
            "windows-amd64.zip",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/sing-box-1.14.7-windows-amd64.zip"
        );
    }
}
