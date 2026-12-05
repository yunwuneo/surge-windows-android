use crate::write_atomic;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use tokio::process::Command;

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
        .user_agent("surge-windows/0.1.0")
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

    let mut cmd = Command::new(&bin_path);
    cmd.arg("version");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let version = match cmd.output().await {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            text.lines().next().map(|l| l.trim().to_string())
        }
        _ => None,
    };

    KernelStatus {
        installed: true,
        binary_path: Some(bin_path.to_string_lossy().to_string()),
        version,
        geoip_srs_installed,
    }
}

/// Download the latest stable official `sing-box` release for Windows (`amd64` / `arm64`)
/// and optional `geoip-cn.srs` ruleset into `data_dir`.
pub async fn download_official_singbox(data_dir: &Path) -> Result<KernelStatus> {
    let bin_dir = managed_bin_dir(data_dir);
    let ruleset_dir = managed_ruleset_dir(data_dir);
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&ruleset_dir)?;

    let client = reqwest::Client::builder()
        .user_agent("surge-windows/0.1.0")
        .timeout(std::time::Duration::from_secs(90))
        .build()?;

    let arch_suffix = if cfg!(target_arch = "aarch64") {
        "windows-arm64.zip"
    } else {
        "windows-amd64.zip"
    };

    let download_url = resolve_singbox_download_url(&client, arch_suffix).await?;

    let zip_resp = client
        .get(&download_url)
        .send()
        .await
        .with_context(|| format!("下载 sing-box 压缩包失败 ({download_url})"))?;
    let zip_status = zip_resp.status();
    if !zip_status.is_success() {
        anyhow::bail!("下载 sing-box 压缩包返回 HTTP {zip_status} ({download_url})");
    }
    let zip_bytes = zip_resp
        .bytes()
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
        .user_agent("surge-windows/0.1.0")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    let resp = no_redirect_client
        .head(GITHUB_RELEASES_LATEST_WEB)
        .send()
        .await
        .context("请求 GitHub Releases 页面失败")?;

    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .with_context(|| format!("未收到版本跳转 Location（HTTP {}）", resp.status()))?;

    build_release_asset_url_from_tag_location(location, arch_suffix)
}

fn build_release_asset_url_from_tag_location(location: &str, arch_suffix: &str) -> Result<String> {
    let clean = location
        .split(['?', '#'])
        .next()
        .unwrap_or(location)
        .trim_end_matches('/');
    let tag = clean
        .rsplit('/')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "latest")
        .with_context(|| format!("无法从跳转地址解析版本号: {location}"))?;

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

    let release: GithubRelease = resp.json().await.context("解析 GitHub Release JSON 失败")?;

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

    Ok(asset.browser_download_url.clone())
}

fn extract_singbox_exe(zip_bytes: &[u8], target_exe: &Path) -> Result<()> {
    let reader = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader).context("解压 sing-box ZIP 归档失败")?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().replace('\\', "/");
        if name.ends_with("/sing-box.exe") || name == "sing-box.exe" {
            let mut out_file = fs::File::create(target_exe)
                .with_context(|| format!("无法写入 {}", target_exe.display()))?;
            std::io::copy(&mut entry, &mut out_file)?;
            return Ok(());
        }
    }

    anyhow::bail!("在下载的 ZIP 包中未找到 sing-box.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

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
