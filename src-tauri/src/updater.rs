use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, CONTENT_LENGTH, ETAG, LOCATION};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::{
    fs,
    sync::{watch, Mutex},
};
use url::{Host, Url};

const UPDATE_PORTAL: &str = "https://updates.neo7.cn/";
const UPDATE_HOST: &str = "updates.neo7.cn";
const UPDATE_CHANNEL: &str = "beta";
const UPDATE_TOKEN: &str = "X-Update-Token";
const MAX_REDIRECTS: usize = 5;
const MAX_CHECK_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const PROGRESS_EVENT: &str = "surge://update-download-progress";
const UPDATE_BUSY: &str = "已有更新操作正在进行，请稍后重试。";

#[derive(Default)]
pub(crate) struct UpdateState {
    session: Mutex<UpdateSession>,
    cancel_download: watch::Sender<()>,
}

#[derive(Default)]
struct UpdateSession {
    available: Option<AppUpdateCheckResult>,
    downloaded: Option<DownloadedUpdateInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum PackageKind {
    Exe,
    Msi,
}

impl PackageKind {
    fn from_extension(extension: &str) -> Option<Self> {
        match extension.to_ascii_lowercase().as_str() {
            "exe" => Some(Self::Exe),
            "msi" => Some(Self::Msi),
            _ => None,
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Exe => "exe",
            Self::Msi => "msi",
        }
    }

    fn magic(self) -> &'static [u8] {
        match self {
            Self::Exe => b"MZ",
            Self::Msi => b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppUpdateCheckResult {
    current_version: String,
    latest_version: Option<String>,
    channel: &'static str,
    update_available: bool,
    critical: bool,
    changelog: Option<String>,
    #[serde(skip)]
    download_url: Option<Url>,
    #[serde(skip)]
    package_kind: Option<PackageKind>,
    #[serde(skip)]
    expected_sha256: Option<String>,
    #[serde(skip)]
    expected_md5: Option<String>,
    token_configured: bool,
    portal_url: &'static str,
}

impl AppUpdateCheckResult {
    fn empty(current_version: String, token_configured: bool) -> Self {
        Self {
            current_version,
            latest_version: None,
            channel: UPDATE_CHANNEL,
            update_available: false,
            critical: false,
            changelog: None,
            download_url: None,
            package_kind: None,
            expected_sha256: None,
            expected_md5: None,
            token_configured,
            portal_url: UPDATE_PORTAL,
        }
    }
}

#[derive(Debug, Deserialize)]
struct CheckVersionResponse {
    update_available: bool,
    critical: Option<bool>,
    version: Option<String>,
    changelog: Option<String>,
    update_url_exe: Option<String>,
    update_url_msi: Option<String>,
    update_url: Option<String>,
    url: Option<String>,
    sha256: Option<String>,
    md5: Option<String>,
    hashes: Option<PublishedHashes>,
}

#[derive(Debug, Deserialize)]
struct PublishedHashes {
    sha256: Option<String>,
    md5: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DownloadedUpdateInfo {
    file_path: PathBuf,
    file_name: String,
    size_bytes: u64,
    sha256: String,
    md5: String,
    verified_integrity: bool,
    package_kind: PackageKind,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InstallUpdateError {
    message: String,
    installer_invalid: bool,
}

impl InstallUpdateError {
    fn new(error: impl std::fmt::Display, installer_invalid: bool) -> Self {
        Self {
            message: error.to_string(),
            installer_invalid,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DownloadProgress {
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    percent: Option<f64>,
}

fn configured_token() -> Result<Option<HeaderValue>> {
    option_env!("TEAM_UPDATE_TOKEN")
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(|token| {
            let mut header = HeaderValue::from_str(token)
                .map_err(|_| anyhow!("当前安装包的 TEAM_UPDATE_TOKEN 格式无效。"))?;
            header.set_sensitive(true);
            Ok(header)
        })
        .transpose()
}

fn update_client() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
}

fn check_version_url(origin: &Url, version: &str) -> Result<Url> {
    let mut url = origin.join("/checkVersion")?;
    url.query_pairs_mut().extend_pairs([
        ("app_name", "surge"),
        ("owner", "admin"),
        ("version", version),
        ("channel", UPDATE_CHANNEL),
        ("platform", "windows"),
        ("arch", "amd64"),
        ("updater", "manual"),
    ]);
    Ok(url)
}

fn validate_download_url(url: &Url, extra_allowed_hosts: &[&str]) -> Result<()> {
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("更新下载地址必须是有效的 HTTPS 地址。");
    }
    let allowed = matches!(url.host(), Some(Host::Domain(host))
        if host == UPDATE_HOST || host.strip_suffix(".aliyuncs.com")
            .is_some_and(|prefix| prefix.split('.').all(|label| !label.is_empty())));
    if !allowed
        && !url
            .host_str()
            .is_some_and(|host| extra_allowed_hosts.contains(&host))
    {
        bail!("安装包下载地址不在允许的域名列表中。");
    }
    Ok(())
}

fn request(client: &Client, url: Url, token: Option<&HeaderValue>) -> reqwest::RequestBuilder {
    let request = client.get(url).header(ACCEPT_ENCODING, "identity");
    if let Some(token) = token {
        return request.header(UPDATE_TOKEN, token.clone());
    }
    request
}

fn infer_version(filename: &str) -> Option<String> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:^|[^\d.])(\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?(?:(?:\+|%2[Bb])[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?)(?:$|[^\d.])")
            .expect("valid version pattern")
    });
    let stem = match filename.rsplit_once('.') {
        Some((stem, extension)) if PackageKind::from_extension(extension).is_some() => stem,
        _ => filename,
    };
    let stem = stem.strip_suffix("-setup").unwrap_or(stem);
    let stem = stem.strip_suffix("-x64").unwrap_or(stem);
    VERSION
        .captures(stem)
        .map(|capture| capture[1].replace("%2B", "+").replace("%2b", "+"))
}

fn normalize_hex(value: &str, width: usize) -> Option<String> {
    (value.len() == width && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn published_hash(
    primary: Option<String>,
    nested: Option<String>,
    width: usize,
    name: &str,
) -> Result<Option<String>> {
    let mut expected = None;
    for value in [primary, nested].into_iter().flatten() {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let hash = normalize_hex(value, width)
            .ok_or_else(|| anyhow!("更新源提供的 {name} 校验值格式无效。"))?;
        if expected.as_ref().is_some_and(|prior| prior != &hash) {
            bail!("更新源提供了不一致的 {name} 校验值。");
        }
        expected = Some(hash);
    }
    Ok(expected)
}

fn parse_check_result(
    response: CheckVersionResponse,
    current_version: String,
) -> Result<AppUpdateCheckResult> {
    let mut result = AppUpdateCheckResult::empty(current_version, true);
    result.latest_version = response
        .version
        .as_deref()
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .map(str::to_owned);
    result.critical = response.critical.unwrap_or_default();
    result.changelog = response.changelog;
    if !response.update_available {
        return Ok(result);
    }

    let (download_url, kind) = [
        (response.update_url_exe, Some(PackageKind::Exe)),
        (response.update_url_msi, Some(PackageKind::Msi)),
        (response.update_url, None),
        (response.url, None),
    ]
    .into_iter()
    .find_map(|(url, kind)| Some((url.filter(|value| !value.trim().is_empty())?, kind)))
    .context("更新源没有提供 Windows 安装包下载地址。")?;
    let url = Url::parse(download_url.trim()).context("更新源返回了无效的下载地址。")?;
    validate_download_url(&url, &[])?;
    let filename = url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .unwrap_or_default();
    let kind = kind
        .or_else(|| {
            let (_, extension) = filename.rsplit_once('.')?;
            PackageKind::from_extension(extension)
        })
        .context("更新源没有提供可识别的 Windows 安装包格式。")?;
    if result.latest_version.is_none() {
        result.latest_version = infer_version(filename);
    }

    let nested = response.hashes.unwrap_or(PublishedHashes {
        sha256: None,
        md5: None,
    });
    result.expected_sha256 = published_hash(response.sha256, nested.sha256, 64, "SHA-256")?;
    result.expected_md5 = published_hash(response.md5, nested.md5, 32, "MD5")?;
    result.download_url = Some(url);
    result.package_kind = Some(kind);
    result.update_available = true;
    Ok(result)
}

async fn read_check_result(
    mut response: Response,
    current_version: String,
) -> Result<AppUpdateCheckResult> {
    const TOO_LARGE: &str = "更新源响应超过 1 MiB。";
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CHECK_BYTES as u64)
    {
        bail!("{TOO_LARGE}");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("无法读取更新源响应。")? {
        if chunk.len() > MAX_CHECK_BYTES - body.len() {
            bail!("{TOO_LARGE}");
        }
        body.extend_from_slice(&chunk);
    }
    let response = serde_json::from_slice(&body).context("更新源返回了无法识别的响应。")?;
    parse_check_result(response, current_version)
}

async fn fetch_update(
    current_version: String,
    token: &HeaderValue,
) -> Result<AppUpdateCheckResult> {
    let origin = Url::parse(UPDATE_PORTAL)?;
    let client = update_client().timeout(Duration::from_secs(30)).build()?;
    let response = request(
        &client,
        check_version_url(&origin, &current_version)?,
        Some(token),
    )
    .send()
    .await
    .map_err(|error| anyhow!("无法连接更新源（{}）。", error.without_url()))?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            bail!("更新源拒绝访问，请确认当前安装包的更新授权。")
        }
        status => bail!("检查更新失败（HTTP {status}）。"),
    }
    read_check_result(response, current_version).await
}

async fn get_artifact(
    client: &Client,
    origin: &Url,
    mut url: Url,
    token: &HeaderValue,
    extra_allowed_hosts: &[&str],
) -> Result<Response> {
    let mut left_origin = false;
    for redirects in 0..=MAX_REDIRECTS {
        validate_download_url(&url, extra_allowed_hosts)?;
        left_origin |= url.origin() != origin.origin();
        let response = request(client, url.clone(), (!left_origin).then_some(token))
            .send()
            .await
            .map_err(|error| anyhow!("无法连接安装包下载服务器（{}）。", error.without_url()))?;
        match response.status() {
            StatusCode::OK => return Ok(response),
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                if redirects == MAX_REDIRECTS {
                    bail!("安装包下载地址的重定向次数过多。");
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .context("安装包重定向缺少有效地址。")?;
                url = url.join(location).context("安装包重定向地址无效。")?;
            }
            status => bail!("下载安装包失败（HTTP {status}），请重新检查更新后重试。"),
        }
    }
    unreachable!("the last redirect is rejected")
}

fn etag_md5(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(ETAG)?.to_str().ok()?.trim();
    normalize_hex(
        value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(value),
        32,
    )
}

fn content_md5(headers: &HeaderMap) -> Result<Option<String>> {
    const INVALID: &str = "下载服务器返回的 Content-MD5 格式无效。";
    let Some(value) = headers.get("content-md5") else {
        return Ok(None);
    };
    let value = value.to_str().context(INVALID)?.trim();
    if let Some(hex) = normalize_hex(value, 32) {
        return Ok(Some(hex));
    }
    let decoded = STANDARD.decode(value).context(INVALID)?;
    if decoded.len() != 16 {
        bail!("{INVALID}");
    }
    Ok(Some(hex_digest(&decoded)))
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

fn progress(downloaded_bytes: u64, total_bytes: Option<u64>) -> DownloadProgress {
    DownloadProgress {
        downloaded_bytes,
        total_bytes,
        percent: total_bytes
            .filter(|total| *total > 0)
            .map(|total| (downloaded_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0)),
    }
}

async fn save_artifact(
    mut response: Response,
    directory: &Path,
    kind: PackageKind,
    expected_sha256: Option<&str>,
    expected_md5: Option<&str>,
    cancel: &mut watch::Receiver<()>,
    mut notify: impl FnMut(DownloadProgress),
) -> Result<Option<DownloadedUpdateInfo>> {
    const TOO_LARGE: &str = "安装包超过 512 MiB。";
    let headers = response.headers();
    let total = headers
        .get(CONTENT_LENGTH)
        .map(|value| -> Result<u64> { Ok(value.to_str()?.parse()?) })
        .transpose()
        .context("下载服务器返回的 Content-Length 无效。")?;
    if total.is_some_and(|total| total > MAX_ARTIFACT_BYTES) {
        bail!("{TOO_LARGE}");
    }
    let etag = etag_md5(headers);
    let content_md5 = content_md5(headers)?;

    let temp = tempfile::Builder::new()
        .prefix("surge-")
        .suffix(".part")
        .tempfile_in(directory)
        .context("无法创建安装包临时文件。")?;
    let (file, temp_path) = temp.into_parts();
    let mut file = fs::File::from_std(file);
    let mut sha256 = Sha256::new();
    let mut md5 = Md5::new();
    let mut size = 0u64;
    let magic = kind.magic();
    let mut prefix = Vec::with_capacity(magic.len());
    let mut last_progress = Instant::now();
    notify(progress(size, total));
    loop {
        let chunk = tokio::select! {
            biased;
            _ = cancel.changed() => return Ok(None),
            chunk = response.chunk() => chunk,
        }
        .map_err(|error| {
            if let Some(total) = total.filter(|total| size != *total) {
                anyhow!("安装包下载中断，实际大小与预期不一致（{size} / {total} 字节）。")
            } else {
                anyhow!("安装包下载中断（{}）。", error.without_url())
            }
        })?;
        let Some(chunk) = chunk else { break };
        size += chunk.len() as u64;
        if total.is_some_and(|total| size > total) {
            bail!("安装包大小超过 Content-Length。");
        }
        if size > MAX_ARTIFACT_BYTES {
            bail!("{TOO_LARGE}");
        }
        let needed = magic.len() - prefix.len();
        prefix.extend_from_slice(&chunk[..needed.min(chunk.len())]);
        file.write_all(&chunk)
            .await
            .context("无法写入安装包临时文件。")?;
        sha256.update(&chunk);
        md5.update(&chunk);
        if last_progress.elapsed() >= Duration::from_millis(125) {
            notify(progress(size, total));
            last_progress = Instant::now();
        }
    }
    file.flush().await.context("无法写入安装包临时文件。")?;
    if total.is_some_and(|total| size != total) {
        bail!("安装包大小与 Content-Length 不一致。");
    }
    let sha256 = hex_digest(&sha256.finalize());
    let md5 = hex_digest(&md5.finalize());
    if expected_sha256.is_some_and(|expected| sha256 != expected) {
        bail!("安装包 SHA-256 校验失败。");
    }
    for (source, expected) in [
        ("更新源", expected_md5),
        ("ETag", etag.as_deref()),
        ("Content-MD5", content_md5.as_deref()),
    ] {
        if expected.is_some_and(|expected| md5 != expected) {
            bail!("安装包 MD5 校验失败（{source}）。");
        }
    }
    if prefix != magic {
        bail!("安装包文件头与 .{} 格式不符。", kind.extension());
    }

    file.sync_all().await.context("无法保存已校验的安装包。")?;
    drop(file);
    if cancel.has_changed()? {
        return Ok(None);
    }
    let destination = temp_path.with_extension(kind.extension());
    temp_path
        .persist_noclobber(&destination)
        .context("无法保存已校验的安装包。")?;
    notify(progress(size, total));

    Ok(Some(DownloadedUpdateInfo {
        file_name: destination
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        file_path: destination,
        size_bytes: size,
        sha256,
        md5,
        verified_integrity: expected_sha256.is_some()
            || expected_md5.is_some()
            || etag.is_some()
            || content_md5.is_some(),
        package_kind: kind,
    }))
}

async fn updates_directory(app: &AppHandle, create: bool) -> Result<PathBuf> {
    let data = app
        .path()
        .app_local_data_dir()
        .context("无法定位应用数据目录。")?;
    if create {
        fs::create_dir_all(data.join("updates"))
            .await
            .context("无法创建更新目录。")?;
    }
    let data = fs::canonicalize(data)
        .await
        .context("无法打开应用数据目录。")?;
    let expected = data.join("updates");
    let directory = fs::canonicalize(&expected)
        .await
        .context("无法打开更新目录。")?;
    if directory != expected || !directory.is_dir() {
        bail!("更新目录不能指向应用数据目录以外的位置。");
    }
    Ok(directory)
}

async fn remove_old_downloads(directory: &Path) {
    let Ok(mut entries) = fs::read_dir(directory).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry.file_name().as_encoded_bytes().starts_with(b"surge-")
            && entry.file_type().await.is_ok_and(|kind| kind.is_file())
        {
            let _ = fs::remove_file(entry.path()).await;
        }
    }
}

async fn checked_install_path(directory: &Path, path: &Path) -> Result<(PathBuf, PackageKind)> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        bail!("安装包必须位于本应用的更新目录。");
    }
    let path = fs::canonicalize(path)
        .await
        .context("安装包不存在或无法访问。")?;
    if path.parent() != Some(directory) {
        bail!("安装包必须位于本应用的更新目录。");
    }
    let kind = path
        .extension()
        .and_then(|extension| extension.to_str())
        .and_then(PackageKind::from_extension)
        .context("仅支持运行 .exe 或 .msi 安装包。")?;
    if !path.is_file() {
        bail!("安装包不存在或无法访问。");
    }
    Ok((path, kind))
}

async fn open_verified_installer(path: &Path, expected: &DownloadedUpdateInfo) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options.share_mode(1); // FILE_SHARE_READ prevents replacement or modification before launch.
    let mut file = options
        .open(path)
        .await
        .context("无法读取已下载的安装包。")?;
    if file.metadata().await.context("无法读取安装包大小。")?.len() != expected.size_bytes
    {
        bail!("安装包下载后已发生变化，请重新下载。");
    }
    let mut sha256 = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let length = file
            .read(&mut buffer)
            .await
            .context("无法重新校验安装包。")?;
        if length == 0 {
            break;
        }
        sha256.update(&buffer[..length]);
    }
    if hex_digest(&sha256.finalize()) != expected.sha256 {
        bail!("安装包下载后已发生变化，请重新下载。");
    }
    Ok(file)
}

#[cfg(windows)]
pub(crate) fn shell_command_path(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Prefix};

    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return path.to_owned();
    };
    match prefix.kind() {
        Prefix::VerbatimDisk(_) => {
            let wide: Vec<_> = path.as_os_str().encode_wide().skip(4).collect();
            PathBuf::from(OsString::from_wide(&wide))
        }
        Prefix::VerbatimUNC(..) => {
            let wide: Vec<_> = [b'\\' as u16; 2]
                .into_iter()
                .chain(path.as_os_str().encode_wide().skip(8))
                .collect();
            PathBuf::from(OsString::from_wide(&wide))
        }
        _ => path.to_owned(),
    }
}

#[cfg(windows)]
fn windows_dir() -> Result<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .context("无法定位 Windows 系统目录。")
}

#[cfg(windows)]
fn msiexec_path() -> Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buffer = vec![0u16; 260];
    loop {
        let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if len == 0 {
            return Err(std::io::Error::last_os_error()).context("无法定位 Windows 系统目录");
        }
        if len < buffer.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..len])).join("msiexec.exe"));
        }
        buffer.resize(len + 1, 0);
    }
}

#[tauri::command]
pub(crate) async fn check_app_update(
    app: AppHandle,
    state: State<'_, UpdateState>,
) -> Result<AppUpdateCheckResult, String> {
    let mut session = state
        .session
        .try_lock()
        .map_err(|_| UPDATE_BUSY.to_owned())?;
    *session = UpdateSession::default();
    let current_version = app.package_info().version.to_string();
    let Some(token) = configured_token().map_err(|error| error.to_string())? else {
        return Ok(AppUpdateCheckResult::empty(current_version, false));
    };
    let result = fetch_update(current_version, &token)
        .await
        .map_err(|error| error.to_string())?;
    if result.update_available {
        session.available = Some(result.clone());
    }
    Ok(result)
}

#[tauri::command]
pub(crate) async fn download_app_update(
    app: AppHandle,
    state: State<'_, UpdateState>,
) -> Result<Option<DownloadedUpdateInfo>, String> {
    let mut session = state
        .session
        .try_lock()
        .map_err(|_| UPDATE_BUSY.to_owned())?;
    let desktop = app.state::<crate::AppState>();
    let _operation = desktop.operation().await?;
    let mut cancel = state.cancel_download.subscribe();
    // Let the UI enable cancellation before the first network request starts.
    let _ = app.emit(PROGRESS_EVENT, progress(0, None));
    session.downloaded = None;
    let download = async {
        let token = configured_token()?.context("当前构建未注入 TEAM_UPDATE_TOKEN。")?;
        let update = session
            .available
            .as_ref()
            .context("请先检查是否有可下载的更新。")?;
        let url = update.download_url.clone().context("更新缺少下载地址。")?;
        let kind = update.package_kind.context("更新缺少安装包格式。")?;
        let origin = Url::parse(UPDATE_PORTAL)?;
        let client = update_client().build()?;
        let directory = updates_directory(&app, true).await?;
        remove_old_downloads(&directory).await;
        let response = tokio::select! {
            biased;
            _ = cancel.changed() => return Ok(None),
            response = get_artifact(&client, &origin, url, &token, &[]) => response?,
        };
        save_artifact(
            response,
            &directory,
            kind,
            update.expected_sha256.as_deref(),
            update.expected_md5.as_deref(),
            &mut cancel,
            |progress| {
                let _ = app.emit(PROGRESS_EVENT, progress);
            },
        )
        .await
    };
    let info = download.await.map_err(|error| error.to_string())?;
    session.downloaded = info.clone();
    Ok(info)
}

#[tauri::command]
pub(crate) fn cancel_app_update_download(state: State<'_, UpdateState>) {
    let _ = state.cancel_download.send(());
}

#[tauri::command]
pub(crate) async fn install_downloaded_update(
    app: AppHandle,
    state: State<'_, UpdateState>,
    file_path: PathBuf,
) -> Result<(), InstallUpdateError> {
    let session = state
        .session
        .try_lock()
        .map_err(|_| InstallUpdateError::new(UPDATE_BUSY, false))?;
    let prepare = async {
        let directory = updates_directory(&app, false).await?;
        let (path, kind) = checked_install_path(&directory, &file_path).await?;
        let info = session
            .downloaded
            .as_ref()
            .filter(|info| info.file_path == path && info.package_kind == kind)
            .context("请先在应用内下载并校验安装包。")?;
        let file = open_verified_installer(&path, info).await?;
        Ok::<_, anyhow::Error>((path, kind, file))
    };
    let (path, kind, file) = prepare
        .await
        .map_err(|error| InstallUpdateError::new(error, true))?;
    launch_installer(&app, &path, kind, file)
        .await
        .map_err(|error| InstallUpdateError::new(error, false))
}

async fn launch_installer(
    app: &AppHandle,
    canonical_path: &Path,
    kind: PackageKind,
    file: fs::File,
) -> Result<()> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::process::Command;

        let path = shell_command_path(canonical_path);
        let program = match kind {
            PackageKind::Exe => path.clone(),
            PackageKind::Msi => msiexec_path()?,
        };
        let state = app.state::<crate::AppState>();
        let operation = state.operation().await.map_err(anyhow::Error::msg)?;
        let result = state.runtime.stop_engine().await;
        state.refresh_after_command(app, &result).await;
        let status = result.context("无法停止代理引擎，请手动停止后重试安装。")?;
        if status.engine_running || state.runtime.owns_system_proxy()? {
            bail!("代理引擎或系统代理仍在运行，请关闭后重试安装。");
        }
        tokio::task::spawn_blocking(move || {
            let mut installer = Command::new(&program);
            if kind == PackageKind::Msi {
                installer.arg("/i").arg(&path);
            }
            launch_with_elevation_fallback(
                || installer.spawn().map(drop),
                || {
                    let arguments = (kind == PackageKind::Msi).then(|| {
                        let mut command_line = OsString::from("/i ");
                        command_line.push(crate::windows_desktop::quoted_path(&path));
                        command_line
                    });
                    crate::windows_desktop::run_as_admin(&program, arguments.as_deref())
                },
            )
        })
        .await??;
        drop(file);
        state.mark_quitting();
        drop(operation);
        state.exit(app, false).await;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, canonical_path, kind, file);
        bail!("应用内安装仅适用于 Windows。")
    }
}

#[cfg(windows)]
fn launch_with_elevation_fallback(
    spawn: impl FnOnce() -> std::io::Result<()>,
    run_as_admin: impl FnOnce() -> Result<()>,
) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_ELEVATION_REQUIRED;

    match spawn() {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(ERROR_ELEVATION_REQUIRED as i32) => {
            run_as_admin()
        }
        Err(error) => Err(error).context("无法启动安装向导。"),
    }
}

#[tauri::command]
pub(crate) fn open_update_portal() -> Result<(), String> {
    #[cfg(windows)]
    {
        let directory = windows_dir().map_err(|error| error.to_string())?;
        std::process::Command::new(directory.join("explorer.exe"))
            .arg(UPDATE_PORTAL)
            .spawn()
            .map_err(|error| format!("无法打开更新门户（{error}）。"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    Err("请在浏览器中打开更新门户。".into())
}

// RFC 1321. Used only to verify the checksums published by the artifact service.
struct Md5 {
    state: [u32; 4],
    length: u64,
    block: [u8; 64],
    buffered: usize,
}

impl Md5 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            length: 0,
            block: [0; 64],
            buffered: 0,
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len() as u64);
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(bytes.len());
            self.block[self.buffered..self.buffered + take].copy_from_slice(&bytes[..take]);
            self.buffered += take;
            if self.buffered < 64 {
                return;
            }
            Self::compress(&mut self.state, &self.block);
            bytes = &bytes[take..];
        }
        let mut blocks = bytes.chunks_exact(64);
        for block in &mut blocks {
            Self::compress(&mut self.state, block);
        }
        let remaining = blocks.remainder();
        self.block[..remaining.len()].copy_from_slice(remaining);
        self.buffered = remaining.len();
    }

    fn finalize(mut self) -> [u8; 16] {
        let length = self.length.wrapping_mul(8).to_le_bytes();
        let mut padding = [0; 64];
        padding[0] = 0x80;
        let padding_len = if self.buffered < 56 {
            56 - self.buffered
        } else {
            120 - self.buffered
        };
        self.update(&padding[..padding_len]);
        self.update(&length);
        let mut digest = [0; 16];
        for (word, bytes) in self.state.into_iter().zip(digest.chunks_exact_mut(4)) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        digest
    }

    fn compress(state: &mut [u32; 4], block: &[u8]) {
        #[rustfmt::skip]
        const CONSTANTS: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
            0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
            0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
            0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
            0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
            0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
            0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
        ];
        const ROTATIONS: [[u32; 4]; 4] = [
            [7, 12, 17, 22],
            [5, 9, 14, 20],
            [4, 11, 16, 23],
            [6, 10, 15, 21],
        ];
        let mut words = [0; 16];
        for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_le_bytes(bytes.try_into().expect("four bytes per word"));
        }
        let [mut a, mut b, mut c, mut d] = *state;
        for (i, constant) in CONSTANTS.into_iter().enumerate() {
            let (mix, word) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((b & d) | (c & !d), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let round = a
                .wrapping_add(mix)
                .wrapping_add(constant)
                .wrapping_add(words[word]);
            (a, b, c, d) = (
                d,
                b.wrapping_add(round.rotate_left(ROTATIONS[i / 16][i % 4])),
                b,
                c,
            );
        }
        for (word, value) in state.iter_mut().zip([a, b, c, d]) {
            *word = word.wrapping_add(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const ARTIFACT: &[u8] = b"MZsample installer";
    const ARTIFACT_MD5: &str = "b473adb3fd596387bdb0d6bc130e08c2";
    const ARTIFACT_CONTENT_MD5: &str = "tHOts/1ZY4e9sNa8Ew4Iwg==";
    const TEST_VERSION: &str = "1.0.0";
    const TEST_HOSTS: &[&str] = &["localhost", "127.0.0.1"];

    fn parse_response(json: &str) -> Result<AppUpdateCheckResult> {
        parse_check_result(serde_json::from_str(json)?, TEST_VERSION.to_owned())
    }

    #[cfg(windows)]
    #[test]
    fn installer_elevation_fallback_runs_only_for_error_740() {
        use std::{cell::Cell, io};
        let attempts = Cell::new(0);
        let elevate = || {
            attempts.set(attempts.get() + 1);
            anyhow::bail!("已取消 Windows 管理员授权。");
        };
        launch_with_elevation_fallback(|| Ok(()), elevate).unwrap();
        assert!(
            launch_with_elevation_fallback(|| Err(io::Error::from_raw_os_error(2)), elevate)
                .is_err()
        );
        assert_eq!(attempts.get(), 0);
        let cancelled =
            launch_with_elevation_fallback(|| Err(io::Error::from_raw_os_error(740)), elevate)
                .unwrap_err();
        assert!(cancelled.to_string().contains("已取消"));
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn check_version_uses_windows_beta_manual_endpoint() {
        let url = check_version_url(&Url::parse(UPDATE_PORTAL).unwrap(), "2.1.0+build.7").unwrap();
        assert_eq!(url.host_str(), Some("updates.neo7.cn"));
        assert_eq!(url.path(), "/checkVersion");
        assert_eq!(
            url.query_pairs().into_owned().collect::<BTreeMap<_, _>>(),
            BTreeMap::from([
                ("app_name".into(), "surge".into()),
                ("owner".into(), "admin".into()),
                ("version".into(), "2.1.0+build.7".into()),
                ("channel".into(), "beta".into()),
                ("platform".into(), "windows".into()),
                ("arch".into(), "amd64".into()),
                ("updater".into(), "manual".into()),
            ])
        );
    }

    #[test]
    fn response_prefers_exe_and_infers_version_from_selected_filename() {
        let result = parse_response(
            r###"{
            "changelog": "## Beta release",
            "critical": true,
            "update_available": true,
            "update_url_exe": "https://updates.neo7.cn/artifacts/surge-0.1.0.exe?sig=ignored",
            "update_url_msi": "https://updates.neo7.cn/artifacts/surge-0.2.0.msi"
        }"###,
        )
        .unwrap();
        assert_eq!(result.package_kind, Some(PackageKind::Exe));
        assert_eq!(result.latest_version.as_deref(), Some("0.1.0"));
        assert_eq!(result.changelog.as_deref(), Some("## Beta release"));
        assert!(result.critical && result.token_configured && result.update_available);
        assert_eq!(result.portal_url, UPDATE_PORTAL);
        assert_eq!(result.current_version, TEST_VERSION);
        let frontend = serde_json::to_value(&result).unwrap();
        for field in [
            "downloadUrl",
            "packageKind",
            "expectedSha256",
            "expectedMd5",
        ] {
            assert!(frontend.get(field).is_none(), "{field}");
        }
        assert_eq!(
            infer_version("Surge%20for%20Windows_1.2.3-beta.1_x64-setup.exe").as_deref(),
            Some("1.2.3-beta.1")
        );
        assert_eq!(
            infer_version("surge-1.2.3%2Bbuild.4.msi").as_deref(),
            Some("1.2.3+build.4")
        );
        assert_eq!(infer_version("installer.exe"), None);
    }

    #[test]
    fn response_with_no_update_ignores_artifacts() {
        let result = parse_response(
            r#"{
            "critical": false,
            "possible_rollback": false,
            "update_available": false,
            "update_url_exe": "https://updates.neo7.cn/artifacts/surge-0.1.0.exe",
            "update_url_msi": "https://updates.neo7.cn/artifacts/surge-0.1.0.msi"
        }"#,
        )
        .unwrap();
        assert!(!result.update_available);
        assert!(result.latest_version.is_none());
        assert!(result.download_url.is_none());
        assert!(result.package_kind.is_none());
    }

    #[test]
    fn response_supports_msi_and_generic_urls_with_version_and_hashes() {
        let sha256 = hex_digest(&Sha256::digest(ARTIFACT));
        let msi = parse_response(&format!(
            r#"{{
            "update_available": true,
            "update_url_exe": "",
            "update_url_msi": "https://updates.neo7.cn/surge-1.2.0.msi",
            "url": "https://updates.neo7.cn/surge-1.3.0.exe",
            "version": "2.0.0",
            "sha256": "{sha256}",
            "hashes": {{ "md5": "{ARTIFACT_MD5}" }}
        }}"#
        ))
        .unwrap();
        assert_eq!(msi.latest_version.as_deref(), Some("2.0.0"));
        assert_eq!(msi.package_kind, Some(PackageKind::Msi));
        assert_eq!(msi.expected_sha256.as_deref(), Some(sha256.as_str()));
        assert_eq!(msi.expected_md5.as_deref(), Some(ARTIFACT_MD5));

        let generic = parse_response(
            r#"{
            "update_available": true,
            "update_url": "https://updates.neo7.cn/surge-2.0.0.EXE",
            "url": "https://updates.neo7.cn/surge-3.0.0.msi"
        }"#,
        )
        .unwrap();
        assert_eq!(generic.package_kind, Some(PackageKind::Exe));
        assert_eq!(generic.latest_version.as_deref(), Some("2.0.0"));

        let url = parse_response(
            r#"{
            "update_available": true,
            "url": "https://updates.neo7.cn/surge-3.0.0.msi"
        }"#,
        )
        .unwrap();
        assert_eq!(url.package_kind, Some(PackageKind::Msi));
        assert_eq!(url.latest_version.as_deref(), Some("3.0.0"));

        for json in [
            r#"{"update_available":true}"#,
            r#"{"update_available":true,"url":"http://updates.neo7.cn/surge.exe"}"#,
            r#"{"update_available":true,"url":"https://user:pw@updates.neo7.cn/surge.exe"}"#,
            r#"{"update_available":true,"url":"https://updates.neo7.cn/surge.zip"}"#,
            r#"{"update_available":true,"url":"https://updates.neo7.cn/surge.exe","sha256":"invalid"}"#,
        ] {
            assert!(parse_response(json).is_err(), "{json}");
        }
    }

    #[test]
    fn response_ignores_blank_hashes_and_null_critical_and_trims_version() {
        let result = parse_response(
            r#"{
                "update_available": true,
                "url": "https://bucket.oss-cn-hangzhou.aliyuncs.com/surge.exe",
                "version": "  2.1.0 \t",
                "critical": null,
                "sha256": "",
                "md5": " \t",
                "hashes": { "sha256": " ", "md5": "" }
            }"#,
        )
        .unwrap();
        assert!(result.update_available);
        assert!(!result.critical);
        assert_eq!(result.latest_version.as_deref(), Some("2.1.0"));
        assert!(result.expected_sha256.is_none());
        assert!(result.expected_md5.is_none());
        assert_eq!(
            published_hash(Some(" ".into()), Some(ARTIFACT_MD5.into()), 32, "MD5")
                .unwrap()
                .as_deref(),
            Some(ARTIFACT_MD5)
        );
    }

    #[test]
    fn production_download_allowlist_rejects_foreign_domains_and_ip_literals() {
        for host in ["updates.neo7.cn", "bucket.oss-cn-hangzhou.aliyuncs.com"] {
            let url = Url::parse(&format!("https://{host}/surge.exe")).unwrap();
            assert!(validate_download_url(&url, &[]).is_ok(), "{host}");
        }
        for host in [
            "example.com",
            "updates.neo7.cn.example.com",
            "evil-aliyuncs.com",
            "bucket.aliyuncs.com.example.com",
            "aliyuncs.com",
            "localhost",
            "127.0.0.1",
            "0x7f000001",
            "[::1]",
        ] {
            let url = Url::parse(&format!("https://{host}/surge.exe")).unwrap();
            assert!(validate_download_url(&url, &[]).is_err(), "{host}");
        }
    }

    #[test]
    fn md5_matches_rfc_1321_vectors_and_streaming_inputs() {
        for (input, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            for chunk_size in [1, 7, 32, 64, 128] {
                let mut md5 = Md5::new();
                for chunk in input.as_bytes().chunks(chunk_size) {
                    md5.update(chunk);
                }
                assert_eq!(hex_digest(&md5.finalize()), expected, "{input}");
            }
        }
        let mut md5 = Md5::new();
        for _ in 0..1000 {
            md5.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex_digest(&md5.finalize()),
            "7707d6ae4e027c70eea2a935c2296f21"
        );
    }

    #[test]
    fn oss_checksums_support_quoted_single_part_etag_and_content_md5() {
        let mut headers = HeaderMap::new();
        assert_eq!(content_md5(&headers).unwrap(), None);
        assert_eq!(etag_md5(&headers), None);
        headers.insert(
            ETAG,
            HeaderValue::from_static("\"B473ADB3FD596387BDB0D6BC130E08C2\""),
        );
        headers.insert(
            "content-md5",
            HeaderValue::from_static(ARTIFACT_CONTENT_MD5),
        );
        assert_eq!(etag_md5(&headers).as_deref(), Some(ARTIFACT_MD5));
        assert_eq!(
            content_md5(&headers).unwrap().as_deref(),
            Some(ARTIFACT_MD5)
        );
        headers.insert(
            ETAG,
            HeaderValue::from_static("\"b473adb3fd596387bdb0d6bc130e08c2-2\""),
        );
        assert_eq!(etag_md5(&headers), None);
        headers.insert("content-md5", HeaderValue::from_static(ARTIFACT_MD5));
        assert_eq!(
            content_md5(&headers).unwrap().as_deref(),
            Some(ARTIFACT_MD5)
        );
        headers.insert("content-md5", HeaderValue::from_static("YQ=="));
        assert!(content_md5(&headers).is_err());
    }

    async fn https_server(
        responses: impl FnOnce(u16) -> Vec<Vec<u8>>,
    ) -> (Client, Url, JoinHandle<Vec<String>>) {
        https_server_with_stall(responses, None).await
    }

    async fn https_server_with_stall(
        responses: impl FnOnce(u16) -> Vec<Vec<u8>>,
        mut finish_response: Option<oneshot::Receiver<()>>,
    ) -> (Client, Url, JoinHandle<Vec<String>>) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses(address.port());
        let client = update_client()
            .no_proxy()
            .http1_only()
            .resolve("localhost", address)
            .add_root_certificate(reqwest::Certificate::from_der(cert.der().as_ref()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let requests = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let mut requests = Vec::new();
            for response in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                requests.push(String::from_utf8(request).unwrap().to_ascii_lowercase());
                stream.write_all(&response).await.unwrap();
                if let Some(finish_response) = finish_response.take() {
                    let _ = finish_response.await;
                    let _ = stream.shutdown().await;
                } else {
                    stream.shutdown().await.unwrap();
                }
            }
            requests
        });
        let origin = Url::parse(&format!("https://localhost:{}/", address.port())).unwrap();
        (client, origin, requests)
    }

    fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {status}\r\nConnection: close\r\n{headers}\r\n").into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[tokio::test]
    async fn https_redirect_scopes_token_and_saves_verified_installer() {
        let (client, origin, requests) = https_server(|port| vec![
            response("302 Found", "Location: /redirect\r\nContent-Length: 0\r\n", b""),
            response("302 Found", &format!("Location:  https://127.0.0.1:{port}/external?sig=test \t\r\nContent-Length: 0\r\n"), b""),
            response("302 Found", &format!("Location: https://localhost:{port}/download\r\nContent-Length: 0\r\n"), b""),
            response("200 OK", &format!("Content-Length: {}\r\nETag: \"{ARTIFACT_MD5}\"\r\nContent-MD5: {ARTIFACT_CONTENT_MD5}\r\n", ARTIFACT.len()), ARTIFACT),
        ]).await;
        let response = get_artifact(
            &client,
            &origin,
            origin.join("start").unwrap(),
            &HeaderValue::from_static("test-read-only"),
            TEST_HOSTS,
        )
        .await
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let sha256 = hex_digest(&Sha256::digest(ARTIFACT));
        let mut events = Vec::new();
        let (_cancel, mut cancel_rx) = watch::channel(());
        let info = save_artifact(
            response,
            directory.path(),
            PackageKind::Exe,
            Some(&sha256),
            Some(ARTIFACT_MD5),
            &mut cancel_rx,
            |event| events.push(event),
        )
        .await
        .unwrap()
        .unwrap();

        let requests = requests.await.unwrap();
        assert!(requests[0].contains("\r\nx-update-token: test-read-only\r\n"));
        assert!(requests[1].contains("\r\nx-update-token: test-read-only\r\n"));
        assert!(requests[2].starts_with("get /external?sig=test "));
        assert!(!requests[2].contains("\r\nx-update-token:"));
        assert!(requests[3].starts_with("get /download "));
        assert!(!requests[3].contains("\r\nx-update-token:"));
        assert!(requests
            .iter()
            .all(|request| !request.contains("\r\nauthorization:")));
        assert_eq!(fs::read(&info.file_path).await.unwrap(), ARTIFACT);
        assert!(info.file_name.ends_with(".exe"));
        assert!(info.verified_integrity);
        assert_eq!(info.sha256, sha256);
        assert_eq!(info.md5, ARTIFACT_MD5);
        assert_eq!(info.size_bytes, ARTIFACT.len() as u64);
        assert_eq!(events.first().unwrap().downloaded_bytes, 0);
        assert_eq!(events.last().unwrap().percent, Some(100.0));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn redirect_rejects_http_foreign_hosts_blank_locations_and_excess_hops() {
        for (locations, error) in [
            (vec!["http://127.0.0.1/pkg.exe"], "HTTPS"),
            (vec!["https://example.com/pkg.exe"], "允许的域名"),
            (vec![" \t "], "缺少有效地址"),
            (vec!["/next"; MAX_REDIRECTS + 1], "重定向次数"),
        ] {
            let (client, origin, requests) = https_server(|_| {
                locations
                    .iter()
                    .map(|location| {
                        response(
                            "302 Found",
                            &format!("Location: {location}\r\nContent-Length: 0\r\n"),
                            b"",
                        )
                    })
                    .collect()
            })
            .await;
            let result = get_artifact(
                &client,
                &origin,
                origin.clone(),
                &HeaderValue::from_static("test-token"),
                TEST_HOSTS,
            )
            .await;
            assert!(result.unwrap_err().to_string().contains(error));
            assert_eq!(requests.await.unwrap().len(), locations.len());
        }
    }

    #[tokio::test]
    async fn check_version_limits_chunked_response_size() {
        let body_len = MAX_CHECK_BYTES + 1;
        let mut body = format!("{body_len:x}\r\n").into_bytes();
        body.resize(body.len() + body_len, b' ');
        body.extend_from_slice(b"\r\n0\r\n\r\n");
        let (client, origin, requests) =
            https_server(|_| vec![response("200 OK", "Transfer-Encoding: chunked\r\n", &body)])
                .await;
        let response = client.get(origin).send().await.unwrap();
        let error = read_check_result(response, TEST_VERSION.to_owned())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("1 MiB"));
        requests.await.unwrap();
    }

    #[tokio::test]
    async fn download_rejects_oversized_content_length_without_creating_a_file() {
        let (client, origin, requests) = https_server(|_| {
            vec![response(
                "200 OK",
                &format!("Content-Length: {}\r\n", MAX_ARTIFACT_BYTES + 1),
                b"",
            )]
        })
        .await;
        let response = client.get(origin).send().await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let (_cancel, mut cancel_rx) = watch::channel(());
        let error = save_artifact(
            response,
            directory.path(),
            PackageKind::Exe,
            None,
            None,
            &mut cancel_rx,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("512 MiB"));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        assert_eq!(progress(2, Some(1)).percent, Some(100.0));
        requests.await.unwrap();
    }

    #[tokio::test]
    async fn cancelling_a_stalled_download_removes_the_partial_file() {
        let (finish_response, stalled) = oneshot::channel();
        let (client, origin, requests) = https_server_with_stall(
            |_| vec![response("200 OK", "Content-Length: 200\r\n", ARTIFACT)],
            Some(stalled),
        )
        .await;
        let response = client.get(origin).send().await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = UpdateState::default();
        let mut cancel = state.cancel_download.subscribe();
        let (started, wait_started) = oneshot::channel();
        let mut started = Some(started);
        let download = save_artifact(
            response,
            directory.path(),
            PackageKind::Exe,
            None,
            None,
            &mut cancel,
            |_| {
                if let Some(started) = started.take() {
                    started.send(()).unwrap();
                }
            },
        );
        let cancel_download = async {
            wait_started.await.unwrap();
            let mut entries = fs::read_dir(directory.path()).await.unwrap();
            let partial = entries.next_entry().await.unwrap().unwrap();
            assert_eq!(partial.path().extension().unwrap(), "part");
            assert!(entries.next_entry().await.unwrap().is_none());
            state.cancel_download.send(()).unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(download, cancel_download)
        })
        .await
        .expect("cancellation should finish before the response resumes");
        assert!(result.unwrap().is_none());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        assert!(!state.cancel_download.subscribe().has_changed().unwrap());
        finish_response.send(()).unwrap();
        requests.await.unwrap();
    }

    #[tokio::test]
    async fn cleanup_removes_only_old_surge_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        for name in ["surge-previous.exe", "surge-incomplete.part", "keep.txt"] {
            fs::write(path.join(name), b"fixture").await.unwrap();
        }
        fs::create_dir(path.join("surge-subdir")).await.unwrap();
        remove_old_downloads(path).await;
        assert!(!path.join("surge-previous.exe").exists());
        assert!(!path.join("surge-incomplete.part").exists());
        assert!(path.join("keep.txt").is_file());
        assert!(path.join("surge-subdir").is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn installer_path_strips_verbatim_drive_and_unc_prefixes() {
        for (canonical, expected) in [
            (
                r"\\?\C:\Surge 安装\surge-test.exe",
                r"C:\Surge 安装\surge-test.exe",
            ),
            (
                r"\\?\UNC\server\share\surge-test.msi",
                r"\\server\share\surge-test.msi",
            ),
            (r"C:\updates\surge-test.msi", r"C:\updates\surge-test.msi"),
            (
                r"\\?\Volume{fixture}\surge-test.exe",
                r"\\?\Volume{fixture}\surge-test.exe",
            ),
        ] {
            assert_eq!(
                shell_command_path(Path::new(canonical)).as_os_str(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn invalid_artifacts_leave_no_partial_or_final_files() {
        let sha256 = hex_digest(&Sha256::digest(ARTIFACT));
        let mut tampered = ARTIFACT.to_vec();
        tampered[2] ^= 1;
        let length = format!("Content-Length: {}\r\n", ARTIFACT.len());
        let etag = format!("{length}ETag: \"{ARTIFACT_MD5}\"\r\n");
        let content_md5 = format!("{length}Content-MD5: {ARTIFACT_CONTENT_MD5}\r\n");
        for (body, headers, kind, expected_sha256, expected_md5, error) in [
            (
                tampered.as_slice(),
                length.as_str(),
                PackageKind::Exe,
                Some(sha256.as_str()),
                None,
                "SHA-256",
            ),
            (
                tampered.as_slice(),
                length.as_str(),
                PackageKind::Exe,
                None,
                Some(ARTIFACT_MD5),
                "MD5",
            ),
            (
                tampered.as_slice(),
                etag.as_str(),
                PackageKind::Exe,
                None,
                None,
                "ETag",
            ),
            (
                tampered.as_slice(),
                content_md5.as_str(),
                PackageKind::Exe,
                None,
                None,
                "Content-MD5",
            ),
            (
                &ARTIFACT[..ARTIFACT.len() - 1],
                length.as_str(),
                PackageKind::Exe,
                None,
                None,
                "大小",
            ),
            (
                ARTIFACT,
                length.as_str(),
                PackageKind::Msi,
                None,
                None,
                "文件头",
            ),
        ] {
            let (client, origin, requests) =
                https_server(|_| vec![response("200 OK", headers, body)]).await;
            let response = get_artifact(
                &client,
                &origin,
                origin.clone(),
                &HeaderValue::from_static("test-token"),
                TEST_HOSTS,
            )
            .await
            .unwrap();
            let directory = tempfile::tempdir().unwrap();
            let (_cancel, mut cancel_rx) = watch::channel(());
            let download = save_artifact(
                response,
                directory.path(),
                kind,
                expected_sha256,
                expected_md5,
                &mut cancel_rx,
                |_| {},
            )
            .await;
            let failure = download.unwrap_err().to_string();
            assert!(failure.contains(error), "{failure}");
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
            requests.await.unwrap();
        }
    }

    #[tokio::test]
    async fn msi_download_with_multipart_etag_and_no_hash_reports_unverified() {
        let artifact = PackageKind::Msi.magic();
        let response_body = [
            b"1\r\n".as_slice(),
            &artifact[..1],
            b"\r\n7\r\n",
            &artifact[1..],
            b"\r\n0\r\n\r\n",
        ]
        .concat();
        let (client, origin, requests) = https_server(|_| {
            vec![response(
                "200 OK",
                "Transfer-Encoding: chunked\r\nETag: \"b473adb3fd596387bdb0d6bc130e08c2-2\"\r\n",
                &response_body,
            )]
        })
        .await;
        let response = get_artifact(
            &client,
            &origin,
            origin.clone(),
            &HeaderValue::from_static("test-token"),
            TEST_HOSTS,
        )
        .await
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut last_event = None;
        let (_cancel, mut cancel_rx) = watch::channel(());
        let info = save_artifact(
            response,
            directory.path(),
            PackageKind::Msi,
            None,
            None,
            &mut cancel_rx,
            |event| last_event = Some(event),
        )
        .await
        .unwrap()
        .unwrap();
        let progress = last_event.unwrap();
        assert_eq!(progress.total_bytes, None);
        assert_eq!(progress.percent, None);
        assert_eq!(progress.downloaded_bytes, 8);
        assert_eq!(info.package_kind, PackageKind::Msi);
        assert!(!info.verified_integrity);
        assert_eq!(info.sha256, hex_digest(&Sha256::digest(artifact)));
        assert!(info.file_name.ends_with(".msi"));
        assert_eq!(fs::read(info.file_path).await.unwrap(), artifact);
        requests.await.unwrap();
    }

    #[tokio::test]
    async fn validates_install_location_extension_and_post_download_digest() {
        let data = tempfile::tempdir().unwrap();
        let updates = data.path().join("updates");
        fs::create_dir(&updates).await.unwrap();
        let updates = fs::canonicalize(updates).await.unwrap();
        let local = updates.join("installer.exe");
        fs::write(&local, ARTIFACT).await.unwrap();
        let (path, kind) = checked_install_path(&updates, &local).await.unwrap();
        assert_eq!(path, local);
        assert_eq!(kind, PackageKind::Exe);
        let outside = data.path().join("outside.exe");
        let wrong_extension = updates.join("installer.part");
        fs::write(&outside, ARTIFACT).await.unwrap();
        fs::write(&wrong_extension, ARTIFACT).await.unwrap();
        let separator = std::path::MAIN_SEPARATOR;
        // Joining a verbatim Windows path can normalize ".." before it reaches the validator.
        let mut traversal = updates.as_os_str().to_os_string();
        traversal.push(format!(
            "{separator}..{separator}updates{separator}installer.exe"
        ));
        for invalid in [
            outside,
            data.path().join("updates").join("..").join("outside.exe"),
            PathBuf::from(traversal),
            updates.join("missing.msi"),
            wrong_extension,
            PathBuf::from("installer.exe"),
        ] {
            assert!(
                checked_install_path(&updates, &invalid).await.is_err(),
                "{}",
                invalid.display()
            );
        }

        let info = DownloadedUpdateInfo {
            file_path: local.clone(),
            file_name: "installer.exe".into(),
            size_bytes: ARTIFACT.len() as u64,
            sha256: hex_digest(&Sha256::digest(ARTIFACT)),
            md5: ARTIFACT_MD5.into(),
            verified_integrity: true,
            package_kind: kind,
        };
        let verified = open_verified_installer(&local, &info).await.unwrap();
        #[cfg(windows)]
        {
            assert!(fs::OpenOptions::new()
                .write(true)
                .open(&local)
                .await
                .is_err());
            assert!(fs::remove_file(&local).await.is_err());
        }
        drop(verified);
        let mut tampered = ARTIFACT.to_vec();
        tampered[2] ^= 1;
        fs::write(&local, tampered).await.unwrap();
        let error = open_verified_installer(&local, &info).await.unwrap_err();
        assert!(error.to_string().contains("已发生变化"));
    }
}
