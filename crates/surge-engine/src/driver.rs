use crate::compiler::{CompileTarget, MitmCompileBridge, OutboundMode};
use crate::installer::{
    geoip_cn_srs_path, locate_singbox_binary, probe_kernel_status, KernelStatus,
};
use crate::platform::PlatformNetworkHooks;
use crate::remote_cache::{sanitize_url_label, CacheError, RemoteFetchProxy};
use crate::ruleset;
use anyhow::{ensure, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use surge_conf::{parse_proxy_list_text, parse_surge_conf_raw, resolve_surge_config, SurgeConfig};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::task::{spawn_blocking, JoinHandle};

pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const MAX_LINUX_PROFILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LINUX_RULESETS_COUNT: usize = 64;
pub const MAX_LINUX_RULESETS_TOTAL_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InlineModule {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub args: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InlineRuleSet {
    pub url: String,
    pub content_json: String,
    pub sha256: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxMitmSpec {
    pub mitm_listen_port: u16,
    pub mitm_out_user: String,
    pub mitm_out_pass: String,
    pub mitm_reinject_port: u16,
    pub mitm_in_user: String,
    pub mitm_in_pass: String,
}

impl std::fmt::Debug for LinuxMitmSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxMitmSpec")
            .field("mitm_listen_port", &self.mitm_listen_port)
            .field("mitm_reinject_port", &self.mitm_reinject_port)
            .finish_non_exhaustive()
    }
}

impl From<&MitmCompileBridge> for LinuxMitmSpec {
    fn from(bridge: &MitmCompileBridge) -> Self {
        Self {
            mitm_listen_port: bridge.mitm_listen_port,
            mitm_out_user: bridge.mitm_out_user.clone(),
            mitm_out_pass: bridge.mitm_out_pass.clone(),
            mitm_reinject_port: bridge.mitm_reinject_port,
            mitm_in_user: bridge.mitm_in_user.clone(),
            mitm_in_pass: bridge.mitm_in_pass.clone(),
        }
    }
}

impl LinuxMitmSpec {
    pub fn to_compile_bridge(&self, redact_secrets_for_preview: bool) -> MitmCompileBridge {
        MitmCompileBridge {
            mitm_listen_port: self.mitm_listen_port,
            mitm_out_user: self.mitm_out_user.clone(),
            mitm_out_pass: self.mitm_out_pass.clone(),
            mitm_reinject_port: self.mitm_reinject_port,
            mitm_in_user: self.mitm_in_user.clone(),
            mitm_in_pass: self.mitm_in_pass.clone(),
            redact_secrets_for_preview,
        }
    }
}

/// Strongly typed data-plane payload sent from `surge-webd` to `surge-netd`.
/// Never carries arbitrary host paths, executable paths, or raw `sing-box` JSON.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxDataPlaneSpec {
    pub profile_text: String,
    #[serde(default)]
    pub applied_modules: Vec<InlineModule>,
    #[serde(default)]
    pub policy_path_lists: BTreeMap<String, String>,
    #[serde(default)]
    pub inline_rule_sets: Vec<InlineRuleSet>,
    #[serde(default)]
    pub use_geoip_cn: bool,
    pub outbound_mode: OutboundMode,
    #[serde(default)]
    pub selected_policies: BTreeMap<String, String>,
    pub local_tun_enabled: bool,
    pub mixed_port: u16,
    #[serde(default)]
    pub socks_port: Option<u16>,
    pub controller_addr: String,
    pub controller_secret: String,
    #[serde(default)]
    pub mitm: Option<LinuxMitmSpec>,
    #[serde(default)]
    pub mandatory_mitm_exclusions: Vec<String>,
    #[serde(default)]
    pub profile_revision: u64,
    #[serde(default)]
    pub config_generation: u64,
}

impl std::fmt::Debug for LinuxDataPlaneSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxDataPlaneSpec")
            .field("profile_bytes", &self.profile_text.len())
            .field("applied_modules", &self.applied_modules.len())
            .field("policy_path_lists", &self.policy_path_lists.len())
            .field("inline_rule_sets", &self.inline_rule_sets.len())
            .field("use_geoip_cn", &self.use_geoip_cn)
            .field("outbound_mode", &self.outbound_mode)
            .field("local_tun_enabled", &self.local_tun_enabled)
            .field("mixed_port", &self.mixed_port)
            .field("socks_port", &self.socks_port)
            .field("controller_addr", &self.controller_addr)
            .field("mitm_enabled", &self.mitm.is_some())
            .field("profile_revision", &self.profile_revision)
            .field("config_generation", &self.config_generation)
            .finish_non_exhaustive()
    }
}

impl LinuxDataPlaneSpec {
    pub fn validate_limits(&self) -> Result<()> {
        ensure!(
            self.profile_text.len() <= MAX_LINUX_PROFILE_BYTES && !self.profile_text.contains('\0'),
            "Linux data-plane profile exceeds 4 MiB or contains NUL bytes"
        );
        ensure!(
            self.inline_rule_sets.len() <= MAX_LINUX_RULESETS_COUNT,
            "Linux data-plane inline rule-sets exceed maximum count ({MAX_LINUX_RULESETS_COUNT})"
        );
        let mut total_ruleset_bytes = 0usize;
        for rs in &self.inline_rule_sets {
            ensure!(
                !rs.url.trim().is_empty(),
                "Inline rule-set URL must not be empty"
            );
            total_ruleset_bytes = total_ruleset_bytes.saturating_add(rs.content_json.len());
            ensure!(
                total_ruleset_bytes <= MAX_LINUX_RULESETS_TOTAL_BYTES,
                "Inline rule-sets total size exceeds 10 MiB"
            );
            let expected_hash: String = Sha256::digest(rs.content_json.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            ensure!(
                rs.sha256 == expected_hash,
                "Inline rule-set SHA-256 checksum mismatch"
            );
            ensure!(
                ruleset::read_ruleset_json(rs.content_json.as_bytes()).is_some(),
                "Inline rule-set JSON does not conform to sing-box source schema"
            );
        }
        let controller: SocketAddr = self
            .controller_addr
            .parse()
            .context("Invalid controller_addr in LinuxDataPlaneSpec")?;
        ensure!(
            controller.ip().is_loopback() && controller.port() != 0,
            "Linux controller_addr must be loopback with non-zero port"
        );
        ensure!(
            !self.controller_secret.trim().is_empty()
                && !self.controller_secret.chars().any(char::is_control),
            "Linux controller_secret must be non-empty and printable"
        );
        ensure!(self.mixed_port != 0, "mixed_port must be non-zero");
        Ok(())
    }

    pub fn build_surge_config(&self) -> Result<SurgeConfig> {
        self.validate_limits()?;
        let mut base = parse_surge_conf_raw(&self.profile_text);
        for module in &self.applied_modules {
            base.apply_sgmodule_raw(&module.text, &module.args);
        }
        let mut external_proxies = BTreeMap::new();
        for (url, raw_list) in &self.policy_path_lists {
            let parsed = parse_proxy_list_text(raw_list, &sanitize_url_label(url));
            if !parsed.proxies.is_empty() {
                external_proxies.insert(url.clone(), parsed.proxies);
            }
        }
        Ok(resolve_surge_config(&base, &external_proxies))
    }
}

#[derive(Clone, Copy)]
pub struct KernelStartRequest<'a> {
    pub config_json: &'a str,
    pub controller_addr: Option<&'a str>,
    pub controller_secret: &'a str,
    pub suppress_kernel_output: bool,
    pub restoring: bool,
    pub linux_spec: Option<&'a LinuxDataPlaneSpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRunningState {
    pub running: bool,
    pub last_exit_error: Option<String>,
}

/// Owns a single kernel. The runtime serializes calls that mutate its lifecycle.
pub trait KernelDriver: Send + Sync {
    fn compile_target(&self) -> &CompileTarget;
    fn ensure_available(&self) -> Result<()> {
        Ok(())
    }
    fn probe_status(&self) -> DriverFuture<'_, KernelStatus>;
    fn check_config<'a>(
        &'a self,
        config_json: &'a str,
        generation: u64,
        revision: u64,
        linux_spec: Option<&'a LinuxDataPlaneSpec>,
    ) -> DriverFuture<'a, Result<()>>;
    fn start<'a>(&'a self, request: KernelStartRequest<'a>) -> DriverFuture<'a, Result<()>>;
    fn stop(&self) -> DriverFuture<'_, Result<()>>;
    fn running_state(&self) -> DriverFuture<'_, KernelRunningState>;
    fn supports_kernel_install(&self) -> bool;
    fn is_stopped_at_initialization(&self) -> bool {
        false
    }
    /// Optional authenticated loopback proxy (`internal-fetch-in`) for SSRF-guarded remote fetches.
    fn internal_fetch_proxy(&self) -> Option<RemoteFetchProxy> {
        None
    }
    fn reset_network(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn pause(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn wake(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    /// Initiates best-effort shutdown from `Drop`. Use `stop` to await completion.
    fn shutdown_sync(&self);
}

#[derive(Default)]
struct ProcessState {
    child: Option<Child>,
    stderr: Option<KernelStderr>,
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
    last_exit_error: Option<String>,
}

const DIAGNOSTIC_LIMIT: usize = 2 * 1024;
const CAPTURE_LIMIT: usize = DIAGNOSTIC_LIMIT * 4;

struct KernelStderr {
    prefix: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
    redactions: Vec<String>,
}

impl KernelStderr {
    fn capture(child: &mut Child, config_json: &str, controller_secret: &str) -> Self {
        let redactions = config_redactions(config_json, controller_secret);
        let prefix = Arc::new(Mutex::new(Vec::new()));
        let buffer = prefix.clone();
        let mut stderr = child.stderr.take().expect("kernel stderr piped");
        let reader = tokio::spawn(async move {
            let mut chunk = [0; 2048];
            while let Ok(read) = stderr.read(&mut chunk).await {
                if read == 0 {
                    break;
                }
                let mut captured = buffer.lock();
                let available = CAPTURE_LIMIT - captured.len();
                captured.extend_from_slice(&chunk[..available.min(read)]);
            }
        });
        Self {
            prefix,
            reader,
            redactions,
        }
    }

    async fn finish(&mut self) {
        let _ = tokio::time::timeout(Duration::from_millis(200), &mut self.reader).await;
    }

    fn diagnostic(&self) -> String {
        let prefix = self.prefix.lock();
        let captured = if self.reader.is_finished() && prefix.len() < CAPTURE_LIMIT {
            prefix.as_slice()
        } else {
            let end = prefix.iter().rposition(|byte| *byte == b'\n');
            end.map_or(&[] as &[u8], |end| &prefix[..end])
        };
        redact_stderr(captured, &self.redactions)
    }
}

impl Drop for KernelStderr {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn config_redactions(config_json: &str, controller_secret: &str) -> Vec<String> {
    let mut redactions = Vec::new();
    if !controller_secret.is_empty() {
        redactions.push(controller_secret.to_owned());
    }
    if let Ok(config) = serde_json::from_str::<serde_json::Value>(config_json) {
        let secret = &config["experimental"]["clash_api"]["secret"];
        redactions.extend(secret.as_str().filter(|s| !s.is_empty()).map(str::to_owned));
        for outbound in config["outbounds"].as_array().into_iter().flatten() {
            for field in [
                "username",
                "user",
                "password",
                "uuid",
                "private_key_passphrase",
            ] {
                redactions.extend(
                    outbound[field]
                        .as_str()
                        .filter(|s| {
                            !s.is_empty()
                                && (matches!(field, "password" | "private_key_passphrase")
                                    || s.chars().count() >= 4)
                        })
                        .map(str::to_owned),
                );
            }
            if let Some(key) = outbound["private_key"]
                .as_str()
                .filter(|key| !key.is_empty())
            {
                redactions.push(key.to_owned());
                redactions.extend(
                    key.lines()
                        .map(str::trim)
                        .filter(|line| {
                            line.len() >= 8
                                && !line.starts_with("-----BEGIN ")
                                && !line.starts_with("-----END ")
                        })
                        .map(str::to_owned),
                );
            }
            for key in outbound["host_key"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
            {
                redactions.push(key.to_owned());
                redactions.extend(key.split_whitespace().nth(1).map(str::to_owned));
            }
            redactions.extend(
                outbound["obfs"]["password"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
            let reality = &outbound["tls"]["reality"];
            let transport = &outbound["transport"];
            for value in [
                reality["public_key"].as_str(),
                reality["short_id"].as_str(),
                transport["path"].as_str().filter(|path| *path != "/"),
                transport["service_name"]
                    .as_str()
                    .filter(|name| *name != "GunService"),
            ]
            .into_iter()
            .flatten()
            .filter(|value| value.chars().count() >= 8)
            {
                redactions.push(value.to_owned());
            }
            if let Some(headers) = transport["headers"].as_object() {
                for header in headers.values() {
                    redactions.extend(
                        header
                            .as_str()
                            .into_iter()
                            .chain(
                                header
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .filter_map(serde_json::Value::as_str),
                            )
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned),
                    );
                }
            }
        }
        for endpoint in config["endpoints"].as_array().into_iter().flatten() {
            redactions.extend(
                endpoint["private_key"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
            for peer in endpoint["peers"].as_array().into_iter().flatten() {
                redactions.extend(
                    peer["pre_shared_key"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
                redactions.extend(
                    peer["public_key"]
                        .as_str()
                        .filter(|s| s.len() >= 8)
                        .map(str::to_owned),
                );
            }
        }
        for server in config["dns"]["servers"].as_array().into_iter().flatten() {
            if let Some(path) = server["path"]
                .as_str()
                .filter(|path| !path.is_empty() && !matches!(*path, "/" | "/dns-query"))
            {
                redactions.push(path.to_owned());
            }
        }
        for inbound in config["inbounds"].as_array().into_iter().flatten() {
            for user in inbound["users"].as_array().into_iter().flatten() {
                for field in ["username", "password"] {
                    redactions.extend(
                        user[field]
                            .as_str()
                            .filter(|s| {
                                !s.is_empty() && (field != "username" || s.chars().count() >= 4)
                            })
                            .map(str::to_owned),
                    );
                }
            }
        }
    }
    let escaped = redactions
        .iter()
        .filter_map(|value| serde_json::to_string(value).ok())
        .map(|value| value[1..value.len() - 1].to_owned())
        .collect::<Vec<_>>();
    redactions.extend(escaped);
    redactions.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    redactions.dedup();
    redactions
}

/// Redacts credentials, private keys, Clash API secrets, and inbound/outbound user secrets
/// from raw `sing-box` stderr output before returning diagnostics to clients.
pub fn redact_singbox_stderr(stderr: &[u8], config_json: &serde_json::Value) -> String {
    let serialized = serde_json::to_string(config_json).unwrap_or_default();
    let secret = config_json["experimental"]["clash_api"]["secret"]
        .as_str()
        .unwrap_or("");
    let secrets = config_redactions(&serialized, secret);
    redact_kernel_message(stderr, &secrets)
}

fn redact_stderr(bytes: &[u8], secrets: &[String]) -> String {
    let diagnostic = redact_kernel_message(bytes, secrets);
    if diagnostic.is_empty() {
        String::new()
    } else {
        format!(": {diagnostic}")
    }
}

fn redact_kernel_message(bytes: &[u8], secrets: &[String]) -> String {
    static URLS: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).unwrap());
    static TERMINAL_ESCAPES: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").unwrap());
    static SSH_HOST_KEYS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)(host key mismatch,\s*server send\s+)\S+\s+[A-Za-z0-9+/=_-]+")
            .unwrap()
    });
    static PEM_PRIVATE_KEYS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
        )
        .unwrap()
    });
    let raw = String::from_utf8_lossy(bytes);
    let raw = TERMINAL_ESCAPES.replace_all(&raw, "");
    let raw = SSH_HOST_KEYS.replace_all(&raw, "${1}<redacted>");
    let raw = PEM_PRIVATE_KEYS.replace_all(&raw, "<redacted-private-key>");
    let mut clean = URLS.replace_all(&raw, "<redacted-url>").into_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        clean = clean.replace(secret, "<redacted>");
    }
    clean.retain(|character| !character.is_control() || matches!(character, '\t' | '\r' | '\n'));
    clean.truncate(clean.floor_char_boundary(DIAGNOSTIC_LIMIT.min(clean.len())));
    clean.trim().to_owned()
}

#[cfg(windows)]
fn attach_kernel_job(child: &Child) -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    let process = child
        .raw_handle()
        .ok_or_else(|| std::io::Error::other("Kernel process handle unavailable"))?;
    // Own only the new job handle. Tokio retains ownership of the process handle.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
            || AssignProcessToJobObject(job.as_raw_handle(), process) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }
}

#[cfg(test)]
type RunCommand = Box<dyn Fn(&Path) -> Command + Send + Sync>;

pub struct ProcessKernelDriver {
    data_dir: PathBuf,
    platform: Arc<dyn PlatformNetworkHooks>,
    process: Mutex<ProcessState>,
    #[cfg(test)]
    run_command_override: Mutex<Option<RunCommand>>,
}

impl ProcessKernelDriver {
    pub fn new(data_dir: PathBuf, platform: Arc<dyn PlatformNetworkHooks>) -> Self {
        Self {
            data_dir,
            platform,
            process: Mutex::new(ProcessState::default()),
            #[cfg(test)]
            run_command_override: Mutex::new(None),
        }
    }

    fn binary(&self) -> Result<PathBuf> {
        locate_singbox_binary(&self.data_dir).context(
            "未检测到 sing-box 内核。请先点击「一键下载官方 sing-box 内核」或将 sing-box.exe 放入环境变量 PATH。",
        )
    }

    fn write_config(&self, path: &Path, config_json: &str) -> Result<()> {
        let mut temporary = tempfile::NamedTempFile::new_in(&self.data_dir)?;
        self.platform.restrict_private_key_file(temporary.path())?;
        temporary.write_all(config_json.as_bytes())?;
        temporary.persist(path)?;
        Ok(())
    }

    fn run_command(&self, config_path: &Path) -> Result<Command> {
        #[cfg(test)]
        if let Some(command) = self.run_command_override.lock().as_ref() {
            return Ok(command(config_path));
        }
        let mut command = singbox_command(&self.binary()?);
        command
            .arg("run")
            .arg("-c")
            .arg(config_path)
            .arg("-D")
            .arg(&self.data_dir);
        Ok(command)
    }

    #[cfg(test)]
    pub(crate) fn set_run_command(
        &self,
        command: impl Fn(&Path) -> Command + Send + Sync + 'static,
    ) {
        *self.run_command_override.lock() = Some(Box::new(command));
    }

    #[cfg(test)]
    pub(crate) fn set_child(&self, child: Child) {
        self.process.lock().child = Some(child);
    }

    #[cfg(test)]
    pub(crate) fn child_pid(&self) -> Option<u32> {
        self.process.lock().child.as_ref().and_then(Child::id)
    }
}

impl KernelDriver for ProcessKernelDriver {
    fn compile_target(&self) -> &CompileTarget {
        &CompileTarget::Desktop
    }

    fn ensure_available(&self) -> Result<()> {
        self.binary().map(|_| ())
    }

    fn probe_status(&self) -> DriverFuture<'_, KernelStatus> {
        Box::pin(probe_kernel_status(&self.data_dir))
    }

    fn check_config<'a>(
        &'a self,
        config_json: &'a str,
        generation: u64,
        revision: u64,
        _linux_spec: Option<&'a LinuxDataPlaneSpec>,
    ) -> DriverFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut check = singbox_command(&self.binary()?);
            let path = self
                .data_dir
                .join(format!("sing-box.candidate.{generation}.{revision}.json"));
            self.write_config(&path, config_json)?;
            let candidate = tempfile::TempPath::try_from_path(path)?;
            check
                .arg("check")
                .arg("-c")
                .arg(&candidate)
                .arg("-D")
                .arg(&self.data_dir);
            let mut child = check.stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
            let mut stderr = KernelStderr::capture(&mut child, config_json, "");
            let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
                .await
                .context("sing-box 配置检查超时")??;
            stderr.finish().await;
            anyhow::ensure!(
                status.success(),
                "{}{}",
                CacheError::CheckFailed.message(),
                stderr.diagnostic(),
            );
            Ok(())
        })
    }

    fn start<'a>(&'a self, request: KernelStartRequest<'a>) -> DriverFuture<'a, Result<()>> {
        Box::pin(async move {
            let path = self.data_dir.join("sing-box.generated.json");
            if let Err(error) = self.write_config(&path, request.config_json) {
                // An unsuccessful replacement can leave the previous, protected file intact.
                if !request.restoring
                    || std::fs::read(&path).ok().as_deref() != Some(request.config_json.as_bytes())
                {
                    return Err(error);
                }
            }
            let mut command = self.run_command(&path)?;
            command.kill_on_drop(true).stderr(Stdio::piped());
            if request.suppress_kernel_output {
                command.stdout(Stdio::null());
            }
            let mut child = command.spawn().context("启动 sing-box 守护进程失败")?;
            #[cfg(windows)]
            let job = match attach_kernel_job(&child) {
                Ok(job) => Some(job),
                Err(error) => {
                    tracing::warn!(%error, "Could not assign sing-box to its Windows Job Object");
                    None
                }
            };
            let mut stderr =
                KernelStderr::capture(&mut child, request.config_json, request.controller_secret);
            let exit = tokio::select! {
                status = child.wait() => Some(status?),
                _ = tokio::time::sleep(Duration::from_millis(200)) => child.try_wait()?,
            };
            if let Some(status) = exit {
                stderr.finish().await;
                anyhow::bail!(
                    "sing-box 进程在启动后立即退出 ({status}){}",
                    stderr.diagnostic()
                );
            }
            if let Some(controller) = request.controller_addr {
                let ready = wait_for_controller(controller, request.controller_secret, || {
                    std::future::ready(
                        child
                            .try_wait()
                            .map(|exit| exit.is_none())
                            .map_err(Into::into),
                    )
                })
                .await;
                if let Err(error) = ready {
                    let _ = child.kill().await;
                    stderr.finish().await;
                    anyhow::bail!("{error:#}{}", stderr.diagnostic());
                }
            }
            *self.process.lock() = ProcessState {
                child: Some(child),
                stderr: Some(stderr),
                #[cfg(windows)]
                job,
                last_exit_error: None,
            };
            Ok(())
        })
    }

    fn stop(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async {
            let mut process = std::mem::take(&mut *self.process.lock());
            if let Some(child) = process.child.as_mut() {
                if child.try_wait()?.is_none() {
                    if let Err(error) = child.start_kill() {
                        // Windows reports access denied if the child exited just before termination.
                        if child.try_wait()?.is_none() {
                            return Err(error.into());
                        }
                    }
                    child.wait().await?;
                }
            }
            Ok(())
        })
    }

    fn running_state(&self) -> DriverFuture<'_, KernelRunningState> {
        Box::pin(async {
            let mut process = self.process.lock();
            let running = match process.child.as_mut().map(Child::try_wait) {
                Some(Ok(None)) => true,
                Some(Ok(Some(status))) => {
                    process.child = None;
                    #[cfg(windows)]
                    process.job.take();
                    let diagnostic = process
                        .stderr
                        .take()
                        .map(|stderr| stderr.diagnostic())
                        .unwrap_or_default();
                    process.last_exit_error = Some(format!(
                        "sing-box 进程已退出 (状态码: {status}){diagnostic}"
                    ));
                    false
                }
                Some(Err(error)) => {
                    process.last_exit_error = Some(format!("无法查询 sing-box 进程状态: {error}"));
                    false
                }
                None => false,
            };
            KernelRunningState {
                running,
                last_exit_error: process.last_exit_error.clone(),
            }
        })
    }

    fn supports_kernel_install(&self) -> bool {
        true
    }

    fn is_stopped_at_initialization(&self) -> bool {
        self.process.lock().child.is_none()
    }

    fn shutdown_sync(&self) {
        if let Some(mut child) = std::mem::take(&mut *self.process.lock()).child {
            let _ = child.start_kill();
        }
    }
}

/// Synchronous host callbacks, dispatched by `ExternalKernelDriver` on Tokio's blocking pool.
pub trait ExternalKernelBridge: Send + Sync {
    fn is_available(&self) -> bool;
    fn kernel_version(&self) -> Option<String>;
    fn check_config(&self, config_json: &str) -> Result<()>;
    fn start_box(&self, config_json: &str) -> Result<()>;
    fn stop_box(&self) -> Result<()>;
    fn is_running(&self) -> bool;
    fn last_exit_error(&self) -> Option<String>;
    fn reset_network(&self) -> Result<()>;
    fn pause(&self) -> Result<()>;
    fn wake(&self) -> Result<()>;
    fn redact_error(&self, error: anyhow::Error, message: String) -> anyhow::Error {
        let _ = error;
        anyhow::Error::msg(message)
    }
}

pub struct ExternalKernelDriver {
    target: CompileTarget,
    data_dir: PathBuf,
    bridge: Arc<dyn ExternalKernelBridge>,
    redactions: Mutex<Vec<String>>,
}

impl ExternalKernelDriver {
    pub fn new(
        data_dir: PathBuf,
        target: CompileTarget,
        bridge: Arc<dyn ExternalKernelBridge>,
    ) -> Self {
        Self {
            target,
            data_dir,
            bridge,
            redactions: Mutex::new(Vec::new()),
        }
    }

    async fn call<T: Send + 'static>(
        &self,
        callback: impl FnOnce(&dyn ExternalKernelBridge) -> T + Send + 'static,
    ) -> Result<T> {
        let bridge = self.bridge.clone();
        spawn_blocking(move || callback(bridge.as_ref()))
            .await
            .context("External kernel callback failed")
    }

    fn redact_error(&self, error: anyhow::Error) -> anyhow::Error {
        redact_external_error(self.bridge.as_ref(), error, &self.redactions.lock())
    }
}

fn redact_external_error(
    bridge: &dyn ExternalKernelBridge,
    error: anyhow::Error,
    redactions: &[String],
) -> anyhow::Error {
    let formatted = format!("{error:#}");
    let message = redact_kernel_message(formatted.as_bytes(), redactions);
    bridge.redact_error(error, message)
}

fn merge_redactions(previous: &[String], next: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(previous.len() + next.len());
    merged.extend(previous.iter().cloned());
    merged.extend(next.iter().cloned());
    merged.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    merged.dedup();
    merged
}

impl KernelDriver for ExternalKernelDriver {
    fn compile_target(&self) -> &CompileTarget {
        &self.target
    }

    fn probe_status(&self) -> DriverFuture<'_, KernelStatus> {
        Box::pin(async {
            let (installed, version) = self
                .call(|bridge| {
                    let installed = bridge.is_available();
                    (
                        installed,
                        installed.then(|| bridge.kernel_version()).flatten(),
                    )
                })
                .await
                .unwrap_or_default();
            KernelStatus {
                installed,
                binary_path: None,
                version,
                geoip_srs_installed: geoip_cn_srs_path(&self.data_dir).is_file(),
            }
        })
    }

    fn check_config<'a>(
        &'a self,
        config_json: &'a str,
        _generation: u64,
        _revision: u64,
        _linux_spec: Option<&'a LinuxDataPlaneSpec>,
    ) -> DriverFuture<'a, Result<()>> {
        Box::pin(async {
            let config_json = config_json.to_owned();
            self.call(move |bridge| {
                anyhow::ensure!(bridge.is_available(), "External kernel is unavailable");
                bridge.check_config(&config_json).map_err(|error| {
                    redact_external_error(bridge, error, &config_redactions(&config_json, ""))
                })
            })
            .await?
        })
    }

    fn start<'a>(&'a self, request: KernelStartRequest<'a>) -> DriverFuture<'a, Result<()>> {
        Box::pin(async move {
            let next_redactions = config_redactions(request.config_json, request.controller_secret);
            let combined_redactions = {
                let mut current = self.redactions.lock();
                let merged = merge_redactions(&current, &next_redactions);
                *current = merged.clone();
                merged
            };
            let config_json = request.config_json.to_owned();
            let result = async {
                self.call(move |bridge| bridge.start_box(&config_json))
                    .await??;
                *self.redactions.lock() = next_redactions.clone();
                if let Some(controller) = request.controller_addr {
                    wait_for_controller(controller, request.controller_secret, || {
                        self.call(|bridge| bridge.is_running())
                    })
                    .await?;
                }
                Ok(())
            }
            .await;
            if result.is_err() {
                let _ = self.stop().await;
            }
            result.map_err(|error| {
                redact_external_error(self.bridge.as_ref(), error, &combined_redactions)
            })
        })
    }

    fn stop(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async {
            self.call(|bridge| {
                if bridge.is_running() {
                    bridge.stop_box()?;
                }
                Ok(())
            })
            .await?
            .map_err(|error| self.redact_error(error))
        })
    }

    fn running_state(&self) -> DriverFuture<'_, KernelRunningState> {
        Box::pin(async {
            let mut state = self
                .call(|bridge| {
                    let running = bridge.is_running();
                    let last_exit_error = if running {
                        None
                    } else {
                        bridge.last_exit_error()
                    };
                    KernelRunningState {
                        running,
                        last_exit_error,
                    }
                })
                .await
                .unwrap_or_else(|error| KernelRunningState {
                    running: false,
                    last_exit_error: Some(format!("{error:#}")),
                });
            if let Some(message) = state.last_exit_error.as_mut() {
                *message = redact_kernel_message(message.as_bytes(), &self.redactions.lock());
            }
            state
        })
    }

    fn supports_kernel_install(&self) -> bool {
        false
    }

    fn reset_network(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async {
            self.call(|bridge| bridge.reset_network())
                .await?
                .map_err(|error| self.redact_error(error))
        })
    }

    fn pause(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async {
            self.call(|bridge| bridge.pause())
                .await?
                .map_err(|error| self.redact_error(error))
        })
    }

    fn wake(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async {
            self.call(|bridge| bridge.wake())
                .await?
                .map_err(|error| self.redact_error(error))
        })
    }

    fn shutdown_sync(&self) {
        let bridge = self.bridge.clone();
        let redactions = self.redactions.lock().clone();
        let cleanup = move || {
            if bridge.is_running() {
                if let Err(error) = bridge.stop_box() {
                    let error = redact_external_error(bridge.as_ref(), error, &redactions);
                    tracing::warn!(%error, "Failed to stop the external kernel");
                }
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(cleanup);
        } else {
            // Drop can also run on a host thread without a Tokio runtime.
            let _ = std::thread::Builder::new()
                .name("surge-kernel-shutdown".into())
                .spawn(|| {
                    if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() {
                        let task = runtime.spawn_blocking(cleanup);
                        let _ = runtime.block_on(task);
                    }
                });
        }
    }
}

pub(crate) fn singbox_command(bin: &Path) -> Command {
    let mut command = Command::new(bin);
    command.kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    command
}

pub(crate) fn clash_authorization(secret: &str) -> Result<Option<reqwest::header::HeaderValue>> {
    if secret.is_empty() {
        return Ok(None);
    }
    let mut value: reqwest::header::HeaderValue = format!("Bearer {secret}").parse()?;
    value.set_sensitive(true);
    Ok(Some(value))
}

pub(crate) fn local_clash_client(timeout_ms: u64, secret: &str) -> Result<reqwest::Client> {
    let mut client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms));
    if let Some(authorization) = clash_authorization(secret)? {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::AUTHORIZATION, authorization);
        client = client.default_headers(headers);
    }
    Ok(client.build()?)
}

async fn wait_for_controller<F>(
    controller: &str,
    secret: &str,
    mut alive: impl FnMut() -> F,
) -> Result<()>
where
    F: Future<Output = Result<bool>> + Send,
{
    let client = local_clash_client(150, secret)?;
    let version = format!("http://{controller}/version");
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            anyhow::ensure!(
                alive().await?,
                "sing-box exited before its controller became ready"
            );
            if client
                .get(&version)
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                anyhow::ensure!(alive().await?, "sing-box exited during startup");
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .context("sing-box controller failed to start")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_redacts_kernel_stderr() {
        let bytes = format!(
            "\x1b[31mFATAL\x1b[0m bad configuration: runtime-token mitm-password https://user:password@host.test/path?key=value\n{}",
            "界".repeat(DIAGNOSTIC_LIMIT)
        );
        let diagnostic = redact_stderr(
            bytes.as_bytes(),
            &["runtime-token".into(), "mitm-password".into()],
        );
        assert!(
            diagnostic.contains("FATAL bad configuration: <redacted> <redacted> <redacted-url>")
        );
        assert!(diagnostic.len() <= DIAGNOSTIC_LIMIT + 2);
        for secret in [
            "runtime-token",
            "mitm-password",
            "user:password",
            "key=value",
        ] {
            assert!(!diagnostic.contains(secret));
        }
    }

    #[test]
    fn redacts_ssh_and_wireguard_kernel_diagnostics() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nfixtureKeyBodyA\nfixtureKeyBodyB\n-----END OPENSSH PRIVATE KEY-----";
        let config = serde_json::json!({
            "outbounds": [
                {"user": "alice", "private_key": pem, "private_key_passphrase": "pw",
                    "host_key": ["ssh-ed25519 fixturePinnedKey"]},
                {"user": "bob"},
            ],
            "endpoints": [{"private_key": "wireguardPrivate",
                "peers": [{"pre_shared_key": "psk", "public_key": "wireguardPublic"}]}]
        });
        let secrets = config_redactions(&config.to_string(), "");
        let diagnostic = redact_kernel_message(
            format!("alice bob pw {pem}\nfixtureKeyBodyB fixturePinnedKey wireguardPrivate psk wireguardPublic\nhost key mismatch, server send ssh-ed25519 Zml4dHVyZUtleQ==").as_bytes(),
            &secrets,
        );
        assert_eq!(diagnostic,
            "<redacted> bob <redacted> <redacted-private-key>\n<redacted> <redacted> <redacted> <redacted> <redacted>\nhost key mismatch, server send <redacted>");
        let escaped = serde_json::to_string(pem).unwrap();
        assert_eq!(
            redact_kernel_message(escaped.as_bytes(), &secrets),
            "\"<redacted-private-key>\""
        );
    }

    #[test]
    fn redacts_pem_with_short_tail_lines_and_without_a_closing_marker() {
        let message = "bad key -----BEGIN EC PRIVATE KEY-----\r\nunlisted-body\r\nAQ==\r\n-----END EC PRIVATE KEY-----\nnext exception -----BEGIN PRIVATE KEY-----\nsecond-unlisted-body\nb=";
        assert_eq!(
            redact_kernel_message(message.as_bytes(), &[]),
            "bad key <redacted-private-key>\nnext exception <redacted-private-key>"
        );
    }

    #[test]
    fn redacts_transport_secrets_and_preserves_short_usernames_in_diagnostics() {
        let config = serde_json::json!({
            "outbounds": [{"username": "ab", "password": r#"quote"and\backslash"#,
                "transport": {"headers": {"Cookie": ["session=abc; key=xyz"],"Authorization":"Bearer fixture-token"}}}],
            "dns": {"servers": [{"path": "/secret-dns/query"}, {"path": "/dns-query"}]}
        });
        let secrets = config_redactions(&config.to_string(), "");
        let diagnostic = redact_stderr(
            br#"FATAL ab quote\"and\\backslash session=abc; key=xyz Bearer fixture-token /secret-dns/query /dns-query"#,
            &secrets,
        );
        assert_eq!(
            diagnostic,
            ": FATAL ab <redacted> <redacted> <redacted> <redacted> /dns-query"
        );
    }

    const FIXTURE_UUID: &str = "45a2aa48-b6ff-421d-abbf-fcabbee0ef03";
    const FIXTURE_PUBLIC_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const LIBBOX_MESSAGE: &str = concat!(
        "invalid config: 45a2aa48-b6ff-421d-abbf-fcabbee0ef03 ",
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE 0123abcd ",
        "/private/path private-service 1234 ab GunService",
    );
    const REDACTED_LIBBOX_MESSAGE: &str =
        "invalid config: <redacted> <redacted> <redacted> <redacted> <redacted> 1234 ab GunService";

    fn vless_config_json() -> String {
        serde_json::json!({
            "outbounds": [
                {
                    "uuid": FIXTURE_UUID,
                    "tls": {"reality": {"public_key": FIXTURE_PUBLIC_KEY, "short_id": "0123abcd"}},
                },
                {"uuid": "ab", "tls": {"reality": {"short_id": "1234"}}, "transport": {"path": "/"}},
                {"transport": {"path": "/private/path", "service_name": "private-service"}},
                {"transport": {"service_name": "GunService"}},
            ],
        })
        .to_string()
    }

    #[test]
    fn redacts_vless_identifiers_and_substantial_transport_values() {
        let secrets = config_redactions(&vless_config_json(), "");
        assert_eq!(secrets.len(), 5);
        assert_eq!(
            redact_kernel_message(LIBBOX_MESSAGE.as_bytes(), &secrets),
            REDACTED_LIBBOX_MESSAGE
        );
    }

    struct InvalidLibboxConfig;

    impl ExternalKernelBridge for InvalidLibboxConfig {
        fn is_available(&self) -> bool {
            true
        }
        fn kernel_version(&self) -> Option<String> {
            Some("1.12.12".into())
        }
        fn check_config(&self, _: &str) -> Result<()> {
            anyhow::bail!(LIBBOX_MESSAGE)
        }
        fn start_box(&self, _: &str) -> Result<()> {
            anyhow::bail!(LIBBOX_MESSAGE)
        }
        fn stop_box(&self) -> Result<()> {
            anyhow::bail!(LIBBOX_MESSAGE)
        }
        fn is_running(&self) -> bool {
            false
        }
        fn last_exit_error(&self) -> Option<String> {
            Some(LIBBOX_MESSAGE.into())
        }
        fn reset_network(&self) -> Result<()> {
            Err(anyhow::anyhow!(LIBBOX_MESSAGE).context("reset failed"))
        }
        fn pause(&self) -> Result<()> {
            anyhow::bail!(LIBBOX_MESSAGE)
        }
        fn wake(&self) -> Result<()> {
            anyhow::bail!(LIBBOX_MESSAGE)
        }
    }

    struct FailingStopBridge;

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct MarkerError(String);

    impl ExternalKernelBridge for FailingStopBridge {
        fn is_available(&self) -> bool {
            true
        }
        fn kernel_version(&self) -> Option<String> {
            Some("1.12.12".into())
        }
        fn check_config(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn start_box(&self, _: &str) -> Result<()> {
            Err(anyhow::Error::new(MarkerError(LIBBOX_MESSAGE.into())))
        }
        fn stop_box(&self) -> Result<()> {
            Err(anyhow::Error::new(MarkerError(LIBBOX_MESSAGE.into())))
        }
        fn is_running(&self) -> bool {
            true
        }
        fn last_exit_error(&self) -> Option<String> {
            Some(LIBBOX_MESSAGE.into())
        }
        fn reset_network(&self) -> Result<()> {
            Ok(())
        }
        fn pause(&self) -> Result<()> {
            Ok(())
        }
        fn wake(&self) -> Result<()> {
            Ok(())
        }
        fn redact_error(&self, error: anyhow::Error, message: String) -> anyhow::Error {
            if error.is::<MarkerError>() {
                anyhow::Error::new(MarkerError(message))
            } else {
                anyhow::Error::msg(message)
            }
        }
    }

    #[tokio::test]
    async fn libbox_callback_errors_are_redacted_for_validation_and_lifecycle() {
        let driver = ExternalKernelDriver::new(
            PathBuf::new(),
            CompileTarget::android_libbox(),
            Arc::new(InvalidLibboxConfig),
        );
        let config_json = vless_config_json();
        let validation = driver
            .check_config(&config_json, 1, 2, None)
            .await
            .unwrap_err();
        assert_eq!(validation.to_string(), REDACTED_LIBBOX_MESSAGE);
        let start = driver
            .start(KernelStartRequest {
                config_json: &config_json,
                controller_addr: None,
                controller_secret: "",
                suppress_kernel_output: false,
                restoring: false,
                linux_spec: None,
            })
            .await
            .unwrap_err();
        assert_eq!(start.to_string(), REDACTED_LIBBOX_MESSAGE);
        assert_eq!(
            driver.reset_network().await.unwrap_err().to_string(),
            format!("reset failed: {REDACTED_LIBBOX_MESSAGE}")
        );
        assert_eq!(
            driver.pause().await.unwrap_err().to_string(),
            REDACTED_LIBBOX_MESSAGE
        );
        assert_eq!(
            driver.wake().await.unwrap_err().to_string(),
            REDACTED_LIBBOX_MESSAGE
        );
        assert_eq!(
            driver.running_state().await.last_exit_error.as_deref(),
            Some(REDACTED_LIBBOX_MESSAGE)
        );
        // A subsequent failing start must retain previous redactions so stale last_exit_error stays redacted.
        let empty_start = driver
            .start(KernelStartRequest {
                config_json: r#"{"outbounds":[]}"#,
                controller_addr: None,
                controller_secret: "",
                suppress_kernel_output: false,
                restoring: false,
                linux_spec: None,
            })
            .await
            .unwrap_err();
        assert_eq!(empty_start.to_string(), REDACTED_LIBBOX_MESSAGE);
        assert_eq!(
            driver.running_state().await.last_exit_error.as_deref(),
            Some(REDACTED_LIBBOX_MESSAGE)
        );

        let typed = ExternalKernelDriver::new(
            PathBuf::new(),
            CompileTarget::android_libbox(),
            Arc::new(FailingStopBridge),
        );
        let start_err = typed
            .start(KernelStartRequest {
                config_json: &config_json,
                controller_addr: None,
                controller_secret: "",
                suppress_kernel_output: false,
                restoring: false,
                linux_spec: None,
            })
            .await
            .unwrap_err();
        assert!(start_err.is::<MarkerError>());
        assert_eq!(start_err.to_string(), REDACTED_LIBBOX_MESSAGE);
        let stop_err = typed.stop().await.unwrap_err();
        assert!(stop_err.is::<MarkerError>());
        assert_eq!(stop_err.to_string(), REDACTED_LIBBOX_MESSAGE);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn closing_the_job_terminates_only_the_new_child() {
        let command = std::env::var_os("COMSPEC").unwrap();
        let mut child = Command::new(command)
            .args(["/D", "/C", "ping -n 30 127.0.0.1 > nul"])
            .creation_flags(0x08000000)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let job = attach_kernel_job(&child).unwrap();
        drop(job);
        tokio::time::timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap()
            .unwrap();
    }
}
