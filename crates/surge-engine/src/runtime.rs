use crate::compiler::{
    compile_linux_server, compile_to_singbox, is_reject_policy, parse_listen_port, CompileOptions,
    CompileTarget, CompiledSingBoxPlan, LinuxServerCompileOptions, OutboundMode,
};
use crate::driver::{
    clash_authorization, local_clash_client, InlineModule, KernelDriver, KernelStartRequest,
    LinuxDataPlaneSpec, LinuxMitmSpec, ProcessKernelDriver,
};
use crate::installer::{
    download_official_singbox, ensure_geoip_cn_srs, geoip_cn_srs_path, KernelStatus,
};
use crate::platform::{
    default_platform_hooks, PlatformNetworkHooks, SystemProxyGuard, SystemProxyState,
    TunDescriptor, TunPreparation,
};
use crate::remote_cache::{
    self, CacheError, ExternalResourceRefreshResult, ExternalResourceRefreshTrigger,
    ExternalResourceSyncStatus, ExternalResourcesSnapshot, RefreshFilter, RemoteFetchProxy,
    ResolvedResources, Resources, StagedResource,
};
use crate::telemetry::{
    CapturedBodyPayload, ClashConnectionsFrame, TelemetrySnapshot, TelemetryStore,
};
use crate::write_atomic;
use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Weak,
};
use std::time::{Duration, Instant};
use surge_conf::{
    evaluate_rules_with_rulesets, is_valid_android_package_name, parse_surge_conf_raw,
    redact_mitm_ca_values, restore_mitm_ca_values, CachedRuleSet, ProxyNode, RuleEvalInput,
    RuleKind, RuleTraceResult, SurgeConfig,
};
use surge_mitm::{CaManager, PersistentStore, ScriptLogStore};
use tokio::sync::{broadcast, watch, Mutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn redact_compiled_private_keys(config: &mut Value) {
    let redact = |object: &mut Value, field| {
        if let Some(secret) = object.get_mut(field) {
            *secret = Value::from("<redacted>");
        }
    };
    if let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) {
        for outbound in outbounds {
            for field in [
                "private_key",
                "private_key_passphrase",
                "password",
                "uuid",
                "username",
                "user",
            ] {
                redact(outbound, field);
            }
            if let Some(obfs) = outbound.get_mut("obfs") {
                redact(obfs, "password");
            }
            if let Some(reality) = outbound.pointer_mut("/tls/reality") {
                redact(reality, "short_id");
            }
            if let Some(headers) = outbound
                .pointer_mut("/transport/headers")
                .and_then(Value::as_object_mut)
            {
                for (name, value) in headers {
                    if matches!(
                        name.to_ascii_lowercase().as_str(),
                        "authorization" | "proxy-authorization" | "cookie" | "x-api-key"
                    ) {
                        *value = Value::from("<redacted>");
                    }
                }
            }
        }
    }
    if let Some(endpoints) = config.get_mut("endpoints").and_then(Value::as_array_mut) {
        for endpoint in endpoints {
            redact(endpoint, "private_key");
            if let Some(peers) = endpoint.get_mut("peers").and_then(Value::as_array_mut) {
                for peer in peers {
                    redact(peer, "pre_shared_key");
                }
            }
        }
    }
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds {
            if let Some(users) = inbound.get_mut("users").and_then(Value::as_array_mut) {
                for user in users {
                    redact(user, "username");
                    redact(user, "password");
                }
            }
        }
    }
}

#[cfg(test)]
mod android_tests;
mod mitm;
mod profiles;

use mitm::{ActiveMitm, ActiveMitmControl, EngineTraceContext};
pub use mitm::{CaExportPayload, MitmCaInfo, MitmRuntimeStatus};
pub use profiles::AppliedModuleRecord;
use profiles::{ModuleManifest, RuntimePrefs};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub engine_running: bool,
    pub demo_mode: bool,
    #[serde(default)]
    pub http_capture_enabled: bool,
    pub outbound_mode: OutboundMode,
    pub system_proxy: SystemProxyState,
    pub tun_enabled: bool,
    pub is_elevated: bool,
    pub platform: String,
    pub active_profile_name: String,
    pub mixed_listen: String,
    pub controller_addr: String,
    pub kernel: KernelStatus,
    pub last_error: Option<String>,
    pub selected_policies: BTreeMap<String, String>,
    pub profile_revision: u64,
    pub external_resources_revision: u64,
    pub mitm: MitmRuntimeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub name: String,
    pub raw_content: String,
    pub parsed: SurgeConfig,
    pub compiled_singbox_json: String,
    pub compiler_warnings: Vec<String>,
    pub profile_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RuntimeEvent {
    ProfileRevisionChanged {
        profile_revision: u64,
        active_profile_name: String,
        reason: String,
    },
    ExternalResourcesUpdated {
        snapshot: ExternalResourcesSnapshot,
        result: Option<ExternalResourceRefreshResult>,
    },
    MitmStatusChanged {
        mitm: MitmRuntimeStatus,
    },
    ScriptLogsUpdated {
        revision: u64,
        error_count: usize,
    },
    ScriptNotification {
        script_name: String,
        title: String,
        subtitle: Option<String>,
        body: String,
        timestamp: chrono::DateTime<Utc>,
    },
}

#[derive(Clone)]
struct StateData {
    active_profile_name: String,
    raw_conf: String,
    base_conf: SurgeConfig,
    parsed_conf: SurgeConfig,
    applied_modules: Vec<AppliedModuleRecord>,
    enabled_modules: Vec<InlineModule>,
    module_warnings: Vec<String>,
    remote_ruleset_paths: BTreeMap<String, PathBuf>,
    cached_rulesets: Arc<BTreeMap<String, CachedRuleSet>>,
    outbound_mode: OutboundMode,
    tun_enabled: bool,
    demo_mode: bool,
    preferred_policies: BTreeMap<String, String>,
    selected_policies: BTreeMap<String, String>,
    mixed_port: u16,
    socks_port: Option<u16>,
    controller_addr: String,
    last_error: Option<String>,
    config_generation: u64,
    profile_revision: u64,
    external_resources_revision: u64,
    syncing_resource_ids: BTreeSet<String>,
    in_memory_resource_meta: Resources,
    resolved_scripts: BTreeMap<String, String>,
    mitm_enabled: bool,
    mitm_override: Option<bool>,
    mitm_ca: MitmCaInfo,
    mitm_preview: Option<crate::compiler::MitmCompileBridge>,
}

impl StateData {
    fn apply_resolved(&mut self, resolved: ResolvedResources) {
        self.selected_policies = selections_for_config(&resolved.config, &self.preferred_policies);
        self.parsed_conf = resolved.config;
        self.remote_ruleset_paths = resolved.remote_ruleset_paths;
        self.cached_rulesets = Arc::new(resolved.cached_rulesets);
        self.resolved_scripts = resolved.resolved_scripts;
    }

    fn external_snapshot(&self) -> ExternalResourcesSnapshot {
        remote_cache::snapshot(
            &self.in_memory_resource_meta,
            self.external_resources_revision,
            &self.syncing_resource_ids,
        )
    }
}

#[derive(Default)]
struct EngineSupervisor {
    engine_active: bool,
    active_outbound_tags: Vec<String>,
    ws_tasks: Vec<JoinHandle<()>>,
    demo_task: Option<JoinHandle<()>>,
    tun_fd: Option<i32>,
    mixed_port: Option<u16>,
    outbound_mode: OutboundMode,
    mitm: Option<ActiveMitm>,
    controller_addr: Option<String>,
    trace: Option<Arc<EngineTraceContext>>,
    config_json: Option<String>,
    linux_spec: Option<LinuxDataPlaneSpec>,
}

struct EngineActivation {
    trace: Arc<EngineTraceContext>,
    mitm: Option<ActiveMitm>,
}

impl EngineSupervisor {
    fn clear_engine(&mut self) -> Vec<JoinHandle<()>> {
        self.engine_active = false;
        self.active_outbound_tags.clear();
        self.tun_fd = None;
        self.mixed_port = None;
        self.controller_addr = None;
        self.trace = None;
        self.config_json = None;
        self.linux_spec = None;
        std::mem::take(&mut self.ws_tasks)
    }
}

#[derive(Clone, Default)]
pub struct SurgeRuntimeOptions {
    /// Overrides the default loopback controller address. Port zero selects a free port.
    pub controller_addr: Option<String>,
    /// An omitted secret is generated for libbox and empty for the desktop process driver.
    pub controller_secret: Option<String>,
}

#[derive(Clone, Copy, Default)]
struct SchedulerSignal {
    config_generation: u64,
    updater_epoch: u64,
    background_running: bool,
    shutdown: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct DelayTestKey {
    group: String,
    engine_epoch: u64,
    generation: u64,
    revision: u64,
}

struct DelayTestReservation<'a> {
    key: DelayTestKey,
    active: &'a parking_lot::Mutex<HashSet<DelayTestKey>>,
}

impl Drop for DelayTestReservation<'_> {
    fn drop(&mut self) {
        self.active.lock().remove(&self.key);
    }
}

pub struct SurgeRuntime {
    data_dir: PathBuf,
    profiles_dir: PathBuf,
    persist_runtime_prefs: bool,
    platform: Arc<dyn PlatformNetworkHooks>,
    driver: Arc<dyn KernelDriver>,
    controller_secret: String,
    state: Arc<RwLock<StateData>>,
    // When nested, acquire sync_lock, engine_op_lock, supervisor, then state.
    sync_lock: Arc<Mutex<()>>,
    engine_op_lock: Mutex<()>,
    supervisor: Mutex<EngineSupervisor>,
    telemetry: Arc<TelemetryStore>,
    http_capture_enabled: AtomicBool,
    engine_epoch: watch::Sender<u64>,
    delay_tests: parking_lot::Mutex<HashSet<DelayTestKey>>,
    scheduler: watch::Sender<SchedulerSignal>,
    events: broadcast::Sender<RuntimeEvent>,
    ca: Arc<CaManager>,
    ca_op_lock: Arc<parking_lot::Mutex<()>>,
    persistent_store: Arc<PersistentStore>,
    script_logs: Arc<ScriptLogStore>,
    extra_blocked_ports: Arc<RwLock<Vec<u16>>>,
    extra_blocked_ips: Arc<RwLock<Vec<IpAddr>>>,
    mandatory_mitm_exclusions: RwLock<Vec<String>>,
    active_mitm_control: RwLock<Option<ActiveMitmControl>>,
}

impl SurgeRuntime {
    pub fn new(data_dir: PathBuf, default_conf_text: &str) -> Result<Arc<Self>> {
        Self::with_options(data_dir, default_conf_text, SurgeRuntimeOptions::default())
    }

    pub fn with_options(
        data_dir: PathBuf,
        default_conf_text: &str,
        options: SurgeRuntimeOptions,
    ) -> Result<Arc<Self>> {
        let data_dir = std::path::absolute(data_dir)?;
        let platform = default_platform_hooks();
        let driver = Arc::new(ProcessKernelDriver::new(data_dir.clone(), platform.clone()));
        Self::with_platform_and_driver(data_dir, default_conf_text, options, platform, driver)
    }

    pub fn with_platform_and_driver(
        data_dir: PathBuf,
        default_conf_text: &str,
        options: SurgeRuntimeOptions,
        platform: Arc<dyn PlatformNetworkHooks>,
        driver: Arc<dyn KernelDriver>,
    ) -> Result<Arc<Self>> {
        let persist_runtime_prefs = matches!(
            driver.compile_target(),
            CompileTarget::Desktop | CompileTarget::LinuxServer
        );
        Self::initialize(
            data_dir,
            default_conf_text,
            options,
            platform,
            driver,
            false,
            None,
            persist_runtime_prefs,
        )
    }

    /// Sets the initial mode before the host attaches bridges or starts background tasks.
    pub fn with_initial_settings(
        data_dir: PathBuf,
        default_conf_text: &str,
        options: SurgeRuntimeOptions,
        platform: Arc<dyn PlatformNetworkHooks>,
        driver: Arc<dyn KernelDriver>,
        tun_enabled: bool,
        mitm_enabled: Option<bool>,
    ) -> Result<Arc<Self>> {
        Self::initialize(
            data_dir,
            default_conf_text,
            options,
            platform,
            driver,
            tun_enabled,
            mitm_enabled,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initialize(
        data_dir: PathBuf,
        default_conf_text: &str,
        options: SurgeRuntimeOptions,
        platform: Arc<dyn PlatformNetworkHooks>,
        driver: Arc<dyn KernelDriver>,
        tun_enabled: bool,
        mitm_enabled: Option<bool>,
        persist_runtime_prefs: bool,
    ) -> Result<Arc<Self>> {
        driver.compile_target().validate()?;
        let controller_addr = controller_address(options.controller_addr)?;
        let controller_secret = match options.controller_secret {
            Some(secret) => secret,
            None => random_controller_secret()?,
        };
        clash_authorization(&controller_secret)?;
        let data_dir = std::path::absolute(data_dir)?;
        let profiles_dir = data_dir.join("profiles");
        profiles::ensure_directory(&profiles_dir)?;
        let prefs = if persist_runtime_prefs {
            RuntimePrefs::load(&data_dir)
        } else {
            RuntimePrefs::default()
        };
        let (active_profile_name, raw_conf) = profiles::initial_profile(
            &profiles_dir,
            &prefs.active_profile_name,
            default_conf_text,
            persist_runtime_prefs,
        )?;
        let manifest = ModuleManifest::load(&data_dir).unwrap_or_else(|error| {
            tracing::warn!(%error, "Could not read the module manifest");
            ModuleManifest::default()
        });
        let modules = manifest.for_profile(&active_profile_name);
        let (base_conf, module_warnings) =
            modules.compose(parse_surge_conf_raw(&raw_conf), &data_dir);
        let resources = remote_cache::load_resources(&base_conf, &data_dir);
        let ResolvedResources {
            config: parsed_conf,
            remote_ruleset_paths,
            cached_rulesets,
            resolved_scripts,
        } = ResolvedResources::from_resources(&base_conf, &resources, &data_dir);
        let mixed_port = parse_listen_port(&parsed_conf.general.http_listen, 6152);
        let socks_port = Some(parse_listen_port(&parsed_conf.general.socks5_listen, 6153));

        let preferred_policies = load_selected_policies(&data_dir);
        let selected_policies = selections_for_config(&parsed_conf, &preferred_policies);
        let file_protection = platform.clone();
        let ca = Arc::new(
            CaManager::new(&data_dir).with_private_file_protection(move |path| {
                file_protection.restrict_private_key_file(path)
            }),
        );
        let mitm_ca = MitmCaInfo::new(
            ca.info(),
            crate::platform::CaTrustStatus::Missing,
            platform.as_ref(),
        );
        let mitm_override = mitm::load_mitm_override(&data_dir);
        let mitm_enabled = mitm_override
            .or(mitm_enabled)
            .unwrap_or(base_conf.mitm.enable);
        let store_protection = platform.clone();
        let persistent_store = Arc::new(PersistentStore::open_with_file_restriction(
            &data_dir,
            move |path| {
                store_protection
                    .restrict_private_key_file(path)
                    .map_err(std::io::Error::other)
            },
        )?);

        let mut last_error = persistent_store.recovery_warning().map(str::to_owned);
        if driver.is_stopped_at_initialization() {
            if let Err(error) = SystemProxyGuard::restore(&data_dir, platform.as_ref()) {
                let reason = format!("恢复系统代理失败: {error:#}");
                let redacted = if controller_secret.is_empty() {
                    reason.clone()
                } else {
                    reason.replace(&controller_secret, "<redacted>")
                };
                tracing::error!(
                    log_type = "exception",
                    error = %redacted,
                    "Failed to restore system proxy during initialization"
                );
                append_runtime_error(&mut last_error, redacted);
            }
        }

        let applied_modules = modules.records(&data_dir);
        let enabled_modules = modules.inline_modules(&data_dir);
        Ok(Arc::new(Self {
            data_dir,
            profiles_dir,
            persist_runtime_prefs,
            platform,
            driver,
            controller_secret,
            state: Arc::new(RwLock::new(StateData {
                active_profile_name,
                raw_conf,
                base_conf,
                parsed_conf,
                applied_modules,
                enabled_modules,
                module_warnings,
                remote_ruleset_paths,
                cached_rulesets: Arc::new(cached_rulesets),
                outbound_mode: prefs.outbound_mode,
                tun_enabled,
                demo_mode: false,
                preferred_policies,
                selected_policies,
                mixed_port,
                socks_port,
                controller_addr,
                last_error,
                config_generation: 0,
                profile_revision: 1,
                external_resources_revision: 0,
                syncing_resource_ids: BTreeSet::new(),
                in_memory_resource_meta: resources,
                resolved_scripts,
                mitm_enabled,
                mitm_override,
                mitm_ca,
                mitm_preview: None,
            })),
            sync_lock: Arc::new(Mutex::new(())),
            engine_op_lock: Mutex::new(()),
            supervisor: Mutex::new(EngineSupervisor::default()),
            telemetry: TelemetryStore::new(),
            http_capture_enabled: AtomicBool::new(false),
            engine_epoch: watch::Sender::new(0),
            delay_tests: parking_lot::Mutex::new(HashSet::new()),
            scheduler: watch::Sender::new(SchedulerSignal::default()),
            events: broadcast::channel(32).0,
            ca,
            ca_op_lock: Arc::new(parking_lot::Mutex::new(())),
            persistent_store,
            script_logs: Arc::new(ScriptLogStore::default()),
            extra_blocked_ports: Arc::new(RwLock::new(Vec::new())),
            extra_blocked_ips: Arc::new(RwLock::new(Vec::new())),
            mandatory_mitm_exclusions: RwLock::new(Vec::new()),
            active_mitm_control: RwLock::new(None),
        }))
    }

    pub(crate) fn remote_fetch_guard(&self) -> remote_cache::RemoteFetchGuard {
        remote_cache::RemoteFetchGuard::new(
            Arc::clone(&self.extra_blocked_ips),
            Arc::clone(&self.extra_blocked_ports),
        )
    }

    pub(crate) fn effective_mitm_exclusions(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        out.insert("-localhost:0".to_owned());
        out.insert("-*.localhost:0".to_owned());
        out.insert("-127.0.0.1:0".to_owned());
        out.insert("-[::1]:0".to_owned());
        out.insert("-0.0.0.0:0".to_owned());
        out.insert("-[::]:0".to_owned());
        for ip in self.extra_blocked_ips.read().iter() {
            let canon = ip.to_canonical();
            if !canon.is_unspecified() {
                match canon {
                    IpAddr::V4(v4) => {
                        out.insert(format!("-{v4}:0"));
                    }
                    IpAddr::V6(v6) => {
                        out.insert(format!("-[{v6}]:0"));
                    }
                }
            }
        }
        for raw in self.mandatory_mitm_exclusions.read().iter() {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let body = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
            if body.is_empty() || body == "*" {
                continue;
            }
            if body.contains(':') && !body.starts_with('[') && body.parse::<IpAddr>().is_ok() {
                out.insert(format!("-[{body}]:0"));
            } else if body.ends_with(":0") {
                out.insert(format!("-{body}"));
            } else {
                out.insert(format!("-{body}:0"));
            }
        }
        out.into_iter().collect()
    }

    pub(crate) fn apply_mandatory_mitm_exclusions(&self, config: &SurgeConfig) -> SurgeConfig {
        let mut effective = config.clone();
        for entry in self.effective_mitm_exclusions() {
            if !effective.mitm.hostnames.contains(&entry) {
                effective.mitm.hostnames.push(entry);
            }
        }
        effective
    }

    fn refresh_running_mitm_guards(&self) {
        let Some(control) = self.active_mitm_control.read().clone() else {
            return;
        };
        let extra_ports = self.extra_blocked_ports.read().clone();
        let extra_ips = self.extra_blocked_ips.read().clone();
        control
            .handle
            .set_extra_blocked_endpoints(extra_ports.clone(), extra_ips.clone());
        let mut merged_ports = control.base_blocked_ports.clone();
        for port in extra_ports {
            if !merged_ports.contains(&port) {
                merged_ports.push(port);
            }
        }
        control.executor.set_blocked_ports(merged_ports);
        control.executor.set_blocked_ips(extra_ips);
        if control.enforce_mandatory_exclusions {
            let effective = self.apply_mandatory_mitm_exclusions(&control.base_config);
            if let Ok(plan) = surge_mitm::CompiledMitmPlan::new(&effective) {
                control.handle.update_plan(Arc::new(plan));
            }
        }
    }

    /// Dynamically configure additional internal/management ports and host LAN IPs blocked
    /// from MITM loopback forwarding, remote resource fetches, and QuickJS `$httpClient`.
    /// Immediately hot-updates any running MITM bridge and script executor.
    pub fn set_extra_blocked_endpoints(&self, ports: Vec<u16>, ips: Vec<IpAddr>) {
        *self.extra_blocked_ports.write() = ports;
        *self.extra_blocked_ips.write() = ips.into_iter().map(|ip| ip.to_canonical()).collect();
        self.refresh_running_mitm_guards();
    }

    /// Dynamically configure mandatory, port-independent MITM management-plane exclusions
    /// and hot-update any running MITM plan.
    pub fn set_mandatory_mitm_exclusions(&self, exclusions: Vec<String>) {
        *self.mandatory_mitm_exclusions.write() = exclusions;
        self.refresh_running_mitm_guards();
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn profile_revision(&self) -> u64 {
        self.state.read().profile_revision
    }

    pub fn active_profile_name(&self) -> String {
        self.state.read().active_profile_name.clone()
    }

    pub fn export_profile_redacted(&self, profile_name: &str) -> Result<String> {
        validate_profile_name(profile_name)?;
        anyhow::ensure!(has_conf_suffix(profile_name), "配置文件必须以 .conf 结尾");
        let name = profiles::profile_name_on_disk(&self.profiles_dir, profile_name)?;
        let path = self.profiles_dir.join(&name);
        anyhow::ensure!(profile_file_exists(&path)?, "配置文件不存在");
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("读取配置文件 {} 失败", path.display()))?;
        Ok(redact_mitm_ca_values(&raw))
    }

    pub async fn set_http_capture_enabled(&self, enabled: bool) -> RuntimeStatus {
        {
            let _op = self.engine_op_lock.lock().await;
            self.http_capture_enabled.store(enabled, Ordering::Relaxed);
            if let Some(active) = &self.supervisor.lock().await.mitm {
                active.handle.set_capture_enabled(enabled);
            }
        }
        self.status().await
    }

    pub fn get_request_body(&self, request_id: &str, phase: &str) -> Option<CapturedBodyPayload> {
        self.telemetry.get_request_body(request_id, phase)
    }

    pub fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn request_http_inspection(
        &self,
        request_id: &str,
    ) -> Option<surge_mitm::HttpInspectionInfo> {
        self.telemetry.request_http_inspection(request_id)
    }

    pub fn policy_groups(&self) -> Vec<(surge_conf::ProxyGroup, Option<String>)> {
        let state = self.state.read();
        state
            .parsed_conf
            .proxy_groups
            .iter()
            .map(|group| {
                (
                    group.clone(),
                    state.selected_policies.get(&group.name).cloned(),
                )
            })
            .collect()
    }

    pub fn proxy_nodes(&self) -> Vec<surge_conf::ProxyNode> {
        self.state.read().parsed_conf.proxies.clone()
    }

    /// Scrubs free-text diagnostics that can contain a fragment of a foreign kernel's config.
    pub fn redact_controller_secret(&self, message: String) -> String {
        if self.controller_secret.is_empty() {
            return message;
        }
        message.replace(&self.controller_secret, "<redacted>")
    }

    pub fn clear_requests(&self) {
        self.telemetry.clear_requests();
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events.subscribe()
    }

    pub fn external_resources_status(&self) -> ExternalResourcesSnapshot {
        self.state.read().external_snapshot()
    }

    pub fn start_background_updater(self: &Arc<Self>) {
        let mut epoch = 0;
        if !self.scheduler.send_if_modified(|signal| {
            if signal.background_running {
                return false;
            }
            signal.background_running = true;
            signal.shutdown = false;
            epoch = signal.updater_epoch;
            true
        }) {
            return;
        }
        let runtime = Arc::downgrade(self);
        let mut receiver = self.scheduler.subscribe();
        tokio::spawn(async move {
            loop {
                let signal = *receiver.borrow_and_update();
                if signal.shutdown || signal.updater_epoch != epoch {
                    break;
                }
                let Some(runtime) = runtime.upgrade() else {
                    break;
                };
                let now = Utc::now();
                let next = {
                    let state = runtime.state.read();
                    if state.config_generation == signal.config_generation {
                        state
                            .in_memory_resource_meta
                            .values()
                            .map(|resource| {
                                if resource.is_due(now) {
                                    now
                                } else {
                                    resource.next_check_at().unwrap_or(now)
                                }
                            })
                            .min()
                    } else {
                        None
                    }
                };
                if next.is_some_and(|next| next <= now) {
                    let weak = Arc::downgrade(&runtime);
                    drop(runtime);
                    Self::refresh_resources(
                        weak,
                        RefreshFilter::All,
                        false,
                        ExternalResourceRefreshTrigger::Background,
                        Some(signal.config_generation),
                    )
                    .await;
                    continue;
                }
                drop(runtime);
                if let Some(next) = next {
                    let wait = (next - now)
                        .to_std()
                        .unwrap_or_default()
                        .min(Duration::from_secs(remote_cache::MAX_UPDATE_INTERVAL_SECS));
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = receiver.changed() => {}
                    }
                } else if receiver.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    pub fn shutdown_background_updater(&self) {
        self.scheduler.send_modify(|signal| {
            signal.shutdown = true;
            signal.background_running = false;
            signal.updater_epoch += 1;
        });
    }

    pub async fn refresh_external_resources(
        self: &Arc<Self>,
        filter: RefreshFilter,
        force: bool,
        trigger: ExternalResourceRefreshTrigger,
    ) -> ExternalResourceRefreshResult {
        Self::refresh_resources(Arc::downgrade(self), filter, force, trigger, None).await
    }

    async fn refresh_resources(
        owner: Weak<Self>,
        filter: RefreshFilter,
        force: bool,
        trigger: ExternalResourceRefreshTrigger,
        expected_generation: Option<u64>,
    ) -> ExternalResourceRefreshResult {
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        let mut receiver = runtime.scheduler.subscribe();
        let sync_lock = Arc::clone(&runtime.sync_lock);
        drop(runtime);
        let initial = *receiver.borrow_and_update();
        let sync = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => return cancelled_refresh(&owner, trigger),
            lock = sync_lock.lock_owned() => lock,
        };
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        let (generation, resources) = {
            let mut state = runtime.state.write();
            let generation = state.config_generation;
            if initial.config_generation != generation
                || expected_generation.is_some_and(|expected| expected != generation)
                || initial.shutdown
            {
                drop(state);
                return runtime.refresh_result(trigger, &[], false, None);
            }
            let now = Utc::now();
            let resources: Vec<_> = state
                .in_memory_resource_meta
                .values()
                .filter(|resource| {
                    resource.spec.matches(&filter)
                        && (force
                            || match trigger {
                                ExternalResourceRefreshTrigger::Background => resource.is_due(now),
                                ExternalResourceRefreshTrigger::Startup => {
                                    !resource.has_cache() || resource.is_due(now)
                                }
                                _ => true,
                            })
                })
                .cloned()
                .collect();
            if !resources.is_empty() {
                state.syncing_resource_ids = resources
                    .iter()
                    .map(|resource| resource.spec.id.clone())
                    .collect();
                state.external_resources_revision += 1;
            }
            (generation, resources)
        };
        if resources.is_empty() {
            return runtime.refresh_result(trigger, &[], false, None);
        }
        let data_dir = runtime.data_dir.clone();
        let fetch_guard = runtime.remote_fetch_guard();
        let progress = RefreshProgress {
            runtime: owner.clone(),
            generation,
        };
        runtime.emit_external_update(None);
        drop(runtime);

        let staged: Vec<_> = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => {
                drop(progress);
                return cancelled_refresh(&owner, trigger);
            }
            staged = futures_util::stream::iter(resources)
                .map(|resource| {
                    let guard = fetch_guard.clone();
                    let data_dir = data_dir.clone();
                    let owner = owner.clone();
                    async move {
                        remote_cache::fetch_with_guard(
                            &data_dir,
                            resource,
                            force,
                            async {
                                let runtime = owner.upgrade()?;
                                runtime.remote_fetch_proxy().await
                            },
                            &guard,
                        )
                        .await
                    }
                })
                .buffer_unordered(8)
                .collect() => staged,
        };

        // After staging, finish the transaction even if the caller stops awaiting its result.
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        match tokio::spawn(async move {
            let _sync = sync;
            runtime
                .commit_resources(staged, receiver, initial, trigger, progress)
                .await
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                let mut result = cancelled_refresh(&owner, trigger);
                result.reload_error = Some(CacheError::CacheWrite.message().to_string());
                result
            }
        }
    }

    async fn commit_resources(
        &self,
        mut staged: Vec<StagedResource>,
        mut receiver: watch::Receiver<SchedulerSignal>,
        initial: SchedulerSignal,
        trigger: ExternalResourceRefreshTrigger,
        progress: RefreshProgress,
    ) -> ExternalResourceRefreshResult {
        let _op = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => {
                drop(progress);
                return self.refresh_result(trigger, &[], false, None);
            }
            lock = self.engine_op_lock.lock() => lock,
        };
        if self.state.read().config_generation != initial.config_generation {
            drop(progress);
            return self.refresh_result(trigger, &[], false, None);
        }
        let mut reload_error = None;
        let mut changed = staged.iter().any(|update| update.content_changed);
        let mut candidate = None;
        let mut replacement = None;
        if staged.iter().any(StagedResource::needs_resolution) {
            let running = self.engine_is_running().await;
            let tun_fd = self.supervisor.lock().await.tun_fd;
            let (resolved, opts, activation, enabled, raw_conf, enabled_modules, merged_resources) = {
                let state = self.state.read();
                let mut resources = state.in_memory_resource_meta.clone();
                for update in &staged {
                    resources.insert(update.next.spec.id.clone(), update.next.clone());
                }
                let resolved =
                    ResolvedResources::from_resources(&state.base_conf, &resources, &self.data_dir);
                let mut opts = self.build_compile_opts(&state, tun_fd);
                opts.selected_policies =
                    selections_for_config(&resolved.config, &state.preferred_policies);
                opts.remote_rule_sets = resolved.remote_ruleset_paths.clone();
                let activation = EngineTraceContext {
                    config: resolved.config.clone(),
                    rulesets: Arc::new(resolved.cached_rulesets.clone()),
                    selections: opts.selected_policies.clone(),
                    mode: opts.outbound_mode,
                    revision: state.profile_revision + 1,
                    generation: state.config_generation,
                };
                (
                    resolved,
                    opts,
                    Arc::new(activation),
                    state.mitm_enabled,
                    state.raw_conf.clone(),
                    state.enabled_modules.clone(),
                    resources,
                )
            };
            let requires_restart = staged.iter().any(|update| {
                update.content_changed
                    && update.next.spec.kind != remote_cache::ExternalResourceKind::Script
            });
            if running && requires_restart {
                let check = async {
                    let mut opts = opts;
                    let mitm = self
                        .prepare_mitm(
                            enabled,
                            &activation,
                            resolved.resolved_scripts.clone(),
                            &opts,
                        )
                        .await?;
                    opts.mitm = mitm.as_ref().map(|active| active.bridge.clone());
                    let linux_spec = self.build_linux_data_plane_spec(
                        &raw_conf,
                        &enabled_modules,
                        &merged_resources,
                        &resolved.config,
                        &opts,
                        activation.revision,
                        initial.config_generation,
                    );
                    let plan = compile_for_runtime(&resolved.config, &opts);
                    let config_json = serde_json::to_string_pretty(&plan.config_json)?;
                    if let Err(error) = self
                        .driver
                        .check_config(
                            &config_json,
                            initial.config_generation,
                            activation.revision,
                            linux_spec.as_ref(),
                        )
                        .await
                    {
                        if let Some(mitm) = mitm {
                            mitm.handle.shutdown().await;
                        }
                        return Err(error);
                    }
                    Ok::<_, anyhow::Error>((
                        plan,
                        config_json,
                        tun_fd,
                        linux_spec,
                        EngineActivation {
                            trace: activation,
                            mitm,
                        },
                    ))
                };
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(&mut receiver, initial) => {
                        drop(progress);
                        return self.refresh_result(trigger, &[], false, None);
                    }
                    result = check => match result {
                        Ok(validated) => replacement = Some(validated),
                        Err(error) => {
                            let reason = self.redact_controller_secret(format!("{error:#}"));
                            tracing::warn!(
                                log_type = "runtime",
                                error = %reason,
                                "External resource candidate config check failed"
                            );
                            self.state.write().last_error = Some(reason);
                            reload_error = Some(CacheError::CheckFailed.message().to_string());
                            for update in staged.iter_mut().filter(|update| update.content_changed) {
                                update.reject(CacheError::CheckFailed);
                            }
                            changed = false;
                        }
                    }
                }
            }
            if reload_error.is_none() {
                candidate = Some(resolved);
            }
        }
        if cancelled(*receiver.borrow(), initial) {
            drop(progress);
            return self.refresh_result(trigger, &[], false, None);
        }
        if let Err(failed) = staged
            .iter()
            .enumerate()
            .try_for_each(|(index, update)| update.persist(&self.data_dir).map_err(|_| index))
        {
            for update in &mut staged[..failed] {
                if update.rollback(&self.data_dir).is_err() {
                    // The sidecar might still reference this payload.
                    update.keep_file();
                }
            }
            for update in &mut staged {
                update.reject(CacheError::CacheWrite);
                let _ = update.persist(&self.data_dir);
            }
            candidate = None;
            replacement = None;
            changed = false;
            reload_error = Some(CacheError::CacheWrite.message().to_string());
        }
        let mut reloaded_controller = None;
        if let Some((plan, config_json, tun_fd, linux_spec, activation)) = replacement {
            if self.engine_is_running().await {
                match self
                    .run_checked(&plan, &config_json, tun_fd, linux_spec, Some(activation))
                    .await
                {
                    Ok(()) => reloaded_controller = Some(plan.controller_addr),
                    Err(_) => {
                        reload_error = Some(CacheError::ReloadFailed.message().to_string());
                        for update in staged.iter_mut().filter(|update| update.needs_resolution()) {
                            let _ = update.rollback(&self.data_dir);
                            update.reject(CacheError::ReloadFailed);
                            let _ = update.persist(&self.data_dir);
                        }
                        candidate = None;
                        changed = false;
                    }
                }
            }
        }
        for update in &mut staged {
            update.keep_file();
        }
        if let Some(resolved) = &candidate {
            if reloaded_controller.is_none() {
                if let Some(active) = &self.supervisor.lock().await.mitm {
                    active
                        .executor
                        .update_sources(resolved.resolved_scripts.clone());
                }
            }
        }
        {
            let mut state = self.state.write();
            for update in &staged {
                state
                    .in_memory_resource_meta
                    .insert(update.next.spec.id.clone(), update.next.clone());
            }
            if let Some(resolved) = candidate {
                state.apply_resolved(resolved);
            }
            if changed {
                state.profile_revision += 1;
            }
            state.syncing_resource_ids.clear();
            state.external_resources_revision += 1;
        }
        drop(progress);
        if let Some(controller) = &reloaded_controller {
            self.subscribe_to_engine(controller).await;
        }
        if changed {
            self.emit_profile_revision("external-resources");
        }
        let result = self.refresh_result(
            trigger,
            &staged,
            reloaded_controller.is_some(),
            reload_error,
        );
        self.emit_external_update(Some(result.clone()));
        if changed && result.reload_error.is_none() {
            for update in &staged {
                if update.content_changed {
                    update.next.gc(&self.data_dir);
                }
            }
        }
        self.scheduler.send_modify(|_| {});
        result
    }

    fn refresh_result(
        &self,
        trigger: ExternalResourceRefreshTrigger,
        updates: &[StagedResource],
        reloaded: bool,
        reload_error: Option<String>,
    ) -> ExternalResourceRefreshResult {
        let state = self.state.read();
        let mut result = ExternalResourceRefreshResult {
            trigger,
            profile_revision: state.profile_revision,
            checked_count: updates.len(),
            updated_count: 0,
            not_modified_count: 0,
            fallback_count: 0,
            error_count: 0,
            reloaded,
            reload_error,
            snapshot: state.external_snapshot(),
        };
        for update in updates {
            match update.status() {
                ExternalResourceSyncStatus::Updated => result.updated_count += 1,
                ExternalResourceSyncStatus::NotModified => result.not_modified_count += 1,
                ExternalResourceSyncStatus::StaleFallback => result.fallback_count += 1,
                ExternalResourceSyncStatus::Error => result.error_count += 1,
                _ => {}
            }
        }
        result
    }

    fn emit_profile_revision(&self, reason: &str) {
        self.cancel_delay_tests();
        self.telemetry.clear_node_delays();
        let state = self.state.read();
        let _ = self.events.send(RuntimeEvent::ProfileRevisionChanged {
            profile_revision: state.profile_revision,
            active_profile_name: state.active_profile_name.clone(),
            reason: reason.to_string(),
        });
    }

    fn emit_external_update(&self, result: Option<ExternalResourceRefreshResult>) {
        let snapshot = result.as_ref().map_or_else(
            || self.external_resources_status(),
            |result| result.snapshot.clone(),
        );
        let _ = self
            .events
            .send(RuntimeEvent::ExternalResourcesUpdated { snapshot, result });
    }

    pub async fn status(&self) -> RuntimeStatus {
        let kernel = self.driver.probe_status().await;
        let _op = self.engine_op_lock.lock().await;
        let driver_state = self.driver.running_state().await;
        let active = self.supervisor.lock().await.engine_active;
        if active && !driver_state.running {
            let reason = driver_state
                .last_exit_error
                .unwrap_or_else(|| "sing-box 内核已退出".into());
            self.clean_up_stopped_engine(true, Some(reason)).await;
        } else if !driver_state.running {
            self.restore_system_proxy();
        }
        let running = active && driver_state.running;
        let sys_proxy = self.platform.get_system_proxy().unwrap_or_default();
        let platform = self.platform.clone();
        let is_elevated = tokio::task::spawn_blocking(move || platform.is_elevated())
            .await
            .unwrap_or(false);
        let platform_name = self.platform.platform_name().to_string();

        let guard = self.state.read();
        RuntimeStatus {
            engine_running: running,
            demo_mode: guard.demo_mode,
            http_capture_enabled: self.http_capture_enabled.load(Ordering::Relaxed),
            outbound_mode: guard.outbound_mode,
            system_proxy: sys_proxy,
            tun_enabled: guard.tun_enabled,
            is_elevated,
            platform: platform_name,
            active_profile_name: guard.active_profile_name.clone(),
            mixed_listen: format!("127.0.0.1:{}", guard.mixed_port),
            controller_addr: guard.controller_addr.clone(),
            kernel,
            last_error: guard.last_error.clone(),
            selected_policies: guard.selected_policies.clone(),
            profile_revision: guard.profile_revision,
            external_resources_revision: guard.external_resources_revision,
            mitm: guard.mitm_status(),
        }
    }

    pub async fn clear_last_error(&self) -> RuntimeStatus {
        self.state.write().last_error = None;
        self.status().await
    }

    pub fn record_last_error(&self, reason: String) {
        let redacted = self.redact_controller_secret(reason);
        tracing::error!(log_type = "exception", error = %redacted, "Runtime error recorded");
        append_runtime_error(&mut self.state.write().last_error, redacted);
    }

    pub fn list_profiles(&self) -> Vec<String> {
        profiles::list_profiles(&self.profiles_dir)
    }

    pub fn current_profile_summary(&self) -> ProfileSummary {
        let guard = self.state.read();
        let mut opts = self.build_compile_opts(&guard, None);
        opts.redact_controller_secret_for_preview = !self.controller_secret.is_empty();
        opts.mitm = guard.mitm_preview.clone();
        let mut plan = compile_for_runtime(&guard.parsed_conf, &opts);
        redact_compiled_private_keys(&mut plan.config_json);
        let pretty_json = serde_json::to_string_pretty(&plan.config_json).unwrap_or_default();

        let mut compiler_warnings = guard.module_warnings.clone();
        compiler_warnings.extend(plan.warnings);
        let mut parsed = guard.parsed_conf.clone();
        for node in &mut parsed.proxies {
            node.params
                .retain(|key, _| !ProxyNode::is_sensitive_param(key));
        }
        ProfileSummary {
            name: guard.active_profile_name.clone(),
            raw_content: redact_mitm_ca_values(&guard.raw_conf),
            parsed,
            compiled_singbox_json: pretty_json,
            compiler_warnings,
            profile_revision: guard.profile_revision,
        }
    }

    /// Atomically returns the redacted `ProfileSummary` alongside a `LinuxValidationReport`
    /// evaluated against the unredacted in-memory `SurgeConfig` so valid credentialed nodes
    /// are never falsely flagged as skipped or invalid.
    pub fn current_linux_profile_summary_and_validation(
        &self,
        linux_opts: &crate::compiler::LinuxServerCompileOptions,
    ) -> (ProfileSummary, crate::compiler::LinuxValidationReport) {
        let guard = self.state.read();
        let mut opts = self.build_compile_opts(&guard, None);
        opts.redact_controller_secret_for_preview = !self.controller_secret.is_empty();
        opts.mitm = guard.mitm_preview.clone();
        let mut plan = compile_for_runtime(&guard.parsed_conf, &opts);
        redact_compiled_private_keys(&mut plan.config_json);
        let pretty_json = serde_json::to_string_pretty(&plan.config_json).unwrap_or_default();

        let mut val_opts = opts.clone();
        val_opts.target = CompileTarget::LinuxServer;
        val_opts.redact_controller_secret_for_preview = false;
        val_opts.mitm = None;
        if val_opts.controller_secret.trim().is_empty() {
            val_opts.controller_secret = "preview-placeholder".to_owned();
        }
        let report = crate::compiler::validate_linux_server_profile(
            &guard.parsed_conf,
            &val_opts,
            linux_opts,
        );

        let mut compiler_warnings = guard.module_warnings.clone();
        compiler_warnings.extend(plan.warnings);
        let mut parsed = guard.parsed_conf.clone();
        for node in &mut parsed.proxies {
            node.params
                .retain(|key, _| !ProxyNode::is_sensitive_param(key));
        }
        let summary = ProfileSummary {
            name: guard.active_profile_name.clone(),
            raw_content: redact_mitm_ca_values(&guard.raw_conf),
            parsed,
            compiled_singbox_json: pretty_json,
            compiler_warnings,
            profile_revision: guard.profile_revision,
        };
        (summary, report)
    }

    pub async fn save_and_apply_profile(
        self: &Arc<Self>,
        profile_name: &str,
        raw_content: &str,
    ) -> Result<ProfileSummary> {
        let _op = self.engine_op_lock.lock().await;
        self.save_and_apply_profile_locked(profile_name, raw_content)
            .await
    }

    async fn save_and_apply_profile_locked(
        &self,
        profile_name: &str,
        raw_content: &str,
    ) -> Result<ProfileSummary> {
        let raw_content = restore_mitm_ca_values(raw_content, &self.state.read().raw_conf)
            .context("无法恢复配置中的 MITM CA 占位符，请重新加载配置后保存")?;
        self.save_profile_locked(profile_name, raw_content).await
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_name: &str) -> Result<ProfileSummary> {
        validate_profile_name(profile_name)?;
        anyhow::ensure!(has_conf_suffix(profile_name), "配置文件必须以 .conf 结尾");
        let _op = self.engine_op_lock.lock().await;
        let name = profiles::profile_name_on_disk(&self.profiles_dir, profile_name)?;
        let path = self.profiles_dir.join(&name);
        anyhow::ensure!(profile_file_exists(&path)?, "配置文件不存在");
        let content = fs::read_to_string(&path)
            .with_context(|| format!("读取配置文件 {} 失败", path.display()))?;
        self.apply_profile(name, content, "profile-switched").await
    }

    pub async fn apply_sgmodule_to_active(
        self: &Arc<Self>,
        module_text: &str,
        args: BTreeMap<String, String>,
    ) -> Result<ProfileSummary> {
        let _op = self.engine_op_lock.lock().await;
        self.install_module_locked(module_text, args).await
    }

    async fn apply_base_change(
        &self,
        base: SurgeConfig,
        profile: (String, String),
        applied_modules: Vec<AppliedModuleRecord>,
        enabled_modules: Vec<InlineModule>,
        module_warnings: Vec<String>,
        reason: &str,
    ) -> Result<ProfileSummary> {
        let generation = self.state.read().config_generation + 1;
        self.cancel_delay_tests();
        self.scheduler
            .send_modify(|signal| signal.config_generation = generation);
        let resources = remote_cache::load_resources(&base, &self.data_dir);
        let resolved = ResolvedResources::from_resources(&base, &resources, &self.data_dir);
        let previous = self.state.read().clone();
        {
            let mut state = self.state.write();
            (state.active_profile_name, state.raw_conf) = profile;
            state.applied_modules = applied_modules;
            state.enabled_modules = enabled_modules;
            state.module_warnings = module_warnings;
            state.mixed_port = parse_listen_port(&base.general.http_listen, 6152);
            state.socks_port = Some(parse_listen_port(&base.general.socks5_listen, 6153));
            state.base_conf = base;
            state.mitm_enabled = state.mitm_override.unwrap_or(state.base_conf.mitm.enable);
            state.apply_resolved(resolved);
            state.in_memory_resource_meta = resources;
            state.last_error = None;
            state.config_generation = generation;
            state.profile_revision += 1;
            state.external_resources_revision += 1;
            state.syncing_resource_ids.clear();
        }
        let running = self.engine_is_running().await;
        if running {
            if let Err(error) = self.load_engine_locked().await {
                let mut state = self.state.write();
                let restored = StateData {
                    config_generation: generation,
                    syncing_resource_ids: BTreeSet::new(),
                    mitm_preview: state.mitm_preview.clone(),
                    mitm_ca: state.mitm_ca.clone(),
                    last_error: state.last_error.clone(),
                    ..previous
                };
                *state = restored;
                self.scheduler.send_modify(|_| {});
                return Err(error);
            }
            let (port, bypass) = {
                let state = self.state.read();
                (
                    state.mixed_port,
                    state.parsed_conf.general.skip_proxy.clone(),
                )
            };
            if port != previous.mixed_port || bypass != previous.parsed_conf.general.skip_proxy {
                if let Err(error) = SystemProxyGuard::enable(
                    &self.data_dir,
                    self.platform.as_ref(),
                    &format!("127.0.0.1:{port}"),
                    &bypass,
                    true,
                ) {
                    *self.state.write() = StateData {
                        config_generation: generation,
                        syncing_resource_ids: BTreeSet::new(),
                        ..previous
                    };
                    self.scheduler.send_modify(|_| {});
                    if let Err(rollback) = self.load_engine_locked().await {
                        let _ = self.stop_engine_internal(true).await;
                        let reason = self.redact_controller_secret(format!(
                            "同步系统代理失败: {error:#}；恢复上一份内核配置失败: {rollback:#}"
                        ));
                        tracing::error!(
                            log_type = "exception",
                            error = %reason,
                            "Failed to sync system proxy and roll back kernel config"
                        );
                        self.state.write().last_error = Some(reason.clone());
                        anyhow::bail!(reason);
                    }
                    let reason = self.redact_controller_secret(format!("同步系统代理失败: {error:#}"));
                    tracing::error!(
                        log_type = "exception",
                        error = %reason,
                        "Failed to sync system proxy after profile change"
                    );
                    self.state.write().last_error = Some(reason.clone());
                    anyhow::bail!(reason);
                }
            }
        } else if self.state.read().mitm_enabled != previous.mitm_enabled {
            self.emit_mitm_status();
        }
        self.emit_profile_revision(reason);
        self.emit_external_update(None);
        // Wake the scheduler again after the new resource inventory is visible.
        self.scheduler.send_modify(|_| {});
        Ok(self.current_profile_summary())
    }

    pub fn test_rule(&self, input: RuleEvalInput) -> RuleTraceResult {
        let guard = self.state.read();
        evaluate_rules_with_rulesets(
            &guard.parsed_conf,
            &input,
            &guard.selected_policies,
            &guard.cached_rulesets,
        )
    }

    pub async fn install_kernel(&self) -> Result<KernelStatus> {
        let _op = self.engine_op_lock.lock().await;
        anyhow::ensure!(
            !self.driver.running_state().await.running,
            "请先停止引擎再更新内核"
        );
        anyhow::ensure!(
            self.driver.supports_kernel_install(),
            "The external kernel is managed by the host app"
        );
        let status = download_official_singbox(&self.data_dir).await?;
        self.state.write().last_error = None;
        Ok(status)
    }

    pub async fn set_demo_mode(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        self.set_demo_mode_internal(enabled).await;
        drop(op);
        Ok(self.status().await)
    }

    async fn set_demo_mode_internal(&self, enabled: bool) {
        let mut sup = self.supervisor.lock().await;
        if let Some(handle) = sup.demo_task.take() {
            handle.abort();
        }
        self.state.write().demo_mode = enabled;
        if enabled {
            let state = Arc::clone(&self.state);
            let telemetry = Arc::clone(&self.telemetry);
            sup.demo_task = Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(900));
                loop {
                    interval.tick().await;
                    let (cfg, selections, rulesets) = {
                        let state = state.read();
                        if !state.demo_mode {
                            break;
                        }
                        (
                            state.parsed_conf.clone(),
                            state.selected_policies.clone(),
                            Arc::clone(&state.cached_rulesets),
                        )
                    };
                    telemetry.tick_demo_traffic_with_rulesets(&cfg, &selections, &rulesets);
                }
            }));
        } else {
            self.telemetry.reset_on_stop();
        }
    }

    pub async fn start_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        let generation = {
            let _op = self.engine_op_lock.lock().await;
            self.driver.ensure_available()?;
            if !self.driver.running_state().await.running {
                self.restore_system_proxy();
            }
            self.set_demo_mode_internal(false).await;
            let needs_geoip = self.state.read().parsed_conf.rules.iter().any(|rule| {
                rule.kind == RuleKind::GeoIp && rule.pattern.eq_ignore_ascii_case("CN")
            }) && !geoip_cn_srs_path(&self.data_dir).is_file();
            if needs_geoip {
                ensure_geoip_cn_srs(&self.data_dir).await;
            }
            self.load_engine_locked().await?;
            self.state.read().config_generation
        };
        let runtime = Arc::downgrade(self);
        tokio::spawn(async move {
            Self::refresh_resources(
                runtime,
                RefreshFilter::All,
                false,
                ExternalResourceRefreshTrigger::Startup,
                Some(generation),
            )
            .await;
        });
        // Give sing-box time to bind the mixed and Clash API listeners.
        tokio::time::sleep(Duration::from_millis(250)).await;
        Ok(self.status().await)
    }

    pub async fn stop_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        self.stop_engine_internal(true).await?;
        drop(op);
        Ok(self.status().await)
    }

    pub async fn restart_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        self.start_engine().await
    }

    async fn engine_is_running(&self) -> bool {
        let active = self.supervisor.lock().await.engine_active;
        active && self.driver.running_state().await.running
    }

    async fn mixed_port_for_remote_fetch(&self) -> Option<u16> {
        if !self.engine_is_running().await {
            return None;
        }
        let supervisor = self.supervisor.lock().await;
        (supervisor.outbound_mode != OutboundMode::Direct)
            .then_some(supervisor.mixed_port)
            .flatten()
    }

    async fn remote_fetch_proxy(&self) -> Option<RemoteFetchProxy> {
        let port = self.mixed_port_for_remote_fetch().await?;
        Some(
            self.driver
                .internal_fetch_proxy()
                .unwrap_or_else(|| RemoteFetchProxy::unauthenticated(port)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_linux_data_plane_spec(
        &self,
        raw_conf: &str,
        enabled_modules: &[InlineModule],
        resources: &Resources,
        parsed_conf: &SurgeConfig,
        opts: &CompileOptions,
        profile_revision: u64,
        config_generation: u64,
    ) -> Option<LinuxDataPlaneSpec> {
        if self.driver.compile_target() != &CompileTarget::LinuxServer {
            return None;
        }
        let (inline_rule_sets, policy_path_lists) =
            remote_cache::export_linux_inline_resources(resources);
        let use_geoip_cn = parsed_conf
            .rules
            .iter()
            .any(|rule| rule.kind == RuleKind::GeoIp && rule.pattern.eq_ignore_ascii_case("CN"));
        Some(LinuxDataPlaneSpec {
            profile_text: raw_conf.to_owned(),
            applied_modules: enabled_modules.to_vec(),
            policy_path_lists,
            inline_rule_sets,
            use_geoip_cn,
            outbound_mode: opts.outbound_mode,
            selected_policies: opts.selected_policies.clone(),
            local_tun_enabled: opts.tun_enabled,
            mixed_port: opts.mixed_port,
            socks_port: opts.socks_port,
            controller_addr: opts.controller_addr.clone(),
            controller_secret: opts.controller_secret.clone(),
            mitm: opts.mitm.as_ref().map(LinuxMitmSpec::from),
            mandatory_mitm_exclusions: self.effective_mitm_exclusions(),
            profile_revision,
            config_generation,
        })
    }

    async fn load_engine_locked(&self) -> Result<()> {
        self.driver.ensure_available()?;
        let tun = {
            let state = self.state.read();
            state.tun_enabled.then(|| {
                TunDescriptor::from_general(
                    &state.parsed_conf.general,
                    self.driver.compile_target(),
                    state.mixed_port,
                )
            })
        };
        let tun_fd = if let Some(descriptor) = tun {
            let platform = self.platform.clone();
            match tokio::task::spawn_blocking(move || platform.prepare_tun(&descriptor)).await?? {
                TunPreparation::ManagedByCore | TunPreparation::ManagedByPlatformInterface => None,
                TunPreparation::ProvidedFd(fd) => Some(fd),
            }
        } else {
            None
        };
        let (
            mut opts,
            trace,
            generation,
            mut sources,
            enabled,
            raw_conf,
            enabled_modules,
            resources,
        ) = {
            let state = self.state.read();
            (
                self.build_compile_opts(&state, tun_fd),
                Arc::new(EngineTraceContext::from_state(&state)),
                state.config_generation,
                state.resolved_scripts.clone(),
                state.mitm_enabled,
                state.raw_conf.clone(),
                state.enabled_modules.clone(),
                state.in_memory_resource_meta.clone(),
            )
        };
        sources.retain(|path, _| path.starts_with("http://") || path.starts_with("https://"));
        sources.extend(remote_cache::local_script_sources(
            &trace.config,
            &self.data_dir,
        ));
        let mitm = self.prepare_mitm(enabled, &trace, sources, &opts).await?;
        opts.mitm = mitm.as_ref().map(|active| active.bridge.clone());
        let linux_spec = self.build_linux_data_plane_spec(
            &raw_conf,
            &enabled_modules,
            &resources,
            &trace.config,
            &opts,
            trace.revision,
            generation,
        );
        let plan = compile_for_runtime(&trace.config, &opts);
        let config_json = serde_json::to_string_pretty(&plan.config_json)?;
        if let Err(error) = self
            .driver
            .check_config(
                &config_json,
                generation,
                trace.revision,
                linux_spec.as_ref(),
            )
            .await
        {
            if let Some(mitm) = mitm {
                mitm.handle.shutdown().await;
            }
            let reason = self.redact_controller_secret(format!("{error:#}"));
            tracing::warn!(
                log_type = "runtime",
                error = %reason,
                "sing-box config check failed"
            );
            self.state.write().last_error = Some(reason.clone());
            anyhow::bail!(reason);
        }
        self.run_checked(
            &plan,
            &config_json,
            tun_fd,
            linux_spec,
            Some(EngineActivation { trace, mitm }),
        )
        .await?;
        self.subscribe_to_engine(&plan.controller_addr).await;
        Ok(())
    }

    async fn run_checked(
        &self,
        plan: &CompiledSingBoxPlan,
        config_json: &str,
        tun_fd: Option<i32>,
        linux_spec: Option<LinuxDataPlaneSpec>,
        activation: Option<EngineActivation>,
    ) -> Result<()> {
        let (mixed_port, outbound_mode, controller_addr) = {
            let state = self.state.read();
            (
                state.mixed_port,
                state.outbound_mode,
                state.controller_addr.clone(),
            )
        };
        let running = self.engine_is_running().await;
        let previous = {
            let sup = self.supervisor.lock().await;
            if running {
                sup.config_json.clone().map(|config| {
                    (
                        config,
                        sup.mixed_port,
                        sup.tun_fd,
                        sup.outbound_mode,
                        sup.active_outbound_tags.clone(),
                        sup.controller_addr.clone(),
                        sup.trace.clone(),
                        sup.linux_spec.clone(),
                    )
                })
            } else {
                None
            }
        };
        if let Err(error) = self.driver.stop().await {
            if let Some(mitm) = activation.and_then(|activation| activation.mitm) {
                mitm.handle.shutdown().await;
            }
            return Err(error);
        }
        self.cancel_delay_tests();
        let old_tasks = self.supervisor.lock().await.clear_engine();
        stop_subscribers(old_tasks).await;
        self.telemetry.reset_on_stop();

        let start = self
            .driver
            .start(KernelStartRequest {
                config_json,
                controller_addr: activation.as_ref().map(|_| plan.controller_addr.as_str()),
                controller_secret: &self.controller_secret,
                suppress_kernel_output: activation
                    .as_ref()
                    .is_some_and(|activation| activation.mitm.is_some()),
                restoring: false,
                linux_spec: linux_spec.as_ref(),
            })
            .await;
        match start {
            Ok(()) => {
                let activation = activation.unwrap_or_else(|| EngineActivation {
                    trace: Arc::new(EngineTraceContext::from_state(&self.state.read())),
                    mitm: None,
                });
                let (old_mitm, preview) = {
                    let mut sup = self.supervisor.lock().await;
                    sup.engine_active = true;
                    sup.tun_fd = tun_fd;
                    sup.mixed_port = Some(mixed_port);
                    sup.outbound_mode = outbound_mode;
                    sup.active_outbound_tags
                        .clone_from(&plan.active_outbound_tags);
                    sup.config_json = Some(config_json.to_owned());
                    sup.linux_spec = linux_spec;
                    sup.controller_addr = Some(plan.controller_addr.clone());
                    sup.trace = Some(activation.trace);
                    let old = std::mem::replace(&mut sup.mitm, activation.mitm);
                    *self.active_mitm_control.write() =
                        sup.mitm.as_ref().map(|active| active.control.clone());
                    (old, sup.mitm.as_ref().map(ActiveMitm::preview))
                };
                let should_emit = old_mitm.is_some() || preview.is_some();
                {
                    let mut state = self.state.write();
                    state.last_error = None;
                    state.mitm_preview = preview;
                }
                if let Some(old) = old_mitm {
                    old.handle.shutdown().await;
                }
                if should_emit {
                    self.emit_mitm_status();
                }
                Ok(())
            }
            Err(error) => {
                if let Some(mitm) = activation.and_then(|activation| activation.mitm) {
                    mitm.handle.shutdown().await;
                }
                let mut restored = false;
                if let Some((
                    config,
                    mixed_port,
                    tun_fd,
                    outbound_mode,
                    tags,
                    previous_controller,
                    trace,
                    previous_linux_spec,
                )) = previous
                {
                    let baseline = self
                        .supervisor
                        .lock()
                        .await
                        .mitm
                        .as_ref()
                        .map(|mitm| mitm.handle.traffic_counters().total());
                    let controller = previous_controller.unwrap_or(controller_addr);
                    let restore = self
                        .driver
                        .start(KernelStartRequest {
                            config_json: &config,
                            controller_addr: trace.as_ref().map(|_| controller.as_str()),
                            controller_secret: &self.controller_secret,
                            suppress_kernel_output: baseline.is_some(),
                            restoring: true,
                            linux_spec: previous_linux_spec.as_ref(),
                        })
                        .await;
                    if restore.is_ok() {
                        let mut sup = self.supervisor.lock().await;
                        sup.engine_active = true;
                        sup.tun_fd = tun_fd;
                        sup.mixed_port = mixed_port;
                        sup.outbound_mode = outbound_mode;
                        sup.active_outbound_tags = tags;
                        sup.controller_addr = Some(controller.clone());
                        sup.trace = trace;
                        sup.config_json = Some(config);
                        sup.linux_spec = previous_linux_spec;
                        if let (Some(mitm), Some(baseline)) = (sup.mitm.as_mut(), baseline) {
                            mitm.traffic_baseline = baseline;
                        }
                        sup.ws_tasks = self.spawn_clash_ws_subscribers(&controller, &sup);
                        restored = true;
                    }
                }
                let context = if running {
                    CacheError::ReloadFailed.message()
                } else {
                    "sing-box 启动失败"
                };
                let reason = self.redact_controller_secret(format!("{context}: {error:#}"));
                if restored {
                    tracing::error!(
                        log_type = "exception",
                        error = %reason,
                        "sing-box start or reload failed; restored previous config"
                    );
                    self.state.write().last_error = Some(reason.clone());
                } else {
                    self.clean_up_stopped_engine(true, Some(reason.clone()))
                        .await;
                }
                Err(anyhow::anyhow!(reason))
            }
        }
    }

    async fn subscribe_to_engine(&self, controller_addr: &str) {
        let mut sup = self.supervisor.lock().await;
        if sup.engine_active {
            sup.ws_tasks = self.spawn_clash_ws_subscribers(controller_addr, &sup);
        }
    }

    async fn stop_engine_internal(&self, disable_sys_proxy: bool) -> Result<()> {
        self.driver.stop().await?;
        self.clean_up_stopped_engine(disable_sys_proxy, None).await;
        Ok(())
    }

    async fn clean_up_stopped_engine(&self, disable_sys_proxy: bool, reason: Option<String>) {
        self.cancel_delay_tests();
        let (tasks, mitm) = {
            let mut sup = self.supervisor.lock().await;
            let cleared = (sup.clear_engine(), sup.mitm.take());
            *self.active_mitm_control.write() = None;
            cleared
        };
        stop_subscribers(tasks).await;
        if let Some(active) = mitm {
            active.handle.shutdown().await;
            self.state.write().mitm_preview = None;
            self.emit_mitm_status();
        }
        if let Some(reason) = reason {
            let reason = self.redact_controller_secret(reason);
            tracing::error!(
                log_type = "exception",
                error = %reason,
                "Proxy engine stopped with error"
            );
            self.state.write().last_error = Some(reason);
        }
        if disable_sys_proxy {
            self.restore_system_proxy();
        }
        self.telemetry.reset_on_stop();
    }

    pub fn owns_system_proxy(&self) -> Result<bool> {
        SystemProxyGuard::is_current_owner(&self.data_dir, self.platform.as_ref())
    }

    fn restore_system_proxy(&self) {
        if let Err(error) = SystemProxyGuard::restore(&self.data_dir, self.platform.as_ref()) {
            let reason = self.redact_controller_secret(format!("恢复系统代理失败: {error:#}"));
            tracing::error!(
                log_type = "exception",
                error = %reason,
                "Failed to restore system proxy"
            );
            append_runtime_error(&mut self.state.write().last_error, reason);
        }
    }

    pub async fn reset_network(&self) -> Result<()> {
        let _op = self.engine_op_lock.lock().await;
        self.driver.reset_network().await
    }

    pub async fn pause_engine(&self) -> Result<()> {
        let _op = self.engine_op_lock.lock().await;
        self.driver.pause().await
    }

    pub async fn wake_engine(&self) -> Result<()> {
        let _op = self.engine_op_lock.lock().await;
        self.driver.wake().await
    }

    pub async fn handle_external_kernel_stop(&self, reason: String) {
        let _op = self.engine_op_lock.lock().await;
        if self.supervisor.lock().await.engine_active {
            self.clean_up_stopped_engine(true, Some(reason)).await;
        }
    }

    pub async fn revoke_android_vpn(&self, reason: String) -> Result<()> {
        let _op = self.engine_op_lock.lock().await;
        let stopped = self.driver.stop().await;
        if self.supervisor.lock().await.engine_active {
            self.clean_up_stopped_engine(true, Some(reason)).await;
        }
        stopped
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        if enabled {
            anyhow::ensure!(self.engine_is_running().await, "请先启动引擎再开启系统代理");
            let (port, bypass) = {
                let guard = self.state.read();
                (
                    guard.mixed_port,
                    guard.parsed_conf.general.skip_proxy.clone(),
                )
            };
            SystemProxyGuard::enable(
                &self.data_dir,
                self.platform.as_ref(),
                &format!("127.0.0.1:{port}"),
                &bypass,
                false,
            )?;
        } else {
            SystemProxyGuard::restore(&self.data_dir, self.platform.as_ref())?;
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn set_tun_enabled(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let running = self.engine_is_running().await;
        if enabled && !running {
            let platform = self.platform.clone();
            tokio::task::spawn_blocking(move || platform.check_tun_available()).await??;
        }
        let previous = self.state.read().tun_enabled;
        self.state.write().tun_enabled = enabled;
        if running {
            if let Err(error) = self.load_engine_locked().await {
                self.state.write().tun_enabled = previous;
                return Err(error);
            }
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn set_outbound_mode(self: &Arc<Self>, mode: OutboundMode) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let profile = self.state.read().active_profile_name.clone();
        let mut prefs = self.stage_runtime_prefs(&profile, mode)?;
        let previous = std::mem::replace(&mut self.state.write().outbound_mode, mode);
        let running = self.engine_is_running().await;
        if running {
            if let Err(error) = self.load_engine_locked().await {
                self.state.write().outbound_mode = previous;
                return Err(FileCheckpoint::rollback_optional(&mut prefs, error));
            }
        }
        FileCheckpoint::commit_optional(&mut prefs);
        drop(op);
        Ok(self.status().await)
    }

    pub async fn select_policy(
        self: &Arc<Self>,
        group_name: &str,
        policy_name: &str,
    ) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let (previous, selected, preferences, controller, reload) = {
            let state = self.state.read();
            let previous = (
                state.preferred_policies.clone(),
                state.selected_policies.clone(),
            );
            let config = &state.parsed_conf;
            let target = if policy_name.eq_ignore_ascii_case("DIRECT") {
                "DIRECT"
            } else {
                policy_name
            };
            let is_linux_server = self.driver.compile_target() == &CompileTarget::LinuxServer;
            let compiled_plan = if group_name == "GLOBAL" || is_linux_server {
                Some(compile_to_singbox(
                    config,
                    &self.build_compile_opts(&state, None),
                ))
            } else {
                None
            };
            let compiled_tags: Option<std::collections::BTreeSet<String>> = compiled_plan
                .as_ref()
                .map(|plan| plan.active_outbound_tags.iter().cloned().collect());
            let global_default = if group_name == "GLOBAL" {
                let plan = compiled_plan.as_ref().expect("GLOBAL compiled plan");
                anyhow::ensure!(
                    plan.active_outbound_tags.iter().any(|tag| tag == target) && target != "GLOBAL",
                    "GLOBAL 策略不存在"
                );
                plan.config_json["outbounds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|outbound| outbound["tag"] == "GLOBAL")
                    .and_then(|outbound| outbound["default"].as_str())
                    .map(str::to_owned)
            } else {
                anyhow::ensure!(
                    config
                        .proxy_groups
                        .iter()
                        .any(|group| group.name == group_name),
                    "策略组不存在"
                );
                if is_linux_server && !is_reject_policy(target) {
                    anyhow::ensure!(
                        target.eq_ignore_ascii_case("DIRECT")
                            || compiled_tags
                                .as_ref()
                                .is_some_and(|tags| tags.contains(target)),
                        "所选策略节点未编译或当前不可用"
                    );
                }
                compiled_plan.as_ref().and_then(|plan| {
                    plan.config_json["outbounds"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|outbound| outbound["tag"] == "GLOBAL")
                        .and_then(|outbound| outbound["default"].as_str())
                        .map(str::to_owned)
                })
            };
            let mut preferences = previous.0.clone();
            preferences.insert(group_name.to_owned(), policy_name.to_owned());
            let selected = selections_for_config(config, &preferences);
            let reject_leaf = |selections: &BTreeMap<String, String>| {
                let root = if group_name == "GLOBAL" {
                    selections
                        .get(group_name)
                        .map(String::as_str)
                        .or(global_default.as_deref())
                        .unwrap_or("DIRECT")
                } else {
                    group_name
                };
                surge_conf::resolve_policy_chain(config, root, selections)
                    .last()
                    .is_some_and(|leaf| is_reject_policy(leaf))
            };
            let direct_leaf = |selections: &BTreeMap<String, String>| {
                let root = if group_name == "GLOBAL" {
                    selections
                        .get(group_name)
                        .map(String::as_str)
                        .or(global_default.as_deref())
                        .unwrap_or("DIRECT")
                } else {
                    group_name
                };
                surge_conf::resolve_policy_chain(config, root, selections)
                    .last()
                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case("DIRECT"))
                    || crate::compiler::policy_can_auto_direct(
                        config,
                        root,
                        selections,
                        global_default.as_deref(),
                        compiled_tags.as_ref(),
                    )
            };
            let reload = reject_leaf(&previous.1)
                || reject_leaf(&selected)
                || (is_linux_server && (direct_leaf(&previous.1) || direct_leaf(&selected)));
            (
                previous,
                selected,
                preferences,
                state.controller_addr.clone(),
                reload,
            )
        };

        let current = selected.get(group_name).cloned();
        let mut checkpoint = FileCheckpoint::capture(self.data_dir.join(SELECTED_POLICIES_FILE))?;
        store_selected_policies(&self.data_dir, &preferences)?;
        checkpoint.armed = true;
        {
            let mut state = self.state.write();
            state.preferred_policies = preferences;
            state.selected_policies = selected;
        }
        if previous.1.get(group_name) != current.as_ref() && self.engine_is_running().await {
            let result = if reload {
                self.load_engine_locked().await
            } else if let Some(current) = current {
                self.put_policy(&controller, group_name, &current).await
            } else {
                Ok(())
            };
            if let Err(error) = result {
                let mut state = self.state.write();
                (state.preferred_policies, state.selected_policies) = previous;
                return Err(checkpoint.rollback_error(error));
            }
        }
        checkpoint.armed = false;
        drop(op);
        Ok(self.status().await)
    }

    async fn put_policy(&self, controller: &str, group: &str, selected: &str) -> Result<()> {
        let url = format!("http://{controller}/proxies/{}", urlencoding_segment(group));
        let client = local_clash_client(5_000, &self.controller_secret)?;
        let target = if selected.eq_ignore_ascii_case("DIRECT") {
            "DIRECT"
        } else {
            selected
        };
        let response = client
            .put(&url)
            .json(&serde_json::json!({ "name": target }))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        anyhow::ensure!(
            response.status().is_success(),
            "切换策略失败 (HTTP {})",
            response.status()
        );
        Ok(())
    }

    fn cancel_delay_tests(&self) {
        self.engine_epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }

    pub async fn test_group_delays(
        &self,
        group_name: &str,
    ) -> Result<BTreeMap<String, Option<u64>>> {
        let op = self.engine_op_lock.lock().await;
        anyhow::ensure!(
            self.engine_is_running().await,
            "请先启动内核后再测试节点延迟"
        );
        let active_tags = self.supervisor.lock().await.active_outbound_tags.clone();
        let (key, targets, timeout_ms, controller) = {
            let guard = self.state.read();
            (
                DelayTestKey {
                    group: group_name.to_owned(),
                    engine_epoch: *self.engine_epoch.borrow(),
                    generation: guard.config_generation,
                    revision: guard.profile_revision,
                },
                group_delay_targets(&guard.parsed_conf, group_name, &active_tags),
                guard
                    .parsed_conf
                    .general
                    .test_timeout_secs
                    .saturating_mul(1000),
                guard.controller_addr.clone(),
            )
        };
        anyhow::ensure!(
            self.delay_tests.lock().insert(key.clone()),
            "此策略组正在测速"
        );
        let test = DelayTestReservation {
            key,
            active: &self.delay_tests,
        };
        let mut cancellation = self.engine_epoch.subscribe();
        drop(op);
        let client = local_clash_client(timeout_ms.saturating_add(1_500), &self.controller_secret)?;

        let probes = futures_util::stream::iter(targets)
            .map(|(member, tag, test_url)| {
                let client = client.clone();
                let controller = controller.clone();
                async move {
                    let delay_url = format!(
                        "http://{controller}/proxies/{}/delay",
                        urlencoding_segment(&tag)
                    );
                    let resp = client
                        .get(&delay_url)
                        .query(&[
                            ("url", test_url.as_str()),
                            ("timeout", &timeout_ms.to_string()),
                        ])
                        .send()
                        .await;

                    let delay = match resp {
                        Ok(r) if r.status().is_success() => r
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|v| v.get("delay").and_then(|d| d.as_u64())),
                        _ => None,
                    };

                    (member, delay)
                }
            })
            .buffer_unordered(16)
            .collect::<BTreeMap<_, _>>();
        let results = tokio::select! {
            biased;
            _ = cancellation.changed() => return Ok(BTreeMap::new()),
            results = probes => results,
        };

        let _op = self.engine_op_lock.lock().await;
        let still_running = self.engine_is_running().await;
        let guard = self.state.read();
        if !still_running
            || test.key.engine_epoch != *self.engine_epoch.borrow()
            || test.key.generation != guard.config_generation
            || test.key.revision != guard.profile_revision
        {
            return Ok(BTreeMap::new());
        }
        for (member, delay) in &results {
            self.telemetry.record_node_delay(member.clone(), *delay);
        }
        Ok(results)
    }

    pub async fn close_connection(&self, conn_id: &str) -> Result<()> {
        anyhow::ensure!(
            !conn_id.is_empty()
                && conn_id != "."
                && !conn_id.contains("..")
                && !conn_id.contains(['/', '\\', '?', '#'])
                && !conn_id.chars().any(char::is_control),
            "连接 ID 无效"
        );
        let controller = self.state.read().controller_addr.clone();
        let segment = urlencoding_segment(conn_id);
        let url = format!("http://{controller}/connections/{segment}");
        let client = local_clash_client(3_000, &self.controller_secret)?;
        let response = client
            .delete(&url)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        anyhow::ensure!(
            response.status().is_success(),
            "关闭连接失败 (HTTP {})",
            response.status()
        );
        Ok(())
    }

    fn build_compile_opts(&self, guard: &StateData, tun_fd: Option<i32>) -> CompileOptions {
        let srs = geoip_cn_srs_path(&self.data_dir);
        CompileOptions {
            target: self.driver.compile_target().clone(),
            outbound_mode: guard.outbound_mode,
            tun_enabled: guard.tun_enabled,
            tun_file_descriptor: tun_fd,
            mixed_port: guard.mixed_port,
            socks_port: guard.socks_port,
            controller_addr: guard.controller_addr.clone(),
            controller_secret: self.controller_secret.clone(),
            redact_controller_secret_for_preview: false,
            selected_policies: guard.selected_policies.clone(),
            local_geoip_cn_srs: srs.is_file().then_some(srs),
            remote_rule_sets: guard.remote_ruleset_paths.clone(),
            mitm: None,
        }
    }

    fn spawn_clash_ws_subscribers(
        &self,
        controller_addr: &str,
        supervisor: &EngineSupervisor,
    ) -> Vec<JoinHandle<()>> {
        let traffic_url = format!("ws://{controller_addr}/traffic");
        let mut conn_url = format!("ws://{controller_addr}/connections");
        let mut tasks = Vec::new();
        let authorization = clash_authorization(&self.controller_secret)
            .expect("controller secret is validated during runtime construction");
        let mitm_traffic = supervisor
            .mitm
            .as_ref()
            .map(|mitm| (mitm.handle.traffic_counters(), mitm.traffic_baseline));
        let connection_retry = if mitm_traffic.is_some() {
            Duration::from_millis(75)
        } else {
            Duration::from_millis(600)
        };
        if mitm_traffic.is_some() {
            conn_url.push_str("?interval=100");
        } else {
            let telemetry_for_traffic = Arc::clone(&self.telemetry);
            let authorization = authorization.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    if let Ok(mut ws) = connect_clash_ws(&traffic_url, authorization.as_ref()).await
                    {
                        while let Some(Ok(msg)) = ws.next().await {
                            if let Ok(txt) = msg.into_text() {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                                    let up = val.get("up").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let down =
                                        val.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
                                    telemetry_for_traffic.record_traffic_rate(up, down);
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }));
        }

        let telemetry_for_conns = Arc::clone(&self.telemetry);
        let state_for_conns = Arc::clone(&self.state);
        let platform = self.platform.clone();
        let is_android = matches!(
            self.driver.compile_target(),
            CompileTarget::AndroidLibbox { .. }
        );
        let trace = supervisor
            .trace
            .clone()
            .unwrap_or_else(|| Arc::new(EngineTraceContext::from_state(&self.state.read())));
        tasks.push(tokio::spawn(async move {
            let mut uid_cache = UidPackageCache::default();
            loop {
                if let Ok(mut ws) = connect_clash_ws(&conn_url, authorization.as_ref()).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(frame) = serde_json::from_str::<ClashConnectionsFrame>(&txt) {
                                let android_packages = if is_android {
                                    Some(uid_cache.resolve(&frame, &platform).await)
                                } else {
                                    None
                                };
                                let selections = trace.selections(&state_for_conns.read());
                                let wire = mitm_traffic.as_ref().map(
                                    |(counters, (base_up, base_down))| {
                                        let (up, down) = counters.total();
                                        (
                                            up.saturating_sub(*base_up),
                                            down.saturating_sub(*base_down),
                                        )
                                    },
                                );
                                telemetry_for_conns.ingest_clash_frame_with_mitm(
                                    frame,
                                    &trace.config,
                                    &selections,
                                    &trace.rulesets,
                                    wire,
                                    android_packages.as_ref(),
                                );
                            }
                        }
                    }
                }
                tokio::time::sleep(connection_retry).await;
            }
        }));

        tasks
    }
}

impl Drop for SurgeRuntime {
    fn drop(&mut self) {
        self.shutdown_background_updater();
        let sup = self.supervisor.get_mut();
        for handle in sup.ws_tasks.drain(..).chain(sup.demo_task.take()) {
            handle.abort();
        }
        self.driver.shutdown_sync();
        self.restore_system_proxy();
    }
}

fn compile_for_runtime(config: &SurgeConfig, opts: &CompileOptions) -> CompiledSingBoxPlan {
    if opts.target == CompileTarget::LinuxServer {
        let linux_opts = LinuxServerCompileOptions {
            allow_mitm: true,
            redact_secrets_for_preview: opts.redact_controller_secret_for_preview,
            ..Default::default()
        };
        compile_linux_server(config, opts, &linux_opts)
            .unwrap_or_else(|_| compile_to_singbox(config, opts))
    } else {
        compile_to_singbox(config, opts)
    }
}

async fn connect_clash_ws(
    url: &str,
    authorization: Option<&reqwest::header::HeaderValue>,
) -> tokio_tungstenite::tungstenite::Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    let mut request = url.into_client_request()?;
    if let Some(authorization) = authorization {
        request
            .headers_mut()
            .insert(reqwest::header::AUTHORIZATION, authorization.clone());
    }
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(stream, _)| stream)
}

struct UidPackageCache(lru::LruCache<u32, (Instant, Option<String>)>);

impl Default for UidPackageCache {
    fn default() -> Self {
        Self(lru::LruCache::new(
            std::num::NonZeroUsize::new(256).unwrap(),
        ))
    }
}

impl UidPackageCache {
    async fn resolve(
        &mut self,
        frame: &ClashConnectionsFrame,
        platform: &Arc<dyn PlatformNetworkHooks>,
    ) -> HashMap<u32, String> {
        const TTL: Duration = Duration::from_secs(5 * 60);

        let uids: HashSet<_> = frame
            .connections
            .iter()
            .flatten()
            .filter(|item| item.metadata.package_name.is_empty())
            .filter_map(|item| item.metadata.uid)
            .collect();
        let mut resolved = HashMap::new();
        let mut missing = Vec::new();
        for uid in uids {
            match self.0.get(&uid) {
                Some((checked, package)) if checked.elapsed() < TTL => {
                    if let Some(package) = package {
                        resolved.insert(uid, package.clone());
                    }
                }
                _ => missing.push(uid),
            }
        }
        if !missing.is_empty() {
            let platform = Arc::clone(platform);
            if let Ok(lookups) = tokio::task::spawn_blocking(move || {
                missing
                    .into_iter()
                    .map(|uid| {
                        let package = platform
                            .resolve_package_by_uid(uid)
                            .filter(|name| is_valid_android_package_name(name));
                        (uid, package)
                    })
                    .collect::<Vec<_>>()
            })
            .await
            {
                let checked = Instant::now();
                for (uid, package) in lookups {
                    if let Some(package) = &package {
                        resolved.insert(uid, package.clone());
                    }
                    self.0.put(uid, (checked, package));
                }
            }
        }
        resolved
    }
}

struct RefreshProgress {
    runtime: Weak<SurgeRuntime>,
    generation: u64,
}

fn empty_refresh_result(trigger: ExternalResourceRefreshTrigger) -> ExternalResourceRefreshResult {
    ExternalResourceRefreshResult {
        trigger,
        profile_revision: 0,
        checked_count: 0,
        updated_count: 0,
        not_modified_count: 0,
        fallback_count: 0,
        error_count: 0,
        reloaded: false,
        reload_error: None,
        snapshot: ExternalResourcesSnapshot::default(),
    }
}

fn cancelled_refresh(
    runtime: &Weak<SurgeRuntime>,
    trigger: ExternalResourceRefreshTrigger,
) -> ExternalResourceRefreshResult {
    runtime.upgrade().map_or_else(
        || empty_refresh_result(trigger),
        |runtime| runtime.refresh_result(trigger, &[], false, None),
    )
}

impl Drop for RefreshProgress {
    fn drop(&mut self) {
        let Some(runtime) = self.runtime.upgrade() else {
            return;
        };
        {
            let mut state = runtime.state.write();
            if state.config_generation != self.generation || state.syncing_resource_ids.is_empty() {
                return;
            }
            state.syncing_resource_ids.clear();
            state.external_resources_revision += 1;
        }
        runtime.emit_external_update(None);
    }
}

fn cancelled(current: SchedulerSignal, initial: SchedulerSignal) -> bool {
    current.shutdown
        || current.config_generation != initial.config_generation
        || current.updater_epoch != initial.updater_epoch
}

async fn wait_for_cancel(
    receiver: &mut watch::Receiver<SchedulerSignal>,
    initial: SchedulerSignal,
) {
    loop {
        if cancelled(*receiver.borrow_and_update(), initial) || receiver.changed().await.is_err() {
            return;
        }
    }
}

fn validate_profile_name(name: &str) -> Result<()> {
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || base
            .strip_prefix("COM")
            .or_else(|| base.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            });
    anyhow::ensure!(
        !name.trim().is_empty()
            && !name.contains("..")
            && !name.ends_with([' ', '.'])
            && !name.chars().any(|ch| ch.is_control()
                || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
            && !reserved,
        "配置文件名称无效"
    );
    Ok(())
}

fn has_conf_suffix(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
}

fn profile_file_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "配置路径必须是普通文件"
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn append_runtime_error(target: &mut Option<String>, reason: String) {
    if let Some(previous) = target {
        if !previous.contains(&reason) {
            previous.push_str("；");
            previous.push_str(&reason);
        }
    } else {
        *target = Some(reason);
    }
}

/// Restores the exact previous contents when an apply operation fails.
struct FileCheckpoint {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    armed: bool,
}

impl FileCheckpoint {
    fn write(path: PathBuf, bytes: &[u8]) -> Result<Self> {
        profile_file_exists(&path)?;
        let mut checkpoint = Self::capture(path)?;
        write_atomic(&checkpoint.path, bytes)?;
        checkpoint.armed = true;
        Ok(checkpoint)
    }

    fn capture(path: PathBuf) -> std::io::Result<Self> {
        let previous = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            previous,
            armed: false,
        })
    }

    fn restore(&mut self) -> std::io::Result<()> {
        match &self.previous {
            Some(previous) => write_atomic(&self.path, previous)?,
            None => match fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            },
        }
        self.armed = false;
        Ok(())
    }

    fn rollback_error(&mut self, error: anyhow::Error) -> anyhow::Error {
        match self.restore() {
            Ok(()) => error,
            Err(rollback) => anyhow::anyhow!("{error:#}；恢复磁盘文件失败: {rollback}"),
        }
    }

    fn rollback_optional(checkpoint: &mut Option<Self>, error: anyhow::Error) -> anyhow::Error {
        match checkpoint {
            Some(file) => file.rollback_error(error),
            None => error,
        }
    }

    fn commit_optional(checkpoint: &mut Option<Self>) {
        if let Some(file) = checkpoint {
            file.armed = false;
        }
    }
}

impl Drop for FileCheckpoint {
    fn drop(&mut self) {
        if self.armed {
            if let Err(error) = self.restore() {
                tracing::warn!(%error, "Could not restore a pending runtime file");
            }
        }
    }
}

async fn stop_subscribers(tasks: Vec<JoinHandle<()>>) {
    tasks.iter().for_each(JoinHandle::abort);
    for task in tasks {
        let _ = task.await;
    }
}

fn controller_address(address: Option<String>) -> Result<String> {
    let Some(address) = address else {
        return Ok("127.0.0.1:19090".to_owned());
    };
    let socket: SocketAddr = address
        .parse()
        .context("Invalid Clash controller socket address")?;
    anyhow::ensure!(
        socket.ip().is_loopback(),
        "Clash controller address must be loopback"
    );
    if socket.port() == 0 {
        return Ok(TcpListener::bind(socket)?.local_addr()?.to_string());
    }
    Ok(address)
}

fn random_controller_secret() -> Result<String> {
    use rand::{rngs::OsRng, TryRngCore};

    let mut bytes = [0u8; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

const SELECTED_POLICIES_FILE: &str = "selected-policies.json";

fn load_selected_policies(data_dir: &Path) -> BTreeMap<String, String> {
    fs::read(data_dir.join(SELECTED_POLICIES_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_selected_policies(data_dir: &Path, selections: &BTreeMap<String, String>) -> Result<()> {
    write_atomic(
        &data_dir.join(SELECTED_POLICIES_FILE),
        &serde_json::to_vec_pretty(selections)?,
    )
    .context("Could not save policy selections")
}

fn selections_for_config(
    config: &SurgeConfig,
    saved: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut selections: BTreeMap<_, _> = config
        .proxy_groups
        .iter()
        .filter_map(|group| {
            let choice = saved
                .get(&group.name)
                .filter(|choice| group.proxies.contains(choice))
                .or_else(|| group.proxies.first())?;
            Some((group.name.clone(), choice.clone()))
        })
        .collect();
    if let Some(choice) = saved.get("GLOBAL").filter(|choice| {
        choice.eq_ignore_ascii_case("DIRECT")
            || (choice.as_str() != "GLOBAL"
                && (config.proxies.iter().any(|node| node.name == **choice)
                    || config
                        .proxy_groups
                        .iter()
                        .any(|group| group.name == **choice)))
    }) {
        selections.insert("GLOBAL".into(), choice.clone());
    }
    selections
}

fn group_delay_targets(
    config: &SurgeConfig,
    group_name: &str,
    active_outbound_tags: &[String],
) -> Vec<(String, String, String)> {
    let (members, proxy_url) = if group_name == "GLOBAL" {
        (
            active_outbound_tags
                .iter()
                .filter(|tag| tag.as_str() != "GLOBAL")
                .collect::<Vec<_>>(),
            &config.general.proxy_test_url,
        )
    } else {
        let Some(group) = config
            .proxy_groups
            .iter()
            .find(|group| group.name == group_name)
        else {
            return Vec::new();
        };
        (
            group.proxies.iter().collect(),
            group
                .test_url
                .as_ref()
                .unwrap_or(&config.general.proxy_test_url),
        )
    };
    let mut seen = HashSet::new();
    members
        .into_iter()
        .filter_map(|member| {
            let (tag, url) = if member.eq_ignore_ascii_case("DIRECT") {
                ("DIRECT", &config.general.internet_test_url)
            } else {
                (member.as_str(), proxy_url)
            };
            (active_outbound_tags.iter().any(|active| active == tag) && seen.insert(tag))
                .then(|| (member.clone(), tag.to_string(), url.clone()))
        })
        .collect()
}

fn urlencoding_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::singbox_command;
    use crate::remote_cache::tests::{listener, reply, request};
    use crate::ruleset;
    use crate::ExternalResourceKind;
    use surge_conf::parse_surge_conf;
    use tokio::io::AsyncReadExt;
    use tokio::process::{Child, Command};

    async fn refresh(runtime: &Arc<SurgeRuntime>, force: bool) -> ExternalResourceRefreshResult {
        runtime
            .refresh_external_resources(
                RefreshFilter::All,
                force,
                ExternalResourceRefreshTrigger::ManualAll,
            )
            .await
    }

    fn fake_running_command() -> Command {
        #[cfg(windows)]
        let (program, args) = (
            "powershell.exe",
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep", vec!["30"]);
        let mut command = singbox_command(Path::new(program));
        command.args(args);
        command
    }

    pub(super) fn fake_running_child() -> Child {
        fake_running_command().spawn().unwrap()
    }

    fn immediately_exiting_command() -> Command {
        #[cfg(windows)]
        {
            let mut command = singbox_command(Path::new("cmd.exe"));
            command.args(["/D", "/C", "exit", "1"]);
            command
        }
        #[cfg(not(windows))]
        singbox_command(Path::new("false"))
    }

    #[derive(Default)]
    pub(super) struct TestProxy(parking_lot::Mutex<SystemProxyState>);

    impl PlatformNetworkHooks for TestProxy {
        fn platform_name(&self) -> &'static str {
            "test"
        }

        fn is_elevated(&self) -> bool {
            false
        }

        fn get_system_proxy(&self) -> Result<SystemProxyState> {
            Ok(self.0.lock().clone())
        }

        fn set_system_proxy(&self, enabled: bool, server: &str, bypass: &[String]) -> Result<()> {
            self.restore_system_proxy(&SystemProxyState {
                enabled,
                server: server.into(),
                bypass: bypass.join(";"),
            })
        }

        fn restore_system_proxy(&self, previous: &SystemProxyState) -> Result<()> {
            self.0.lock().clone_from(previous);
            Ok(())
        }

        fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
            Ok(TunPreparation::ManagedByCore)
        }
    }

    pub(super) fn process_runtime(
        data_dir: &Path,
        profile: &str,
        platform: Arc<dyn PlatformNetworkHooks>,
    ) -> (Arc<SurgeRuntime>, Arc<ProcessKernelDriver>) {
        let driver = Arc::new(ProcessKernelDriver::new(data_dir.into(), platform.clone()));
        let runtime = SurgeRuntime::with_platform_and_driver(
            data_dir.into(),
            profile,
            SurgeRuntimeOptions {
                controller_addr: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
            platform,
            driver.clone(),
        )
        .unwrap();
        (runtime, driver)
    }

    fn runtime_with_test_proxy(data_dir: &Path) -> (Arc<SurgeRuntime>, Arc<ProcessKernelDriver>) {
        let (runtime, driver) = process_runtime(
            data_dir,
            "[Rule]\nFINAL,DIRECT",
            Arc::new(TestProxy::default()),
        );
        own_test_proxy(&runtime);
        (runtime, driver)
    }

    fn own_test_proxy(runtime: &SurgeRuntime) {
        SystemProxyGuard::enable(
            &runtime.data_dir,
            runtime.platform.as_ref(),
            &format!("127.0.0.1:{}", runtime.state.read().mixed_port),
            &[],
            false,
        )
        .unwrap();
    }

    pub(super) async fn set_test_child(
        runtime: &SurgeRuntime,
        driver: &ProcessKernelDriver,
        child: Child,
    ) {
        driver.set_child(child);
        runtime.supervisor.lock().await.engine_active = true;
    }

    #[tokio::test]
    async fn reports_corrupt_persistent_store_at_startup() {
        let data = tempfile::tempdir().unwrap();
        let mitm = data.path().join("mitm");
        fs::create_dir(&mitm).unwrap();
        fs::write(mitm.join("persistent-store.json"), "{invalid").unwrap();
        let (runtime, _) = process_runtime(
            data.path(),
            "[MITM]\nenable=false",
            Arc::new(TestProxy::default()),
        );
        assert!(runtime
            .status()
            .await
            .last_error
            .unwrap()
            .contains(".corrupt."));
        assert!(runtime.list_persistent_store_entries().is_empty());
        assert!(runtime.clear_last_error().await.last_error.is_none());
    }

    #[test]
    fn validates_windows_profile_names() {
        for name in [
            "CON",
            "Nul.conf",
            "PRN.txt.conf",
            "COM9.conf",
            "LPT².conf",
            "a?.conf",
            "a|b",
            "quote\".conf",
            "file.",
            "file ",
            "nul .conf",
            "abc\n.conf",
        ] {
            assert!(validate_profile_name(name).is_err(), "{name:?}");
        }
        for name in ["COM10.conf", "console.conf", "profile 1.CONF", "测试.conf"] {
            assert!(validate_profile_name(name).is_ok(), "{name:?}");
        }
    }

    #[tokio::test]
    async fn desktop_controller_uses_bearer_and_encodes_close_connection_id() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, _) = process_runtime(
            data.path(),
            "[Rule]\nFINAL,DIRECT",
            Arc::new(TestProxy::default()),
        );
        let secret = runtime.controller_secret.clone();
        assert_eq!(secret.len(), 64);
        assert!(!runtime
            .current_profile_summary()
            .compiled_singbox_json
            .contains(&secret));
        assert!(runtime
            .current_profile_summary()
            .compiled_singbox_json
            .contains("<redacted>"));

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        runtime.state.write().controller_addr = server.local_addr().unwrap().to_string();
        for id in ["", ".", "a..b", "../x", "a\\b", "a?b", "a#b", "a\u{0085}b"] {
            assert!(runtime.close_connection(id).await.is_err(), "{id:?}");
        }
        let server = tokio::spawn(async move {
            let (stream, headers) = request(&server).await;
            assert!(headers.starts_with("delete /connections/id%20%25e2%e2%98%83 "));
            assert!(headers.contains(&format!("authorization: bearer {secret}")));
            reply(stream, "403 Forbidden", "", "").await;
        });
        assert!(runtime
            .close_connection("id %e2☃")
            .await
            .unwrap_err()
            .to_string()
            .contains("403"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn direct_outbound_disables_remote_fetch_fallback() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, driver) = process_runtime(
            data.path(),
            "[Rule]\nFINAL,DIRECT",
            Arc::new(TestProxy::default()),
        );
        set_test_child(&runtime, &driver, fake_running_child()).await;
        for (mode, expected) in [
            (OutboundMode::Rule, Some(6152)),
            (OutboundMode::Global, Some(6152)),
            (OutboundMode::Direct, None),
        ] {
            let mut supervisor = runtime.supervisor.lock().await;
            supervisor.mixed_port = Some(6152);
            supervisor.outbound_mode = mode;
            drop(supervisor);
            assert_eq!(runtime.mixed_port_for_remote_fetch().await, expected);
        }
        runtime.stop_engine().await.unwrap();
    }

    #[tokio::test]
    async fn restores_owned_proxy_after_crash_and_preserves_external_changes() {
        let data = tempfile::tempdir().unwrap();
        let profile = "[Rule]\nFINAL,DIRECT";
        let proxy = Arc::new(TestProxy::default());
        let previous = SystemProxyState {
            enabled: true,
            server: "external:8080".into(),
            bypass: "legacy;<local>".into(),
        };
        proxy.restore_system_proxy(&previous).unwrap();
        SystemProxyGuard::enable(
            data.path(),
            proxy.as_ref(),
            "127.0.0.1:6152",
            &["skip".into()],
            false,
        )
        .unwrap();
        let (runtime, driver) = process_runtime(data.path(), profile, proxy.clone());
        assert_eq!(proxy.get_system_proxy().unwrap().server, previous.server);
        assert_eq!(proxy.get_system_proxy().unwrap().bypass, previous.bypass);
        assert!(runtime
            .set_system_proxy(true)
            .await
            .unwrap_err()
            .to_string()
            .contains("请先启动引擎"));

        set_test_child(&runtime, &driver, fake_running_child()).await;
        runtime.set_system_proxy(true).await.unwrap();
        let name = "127.0.0.1:7162";
        SystemProxyGuard::enable(data.path(), proxy.as_ref(), name, &["new".into()], true).unwrap();
        assert_eq!(proxy.get_system_proxy().unwrap().server, name);
        assert_eq!(proxy.get_system_proxy().unwrap().bypass, "new");
        proxy
            .set_system_proxy(true, "user-change:8080", &[])
            .unwrap();
        runtime.stop_engine().await.unwrap();
        assert_eq!(proxy.get_system_proxy().unwrap().server, "user-change:8080");
    }

    #[tokio::test]
    async fn proxy_guard_respects_a_manually_disabled_proxy_and_recovers_invalid_state() {
        let data = tempfile::tempdir().unwrap();
        let proxy = Arc::new(TestProxy::default());
        proxy.set_system_proxy(true, "external:8080", &[]).unwrap();
        let (runtime, _) = process_runtime(data.path(), "[Rule]\nFINAL,DIRECT", proxy.clone());
        let server = "127.0.0.1:6152";
        SystemProxyGuard::enable(data.path(), proxy.as_ref(), server, &[], false).unwrap();
        assert!(runtime.owns_system_proxy().unwrap());
        proxy.set_system_proxy(false, server, &[]).unwrap();
        assert!(!runtime.owns_system_proxy().unwrap());
        SystemProxyGuard::restore(data.path(), proxy.as_ref()).unwrap();
        let current = proxy.get_system_proxy().unwrap();
        assert!(!current.enabled);
        assert_eq!(current.server, server);
        fs::write(data.path().join("system-proxy-guard.json"), b"{").unwrap();
        assert!(!runtime.owns_system_proxy().unwrap());
        assert!(fs::read_dir(data.path()).unwrap().flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("system-proxy-guard.json.corrupt.")
        }));
        SystemProxyGuard::enable(data.path(), proxy.as_ref(), server, &[], false).unwrap();
        assert!(runtime.owns_system_proxy().unwrap());
    }

    #[tokio::test]
    async fn rolls_back_select_policy_on_http_failure_and_supports_global() {
        let data = tempfile::tempdir().unwrap();
        let profile = "[Proxy]\nEdge = socks5, node.example, 1080\n[Proxy Group]\nMain = select, DIRECT, Edge\n[Rule]\nFINAL,Main";
        let (runtime, driver) =
            process_runtime(data.path(), profile, Arc::new(TestProxy::default()));
        runtime.select_policy("GLOBAL", "DIRECT").await.unwrap();
        let path = data.path().join(SELECTED_POLICIES_FILE);
        let previous = fs::read(&path).unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        runtime.state.write().controller_addr = server.local_addr().unwrap().to_string();
        set_test_child(&runtime, &driver, fake_running_child()).await;
        let server = tokio::spawn(async move {
            for (path, status) in [("main", "409 Conflict"), ("global", "204 No Content")] {
                let (mut stream, headers) = request(&server).await;
                assert!(headers.starts_with(&format!("put /proxies/{path} ")));
                let length: usize = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({ "name": "Edge" })
                );
                reply(stream, status, "", "").await;
            }
        });
        assert!(runtime
            .select_policy("Main", "Edge")
            .await
            .unwrap_err()
            .to_string()
            .contains("409"));
        assert_eq!(runtime.state.read().selected_policies["Main"], "DIRECT");
        assert_eq!(fs::read(path).unwrap(), previous);
        assert_eq!(
            runtime
                .select_policy("GLOBAL", "Edge")
                .await
                .unwrap()
                .selected_policies["GLOBAL"],
            "Edge"
        );
        server.await.unwrap();
        runtime.stop_engine().await.unwrap();
    }

    #[tokio::test]
    async fn delay_samples_dedupe_and_do_not_survive_engine_stop() {
        let data = tempfile::tempdir().unwrap();
        let profile = "[Proxy Group]\nMain = select, DIRECT, DIRECT\n[Rule]\nFINAL,Main";
        let (runtime, driver) =
            process_runtime(data.path(), profile, Arc::new(TestProxy::default()));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        runtime.state.write().controller_addr = server.local_addr().unwrap().to_string();
        set_test_child(&runtime, &driver, fake_running_child()).await;
        runtime
            .supervisor
            .lock()
            .await
            .active_outbound_tags
            .push("DIRECT".to_owned());
        let test = {
            let runtime = runtime.clone();
            tokio::spawn(async move { runtime.test_group_delays("Main").await })
        };
        let (stream, headers) = request(&server).await;
        assert!(headers.starts_with("get /proxies/direct/delay?"));
        assert!(runtime
            .test_group_delays("Main")
            .await
            .unwrap_err()
            .to_string()
            .contains("正在测速"));
        runtime.stop_engine().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), test)
            .await
            .unwrap();
        assert!(result.unwrap().unwrap().is_empty());
        drop(stream);
        assert!(runtime.telemetry_snapshot().node_delays_ms.is_empty());
        runtime
            .telemetry
            .record_node_delay("DIRECT".into(), Some(123));
        runtime
            .save_and_apply_profile("next", profile)
            .await
            .unwrap();
        assert!(runtime.telemetry_snapshot().node_delays_ms.is_empty());
    }

    #[test]
    fn controller_addresses_must_be_loopback() {
        for address in ["127.0.0.2:19090", "[::1]:19090"] {
            assert_eq!(controller_address(Some(address.into())).unwrap(), address);
        }
        for address in [
            "0.0.0.0:0",
            "[::]:0",
            "192.0.2.1:19090",
            "[2001:db8::1]:19090",
        ] {
            let error = controller_address(Some(address.into())).unwrap_err();
            assert!(error.to_string().contains("must be loopback"));
        }
    }

    #[tokio::test]
    async fn mitm_initial_fallback_yields_to_profiles_and_persisted_choices() {
        let data = tempfile::tempdir().unwrap();
        let open = || {
            let platform = Arc::new(TestProxy::default());
            let driver = Arc::new(ProcessKernelDriver::new(
                data.path().into(),
                platform.clone(),
            ));
            SurgeRuntime::with_initial_settings(
                data.path().into(),
                "[Rule]\nFINAL,DIRECT",
                SurgeRuntimeOptions::default(),
                platform,
                driver,
                false,
                Some(false),
            )
            .unwrap()
        };
        let runtime = open();
        assert!(!runtime.status().await.mitm.enabled);
        fs::write(
            data.path().join("profiles/secure.conf"),
            "[MITM]\nenable = true\n[Rule]\nFINAL,DIRECT",
        )
        .unwrap();
        runtime.switch_profile("secure.conf").await.unwrap();
        assert!(runtime.status().await.mitm.enabled);
        runtime.set_mitm_enabled(true).await.unwrap();
        drop(runtime);

        let restarted = open();
        assert!(restarted.status().await.mitm.enabled);
        restarted.set_mitm_enabled(false).await.unwrap();
        drop(restarted);

        let restarted = open();
        restarted.switch_profile("secure.conf").await.unwrap();
        assert!(!restarted.status().await.mitm.enabled);
    }

    #[tokio::test]
    async fn failed_outbound_reload_restores_previous_mode() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, driver) = runtime_with_test_proxy(data.path());
        runtime
            .set_outbound_mode(OutboundMode::Direct)
            .await
            .unwrap();
        set_test_child(&runtime, &driver, fake_running_child()).await;
        assert!(runtime
            .set_outbound_mode(OutboundMode::Global)
            .await
            .is_err());
        assert_eq!(runtime.status().await.outbound_mode, OutboundMode::Direct);
        runtime.stop_engine_internal(false).await.unwrap();
    }

    #[tokio::test]
    async fn failed_restart_restores_previous_config_and_keeps_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, driver) = runtime_with_test_proxy(data.path());
        let config_path = data.path().join("sing-box.generated.json");
        let previous = r#"{"previous":true}"#;
        fs::write(&config_path, previous).unwrap();
        {
            let mut supervisor = runtime.supervisor.lock().await;
            driver.set_child(fake_running_child());
            supervisor.engine_active = true;
            supervisor.config_json = Some(previous.to_owned());
            supervisor.mixed_port = Some(16552);
            supervisor.tun_fd = Some(5);
            supervisor.active_outbound_tags = vec!["Previous".into()];
        }
        let plan = compile_to_singbox(
            &runtime.state.read().parsed_conf,
            &CompileOptions::default(),
        );
        driver.set_run_command(move |path| {
            if fs::read_to_string(path).unwrap() == previous {
                fake_running_command()
            } else {
                singbox_command(&path.with_extension("missing-executable"))
            }
        });
        let result = runtime.run_checked(&plan, "{}", None, None, None).await;
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(config_path).unwrap(), previous);
        assert!(runtime.engine_is_running().await);
        let supervisor = runtime.supervisor.lock().await;
        assert_eq!(supervisor.mixed_port, Some(16552));
        assert_eq!(supervisor.tun_fd, Some(5));
        assert_eq!(supervisor.active_outbound_tags, ["Previous"]);
        assert!(runtime.platform.get_system_proxy().unwrap().enabled);
        drop(supervisor);
        runtime.stop_engine_internal(false).await.unwrap();
    }

    #[tokio::test]
    async fn failed_start_and_failed_rollback_disable_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, driver) = runtime_with_test_proxy(data.path());
        let config_path = data.path().join("sing-box.generated.json");
        let plan = compile_to_singbox(
            &runtime.state.read().parsed_conf,
            &CompileOptions::default(),
        );
        driver.set_run_command(|path| singbox_command(&path.with_extension("missing-executable")));
        assert!(runtime
            .run_checked(&plan, "{}", None, None, None)
            .await
            .is_err());
        assert!(!runtime.platform.get_system_proxy().unwrap().enabled);

        let previous = r#"{"previous":true}"#;
        fs::write(&config_path, previous).unwrap();
        set_test_child(&runtime, &driver, fake_running_child()).await;
        runtime.supervisor.lock().await.config_json = Some(previous.to_owned());
        own_test_proxy(&runtime);
        runtime.telemetry.record_traffic_rate(100, 100);
        assert!(runtime
            .run_checked(&plan, "{}", None, None, None)
            .await
            .is_err());
        assert!(!runtime.platform.get_system_proxy().unwrap().enabled);
        assert!(!runtime.engine_is_running().await);
        assert_eq!(runtime.telemetry_snapshot().upload_bps, 0);
    }

    #[tokio::test]
    async fn status_clears_dead_child_and_disables_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, driver) = runtime_with_test_proxy(data.path());
        let mut child = immediately_exiting_command().spawn().unwrap();
        child.wait().await.unwrap();
        {
            let mut supervisor = runtime.supervisor.lock().await;
            driver.set_child(child);
            supervisor.engine_active = true;
            supervisor.mixed_port = Some(6152);
            supervisor.tun_fd = Some(5);
            supervisor.active_outbound_tags = vec!["Previous".into()];
        }
        runtime.telemetry.record_traffic_rate(100, 100);
        let status = runtime.status().await;
        assert!(!status.engine_running);
        assert!(!status.system_proxy.enabled);
        assert!(status.last_error.is_some());
        assert_eq!(runtime.telemetry_snapshot().upload_bps, 0);
        let supervisor = runtime.supervisor.lock().await;
        assert!(!supervisor.engine_active);
        assert!(driver.child_pid().is_none());
        assert!(supervisor.mixed_port.is_none());
        assert!(supervisor.tun_fd.is_none());
        assert!(supervisor.active_outbound_tags.is_empty());
    }

    #[tokio::test]
    async fn profile_switch_requires_conf_and_rejects_file_symlinks() {
        let data = tempfile::tempdir().unwrap();
        let (runtime, _) = process_runtime(
            data.path(),
            "[Rule]\nFINAL,DIRECT",
            Arc::new(TestProxy::default()),
        );
        let target = data.path().join("target.conf");
        fs::write(&target, "[Rule]\nFINAL,REJECT").unwrap();
        let profiles = data.path().join("profiles");
        fs::write(profiles.join("other.txt"), "[Rule]\nFINAL,REJECT").unwrap();
        assert!(runtime.switch_profile("other.txt").await.is_err());
        let link = profiles.join("linked.conf");
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&target, &link);
        #[cfg(any(unix, windows))]
        match created {
            Ok(()) => {
                assert!(runtime.switch_profile("linked.conf").await.is_err());
                assert!(runtime.delete_profile("linked.conf").await.is_err());
                assert!(runtime
                    .save_and_apply_profile("linked.conf", "")
                    .await
                    .is_err());
            }
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(1314) => {}
            Err(error) => panic!("{error}"),
        }
    }

    #[tokio::test]
    async fn profile_save_and_switch_reject_paths() {
        let data = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().into(), "[Rule]\nFINAL,DIRECT").unwrap();
        let outside = data.path().join("outside.conf");
        fs::write(&outside, "[Rule]\nFINAL,REJECT").unwrap();
        for name in [
            "../outside.conf",
            "..\\outside.conf",
            "nested/default.conf",
            "nested\\default.conf",
            "default.conf:stream",
        ] {
            assert!(
                runtime
                    .save_and_apply_profile(name, "[Rule]\nFINAL,DIRECT")
                    .await
                    .is_err(),
                "{name}"
            );
            assert!(runtime.switch_profile(name).await.is_err(), "{name}");
        }
        assert_eq!(fs::read_to_string(outside).unwrap(), "[Rule]\nFINAL,REJECT");
    }

    fn sidecar(data_dir: &Path, url: &str) -> serde_json::Value {
        let path = ruleset::remote_ruleset_dir(data_dir)
            .join(format!("{}.meta.json", ruleset::ruleset_tag_for_url(url)));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn serializes_external_event_fields_for_ipc() {
        let revision = serde_json::to_value(RuntimeEvent::ProfileRevisionChanged {
            profile_revision: 3,
            active_profile_name: "default.conf".to_string(),
            reason: "external-resources".to_string(),
        })
        .unwrap();
        assert_eq!(
            revision,
            serde_json::json!({
                "type": "profileRevisionChanged", "profileRevision": 3,
                "activeProfileName": "default.conf", "reason": "external-resources"
            })
        );
        let update = serde_json::to_value(RuntimeEvent::ExternalResourcesUpdated {
            snapshot: ExternalResourcesSnapshot::default(),
            result: Some(empty_refresh_result(
                ExternalResourceRefreshTrigger::ManualSingle,
            )),
        })
        .unwrap();
        assert_eq!(update["type"], "externalResourcesUpdated");
        assert_eq!(update["result"]["trigger"], "manual-single");
        assert_eq!(update["result"]["checkedCount"], 0);
        let progress = serde_json::to_value(RuntimeEvent::ExternalResourcesUpdated {
            snapshot: ExternalResourcesSnapshot::default(),
            result: None,
        })
        .unwrap();
        assert_eq!(progress.get("result"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn compiled_preview_redacts_credentials_and_keeps_nonsecret_options() {
        let generated = serde_json::json!({
            "outbounds": [
                {"type": "ssh", "private_key": "pem", "private_key_passphrase": "fixture", "user": "remote-user"},
                {"type": "direct"},
                {"type": "hysteria2", "password": "tunnel-password", "obfs": {"type": "salamander", "password": "obfs-password"}},
                {"type": "vless", "uuid": "client-uuid", "tls": {"reality": {"short_id": "short", "public_key": "public"}}},
                {"type": "vmess", "transport": {"headers": {"Host": "example.org", "Authorization": "auth-value"}}}
            ],
            "endpoints": [{"type": "wireguard", "private_key": "private",
                "peers": [{"pre_shared_key": "psk", "public_key": "public"}, {"public_key": "public-other"}]}]
        });
        let mut preview = generated.clone();
        redact_compiled_private_keys(&mut preview);
        assert_eq!(
            preview,
            serde_json::json!({
                "outbounds": [
                    {"type": "ssh", "private_key": "<redacted>", "private_key_passphrase": "<redacted>", "user": "<redacted>"},
                    {"type": "direct"},
                    {"type": "hysteria2", "password": "<redacted>", "obfs": {"type": "salamander", "password": "<redacted>"}},
                    {"type": "vless", "uuid": "<redacted>", "tls": {"reality": {"short_id": "<redacted>", "public_key": "public"}}},
                    {"type": "vmess", "transport": {"headers": {"Host": "example.org", "Authorization": "<redacted>"}}}
                ],
                "endpoints": [{"type": "wireguard", "private_key": "<redacted>",
                    "peers": [{"pre_shared_key": "<redacted>", "public_key": "public"}, {"public_key": "public-other"}]}]
            })
        );
        assert_eq!(generated["endpoints"][0]["private_key"], "private");
        assert_eq!(generated["outbounds"][0]["private_key"], "pem");
    }

    #[test]
    fn profile_summary_retains_proxy_display_params_and_keeps_real_credentials_for_the_engine() {
        let data = tempfile::tempdir().unwrap();
        let profile = "[Proxy]\nHop = hy2, hop.example, password=profile-fixture, port-hopping=443, sni=cover.example\nTunnel = wireguard, section-name=Office";
        let runtime = SurgeRuntime::new(data.path().into(), profile).unwrap();
        let summary = runtime.current_profile_summary();
        assert_eq!(summary.parsed.proxies[0].params["port-hopping"], "443");
        assert_eq!(summary.parsed.proxies[0].params["sni"], "cover.example");
        assert_eq!(summary.parsed.proxies[1].params["section-name"], "Office");
        assert!(!summary.parsed.proxies[0].params.contains_key("password"));
        assert!(!summary.compiled_singbox_json.contains("profile-fixture"));
        assert!(summary.compiled_singbox_json.contains("<redacted>"));

        let guard = runtime.state.read();
        assert_eq!(
            guard.parsed_conf.proxies[0].params["password"],
            "profile-fixture"
        );
        let plan = compile_to_singbox(&guard.parsed_conf, &CompileOptions::default());
        assert!(plan.config_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| { node["tag"] == "Hop" && node["password"] == "profile-fixture" }));
    }

    #[tokio::test]
    async fn masks_imported_ca_in_profile_ipc_and_preserves_it_when_saving_edits() {
        let data = tempfile::tempdir().unwrap();
        let profile = "\u{feff}[mItM] ; imported\r\n  CA-P12 = first-p12\r\n\
                       ca-p12 = second-p12\r\nca-passphrase = \"private # pass\" # keep comment\r\n\
                       hostname=before.example\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let runtime = SurgeRuntime::new(data.path().into(), profile).unwrap();
        let summary = runtime.current_profile_summary();
        let ipc = serde_json::to_value(&summary).unwrap();
        assert!(ipc["parsed"]["mitm"]["hasCaP12"].as_bool().unwrap());
        assert!(ipc["parsed"]["mitm"]["hasCaPassphrase"].as_bool().unwrap());
        for secret in ["first-p12", "second-p12", "private # pass"] {
            assert!(!ipc.to_string().contains(secret));
        }
        assert!(summary.raw_content.contains("  CA-P12 = <redacted:1>\r\n"));
        assert!(summary.raw_content.contains("ca-p12 = <redacted:2>\r\n"));
        assert!(summary
            .raw_content
            .contains("ca-passphrase = <redacted:1> # keep comment\r\n"));
        let edited = summary
            .raw_content
            .replace("before.example", "after.example");
        let updated = runtime
            .save_and_apply_profile("copy.conf", &edited)
            .await
            .unwrap();
        let path = data.path().join("profiles/copy.conf");
        let saved = profile.replace("before.example", "after.example");
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
        assert_eq!(updated.raw_content, edited);
        assert_eq!(updated.parsed.mitm.ca_p12.as_deref(), Some("second-p12"));
        assert!(runtime
            .save_and_apply_profile("copy.conf", &edited.replace("<redacted:2>", "<redacted:3>"))
            .await
            .is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }

    #[tokio::test]
    async fn uses_etag_and_last_modified_and_ignores_comment_only_changes() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let url = format!("{origin}/rules.list?target=surge&ver=4&udp=1");
        let profile = format!("[Rule]\nRULE-SET,{url},REJECT\nFINAL,DIRECT");
        let (runtime, driver) = process_runtime(data.path(), &profile, default_platform_hooks());
        let mut events = runtime.subscribe_events();
        let server = tokio::spawn(async move {
            let (stream, initial) = request(&listener).await;
            assert!(!initial.contains("if-none-match:"));
            reply(
                stream,
                "200 OK",
                "ETag: W/\"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                "# first timestamp\nDOMAIN,remote.example",
            )
            .await;
            let (stream, conditional) = request(&listener).await;
            assert!(conditional.contains("if-none-match: w/\"v1\""));
            assert!(conditional.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"));
            reply(stream, "304 Not Modified", "ETag: \"v1\"\r\n", "").await;
            let (stream, after_304) = request(&listener).await;
            assert!(after_304.contains("if-none-match: \"v1\""));
            assert!(after_304.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v2\"\r\n",
                "# changed timestamp\nDOMAIN,remote.example\n",
            )
            .await;
            let (stream, missing) = request(&listener).await;
            assert!(!missing.contains("if-none-match:"));
            assert!(!missing.contains("if-modified-since:"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v3\"\r\n",
                "DOMAIN,remote.example",
            )
            .await;
            let (stream, corrupt) = request(&listener).await;
            assert!(!corrupt.contains("if-none-match:"));
            assert!(!corrupt.contains("if-modified-since:"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v4\"\r\n",
                "DOMAIN,remote.example",
            )
            .await;
            let (stream, forced) = request(&listener).await;
            assert!(!forced.contains("if-none-match:"));
            reply(stream, "200 OK", "", "DOMAIN,remote.example").await;
        });
        let first = refresh(&runtime, false).await;
        assert_eq!(
            (first.updated_count, first.profile_revision, first.reloaded),
            (1, 2, false)
        );
        let first_item = &first.snapshot.items[0];
        let first_updated = first_item.last_updated_at;
        assert_eq!(first_item.entry_count, Some(1));
        assert_eq!(first_item.entry_breakdown.as_ref().unwrap().domains, 1);
        assert!(first_item.has_etag);
        assert!(first_item.etag_hint.as_ref().unwrap().len() <= 16);
        let first_meta = sidecar(data.path(), &url);
        let active = first_meta["active_canonical_sha256"].as_str().unwrap();
        assert_eq!(active.len(), 64);
        let path = runtime.state.read().remote_ruleset_paths[&url].clone();
        let initial_file = fs::read(&path).unwrap();
        let initial_modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains(&active[..12]));
        let mut revision_seen = false;
        let mut completion_seen = false;
        while let Ok(event) = events.try_recv() {
            match event {
                RuntimeEvent::ProfileRevisionChanged {
                    profile_revision: 2,
                    ..
                } => revision_seen = true,
                RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } => completion_seen |= result.checked_count == 1,
                _ => {}
            }
        }
        assert!(revision_seen && completion_seen);
        let child = fake_running_child();
        let pid = child.id();
        set_test_child(&runtime, &driver, child).await;
        let unchanged = refresh(&runtime, false).await;
        assert_eq!(
            (
                unchanged.not_modified_count,
                unchanged.profile_revision,
                unchanged.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(fs::read(&path).unwrap(), initial_file);
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            initial_modified
        );
        let comment_changed = refresh(&runtime, false).await;
        assert_eq!(
            (
                comment_changed.updated_count,
                comment_changed.profile_revision,
                comment_changed.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(
            comment_changed.snapshot.items[0].last_updated_at,
            first_updated
        );
        assert_eq!(driver.child_pid(), pid);
        let meta = sidecar(data.path(), &url);
        assert_eq!(meta["active_canonical_sha256"], active);
        assert_eq!(meta["etag"], "\"v2\"");
        assert_eq!(fs::read(&path).unwrap(), initial_file);
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            initial_modified
        );

        fs::remove_file(&path).unwrap();
        let restored = refresh(&runtime, false).await;
        assert!(restored.snapshot.items[0].has_valid_cache);
        assert_eq!(restored.profile_revision, 2);
        assert!(path.is_file());
        fs::write(&path, "corrupt").unwrap();
        let repaired = refresh(&runtime, false).await;
        assert_eq!(
            (
                repaired.updated_count,
                repaired.profile_revision,
                repaired.reloaded
            ),
            (1, 2, false)
        );
        let forced = refresh(&runtime, true).await;
        assert_eq!(forced.updated_count, 1);
        assert_eq!(driver.child_pid(), pid);
        assert_eq!(
            runtime
                .test_rule(RuleEvalInput {
                    url_or_host: "remote.example".into(),
                    ..Default::default()
                })
                .final_leaf_policy,
            "REJECT"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn preserves_cached_policy_path_when_foreign_payloads_arrive_and_redacts_metadata() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let authority = origin.trim_start_matches("http://");
        let url = format!("http://private-user:user-pass@{authority}/sub/shortkey/p.list?token=query-secret#fragment-secret");
        let profile = format!("[Proxy Group]\nSubscription = select, policy-path={url}, update-interval=1200\nShared = select, policy-path={url}\n[Rule]\nFINAL,Subscription");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = request(&listener).await;
            reply(
                stream,
                "200 OK",
                "ETag: \"query-secret\"\r\n",
                "Edge = trojan, edge.example, 443, password=node-password-999",
            )
            .await;
            let (stream, headers) = request(&listener).await;
            assert!(!headers.contains("if-none-match:"));
            reply(
                stream,
                "200 OK",
                "",
                "<html>\nFake = socks5, fake.example, 1080\n</html>",
            )
            .await;
            for (status, body) in [
                ("200 OK", "proxies:\nFake = socks5, fake.example, 1080"),
                (
                    "500 Internal Server Error",
                    "private-user query-secret node-password-999",
                ),
                ("200 OK", "# empty list"),
            ] {
                let (stream, _) = request(&listener).await;
                reply(stream, status, "", body).await;
            }
        });
        let first = runtime
            .refresh_external_resources(
                RefreshFilter::Kinds(vec![ExternalResourceKind::PolicyPath]),
                false,
                ExternalResourceRefreshTrigger::ManualKind,
            )
            .await;
        let item = &first.snapshot.items[0];
        assert_eq!(item.kind, ExternalResourceKind::PolicyPath);
        assert_eq!(item.associated_groups, ["Subscription", "Shared"]);
        assert_eq!(item.reference_count, 2);
        assert_eq!(item.update_interval_secs, 1200);
        assert_eq!(item.entry_count, Some(1));
        assert!(item.display_label.contains("•••"));
        assert_eq!(runtime.current_profile_summary().parsed.proxies.len(), 1);
        let cache_dir = data.path().join("subscriptions").join("policy-path");
        let meta_path = cache_dir.join(format!("{}.meta.json", item.id));
        let initial_meta: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        for (failures, backoff, http_status) in
            [(1, 60, 200), (2, 300, 200), (3, 900, 500), (4, 1200, 200)]
        {
            let invalid = runtime
                .refresh_external_resources(
                    RefreshFilter::ResourceId(item.id.clone()),
                    false,
                    ExternalResourceRefreshTrigger::ManualSingle,
                )
                .await;
            assert_eq!(
                (
                    invalid.fallback_count,
                    invalid.profile_revision,
                    invalid.error_count
                ),
                (1, 2, 0)
            );
            assert_eq!(
                invalid.snapshot.items[0].status,
                ExternalResourceSyncStatus::StaleFallback
            );
            let item = &invalid.snapshot.items[0];
            assert_eq!(item.http_status, Some(http_status));
            assert_eq!(
                (item.next_check_at.unwrap() - item.last_checked_at.unwrap()).num_seconds(),
                backoff
            );
            assert_eq!(
                runtime.current_profile_summary().parsed.proxy_groups[0].proxies,
                ["Edge"]
            );
            let current = fs::read_to_string(&meta_path).unwrap();
            let meta: serde_json::Value = serde_json::from_str(&current).unwrap();
            assert_eq!(meta["consecutive_failures"], failures);
            assert_eq!(
                meta["active_canonical_sha256"],
                initial_meta["active_canonical_sha256"]
            );
            let output = serde_json::to_string(&invalid).unwrap() + &current;
            for secret in [
                "private-user",
                "user-pass",
                "shortkey",
                "query-secret",
                "fragment-secret",
                "node-password-999",
            ] {
                assert!(!output.contains(secret));
            }
        }
        assert_eq!(fs::read_dir(&cache_dir).unwrap().count(), 2);
        drop(runtime);
        let reopened = SurgeRuntime::new(data.path().into(), "").unwrap();
        assert_eq!(
            reopened.current_profile_summary().parsed.proxy_groups[0].proxies,
            ["Edge"]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn profile_switch_cancels_requests_and_removes_uncommitted_payloads() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Rule]\nRULE-SET,{origin}/quick,DIRECT\nRULE-SET,{origin}/waiting,DIRECT\nFINAL,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        fs::write(
            data.path().join("profiles/next.conf"),
            "[Rule]\nFINAL,REJECT",
        )
        .unwrap();
        let job = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { refresh(&runtime, false).await })
        };
        let mut pending = None;
        for _ in 0..2 {
            let (stream, headers) = request(&listener).await;
            if headers.starts_with("get /quick ") {
                reply(stream, "200 OK", "", "DOMAIN,ready.example").await;
            } else {
                pending = Some(stream);
            }
        }
        let cachedir = ruleset::remote_ruleset_dir(data.path());
        tokio::time::timeout(Duration::from_secs(3), async {
            while fs::read_dir(&cachedir).map_or(true, |entries| entries.count() == 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let switched = runtime.switch_profile("next.conf").await.unwrap();
        assert_eq!(switched.profile_revision, 2);
        let result = tokio::time::timeout(Duration::from_secs(3), job)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.checked_count, 0);
        assert!(!result.snapshot.syncing);
        assert!(result.snapshot.items.is_empty());
        assert_eq!(fs::read_dir(cachedir).unwrap().count(), 0);
        assert!(
            tokio::time::timeout(Duration::from_secs(3), pending.unwrap().read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn stopped_engine_stays_stopped_and_preferred_subscription_member_returns() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Proxy Group]\nSubscribed = select, policy-path={origin}/nodes\n[Rule]\nFINAL,Subscribed");
        let (runtime, driver) = process_runtime(
            data.path(),
            &profile,
            Arc::new(crate::AndroidPlatformHooks::new(None)),
        );
        runtime.select_policy("Subscribed", "Edge").await.unwrap();
        let store = data.path().join(SELECTED_POLICIES_FILE);
        let preferred = fs::read(&store).unwrap();
        assert_eq!(
            runtime.state.read().selected_policies["Subscribed"],
            "DIRECT"
        );
        set_test_child(&runtime, &driver, fake_running_child()).await;
        let job = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { refresh(&runtime, false).await })
        };
        let (stream, _) = request(&listener).await;
        let stopped = tokio::time::timeout(Duration::from_secs(3), runtime.stop_engine())
            .await
            .unwrap()
            .unwrap();
        assert!(!stopped.engine_running);
        reply(stream, "200 OK", "", "Edge = socks5, edge.example, 1080").await;
        let result = job.await.unwrap();
        assert_eq!(
            (
                result.updated_count,
                result.profile_revision,
                result.reloaded
            ),
            (1, 2, false)
        );
        assert!(!runtime.supervisor.lock().await.engine_active);
        assert!(driver.child_pid().is_none());
        assert_eq!(runtime.state.read().selected_policies["Subscribed"], "Edge");
        assert_eq!(fs::read(store).unwrap(), preferred);
    }

    #[tokio::test]
    async fn failed_singbox_check_rolls_back_active_payload_and_keeps_process() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let url = format!("{origin}/rule.list");
        let profile = format!("[Rule]\nRULE-SET,{url},REJECT\nFINAL,DIRECT");
        let (runtime, driver) = process_runtime(data.path(), &profile, default_platform_hooks());
        let server = tokio::spawn(async move {
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,old.example").await;
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,new.example").await;
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,after-stop.example").await;
        });
        assert_eq!(refresh(&runtime, false).await.profile_revision, 2);
        let meta = sidecar(data.path(), &url);
        let bin_dir = crate::installer::managed_bin_dir(data.path());
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        // Libtest rejects the sing-box check arguments and exits with a failure status.
        fs::copy(std::env::current_exe().unwrap(), &bin).unwrap();
        let child = fake_running_child();
        let pid = child.id();
        set_test_child(&runtime, &driver, child).await;
        let result = refresh(&runtime, false).await;
        assert_eq!(
            (
                result.fallback_count,
                result.profile_revision,
                result.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(
            result.reload_error.as_deref(),
            Some(CacheError::CheckFailed.message())
        );
        assert_eq!(
            sidecar(data.path(), &url)["active_canonical_sha256"],
            meta["active_canonical_sha256"]
        );
        assert_eq!(driver.child_pid(), pid);
        let cached = runtime.state.read().cached_rulesets.clone();
        assert!(cached[&url].domains.contains("old.example"));
        assert_eq!(
            fs::read_dir(ruleset::remote_ruleset_dir(data.path()))
                .unwrap()
                .count(),
            2
        );
        assert!(fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .all(|file| !file
                .file_name()
                .to_string_lossy()
                .starts_with("sing-box.candidate.")));
        runtime.stop_engine_internal(false).await.unwrap();
        let committed = refresh(&runtime, false).await;
        assert_eq!(
            (committed.updated_count, committed.profile_revision),
            (1, 3)
        );
        assert_eq!(
            runtime.state.read().cached_rulesets[&url].domains,
            ["after-stop.example".to_owned()].into()
        );
        assert_ne!(
            sidecar(data.path(), &url)["active_canonical_sha256"],
            meta["active_canonical_sha256"]
        );
        assert_eq!(
            fs::read_dir(ruleset::remote_ruleset_dir(data.path()))
                .unwrap()
                .count(),
            2
        );
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    async fn real_kernel_resolves_exact_and_wildcard_static_hosts() {
        let data = tempfile::tempdir().unwrap();
        let bin_dir = crate::installer::managed_bin_dir(data.path());
        fs::create_dir_all(&bin_dir).unwrap();
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").unwrap();
        let bin = bin_dir.join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        if fs::hard_link(&binary, &bin).is_err() {
            fs::copy(&binary, &bin).unwrap();
        }

        let (origin, _) = listener().await;
        let upstream_port = origin.local_addr().unwrap().port();
        let mixed = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks = TcpListener::bind("127.0.0.1:0").unwrap();
        let controller = TcpListener::bind("127.0.0.1:0").unwrap();
        let mixed_addr = mixed.local_addr().unwrap();
        let controller_addr = controller.local_addr().unwrap();
        let conf = format!(
            "[General]\nhttp-listen={mixed_addr}\nsocks5-listen={}\n\
             [Host]\nexact.example.test=127.0.0.1\n*.example.test=127.0.0.2\n*.wild.example.test=127.0.0.1\n\
             [Rule]\nIP-CIDR,127.0.0.1/32,DIRECT\nFINAL,REJECT",
            socks.local_addr().unwrap(),
        );
        let (runtime, _) = process_runtime(data.path(), &conf, Arc::new(TestProxy::default()));
        runtime.state.write().controller_addr = controller_addr.to_string();
        drop((mixed, socks, controller));
        let server = tokio::spawn(async move {
            for path in ["/exact", "/wildcard"] {
                let (stream, headers) = request(&origin).await;
                assert!(headers.starts_with(&format!("get {path} ")), "{headers}");
                reply(stream, "200 OK", "", path).await;
            }
        });
        assert!(runtime.start_engine().await.unwrap().engine_running);
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("http://{mixed_addr}")).unwrap())
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        for (host, path) in [
            ("exact.example.test", "/exact"),
            ("name.wild.example.test", "/wildcard"),
        ] {
            let response = client
                .get(format!("http://{host}:{upstream_port}{path}"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            assert_eq!(response.text().await.unwrap(), path);
        }
        server.await.unwrap();
        runtime.stop_engine().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    async fn real_kernel_reloads_after_check_and_reuses_etag() {
        let data = tempfile::tempdir().unwrap();
        let bin_dir = crate::installer::managed_bin_dir(data.path());
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        fs::copy(
            std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary"),
            bin,
        )
        .unwrap();
        let (listener, origin) = listener().await;
        let ports: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let (mixed, socks, controller) = (
            ports[0].local_addr().unwrap(),
            ports[1].local_addr().unwrap(),
            ports[2].local_addr().unwrap(),
        );
        let config = format!(
            "[General]\nhttp-listen={mixed}\nsocks5-listen={socks}\n\
             [Proxy Group]\nNodes = select, policy-path={origin}/nodes\n\
             [Rule]\nDOMAIN-SET,{origin}/rules,REJECT\nFINAL,Nodes"
        );
        let (runtime, driver) =
            process_runtime(data.path(), &config, Arc::new(TestProxy::default()));
        runtime.state.write().controller_addr = controller.to_string();
        let mut events = runtime.subscribe_events();
        drop(ports);
        let server = tokio::spawn(async move {
            for attempt in 0..if cfg!(windows) { 6 } else { 4 } {
                let (stream, headers) = request(&listener).await;
                let nodes = headers.starts_with("get /nodes ");
                let etag = if nodes { "nodes1" } else { "rules1" };
                if attempt < 2 {
                    let body = if nodes {
                        "Edge = socks5, example.com, 1080"
                    } else {
                        "deny.example"
                    };
                    reply(stream, "200 OK", &format!("ETag: \"{etag}\"\r\n"), body).await;
                } else if attempt < 4 {
                    assert!(headers.contains(&format!("if-none-match: \"{etag}\"")));
                    reply(stream, "304 Not Modified", "", "").await;
                } else {
                    assert!(!headers.contains("if-none-match:"));
                    let body = if nodes {
                        "Edge = socks5, example.com, 1080"
                    } else {
                        "replacement.example"
                    };
                    reply(stream, "200 OK", "ETag: \"replacement\"\r\n", body).await;
                }
            }
        });
        runtime.start_engine().await.unwrap();
        let startup = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } = events.recv().await.unwrap()
                {
                    break result;
                }
            }
        })
        .await
        .unwrap();
        assert!(startup.reloaded, "{startup:?}");
        assert_eq!(
            (
                startup.trigger,
                startup.updated_count,
                startup.profile_revision
            ),
            (ExternalResourceRefreshTrigger::Startup, 2, 2)
        );
        assert!(runtime.status().await.engine_running);
        let generated: serde_json::Value =
            serde_json::from_slice(&fs::read(data.path().join("sing-box.generated.json")).unwrap())
                .unwrap();
        let ruleset_path = generated["route"]["rule_set"][0]["path"].as_str().unwrap();
        assert_eq!(
            ruleset::read_ruleset_json(&fs::read(ruleset_path).unwrap())
                .unwrap()
                .domains,
            ["deny.example"]
        );
        let summary = runtime.current_profile_summary();
        assert_eq!(summary.profile_revision, startup.profile_revision);
        let preview: serde_json::Value =
            serde_json::from_str(&summary.compiled_singbox_json).unwrap();
        assert_eq!(preview["experimental"]["clash_api"]["secret"], "<redacted>");
        let mut expected_preview = generated.clone();
        expected_preview["experimental"]["clash_api"]["secret"] = serde_json::json!("<redacted>");
        assert_eq!(preview, expected_preview);
        assert_eq!(
            runtime
                .test_rule(RuleEvalInput {
                    url_or_host: "deny.example".into(),
                    ..Default::default()
                })
                .final_leaf_policy,
            "REJECT"
        );
        let pid = driver.child_pid();
        let conditional = refresh(&runtime, false).await;
        assert_eq!(
            (
                conditional.not_modified_count,
                conditional.profile_revision,
                conditional.reloaded
            ),
            (2, 2, false)
        );
        assert_eq!(driver.child_pid(), pid);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let config_path = data.path().join("sing-box.generated.json");
            let rules_url = format!("{origin}/rules");
            let previous_meta = sidecar(data.path(), &rules_url);
            let previous_config = fs::read(&config_path).unwrap();
            own_test_proxy(&runtime);
            // Allow the old config to be read while preventing atomic replacement.
            let locked_config = fs::OpenOptions::new()
                .read(true)
                .share_mode(0x1)
                .open(&config_path)
                .unwrap();
            let failed = refresh(&runtime, true).await;
            drop(locked_config);
            assert_eq!(
                failed.reload_error.as_deref(),
                Some(CacheError::ReloadFailed.message())
            );
            assert_eq!(
                (
                    failed.updated_count,
                    failed.fallback_count,
                    failed.profile_revision
                ),
                (1, 1, startup.profile_revision)
            );
            assert!(failed.snapshot.items.iter().any(|item| {
                item.kind == ExternalResourceKind::DomainSet
                    && item.status == ExternalResourceSyncStatus::StaleFallback
            }));
            let restored = runtime.status().await;
            assert!(restored.engine_running);
            assert!(restored.system_proxy.enabled);
            assert_eq!(fs::read(config_path).unwrap(), previous_config);
            assert!(Path::new(ruleset_path).is_file());
            assert_eq!(
                sidecar(data.path(), &rules_url)["active_canonical_sha256"],
                previous_meta["active_canonical_sha256"]
            );
            assert_eq!(
                runtime
                    .test_rule(RuleEvalInput {
                        url_or_host: "deny.example".into(),
                        ..Default::default()
                    })
                    .final_leaf_policy,
                "REJECT"
            );
        }
        let ports = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let next_mixed = ports.local_addr().unwrap();
        let changed = config
            .replace(
                &format!("http-listen={mixed}"),
                &format!("http-listen={next_mixed}"),
            )
            .replace("[General]", "[General]\nskip-proxy=*.guard.test");
        drop(ports);
        runtime.set_system_proxy(true).await.unwrap();
        runtime
            .save_and_apply_profile("changed", &changed)
            .await
            .unwrap();
        let proxy = runtime.platform.get_system_proxy().unwrap();
        assert_eq!(proxy.server, next_mixed.to_string());
        assert_eq!(proxy.bypass, "*.guard.test");
        let stopped = runtime.stop_engine().await.unwrap();
        assert!(!stopped.engine_running);
        assert!(!stopped.system_proxy.enabled);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn background_updater_is_idempotent_and_shutdown_cancels_inflight_request() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Rule]\nDOMAIN-SET,{origin}/domains,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let mut events = runtime.subscribe_events();
        assert_eq!(
            runtime.external_resources_status().summary.uncached_count,
            1
        );
        runtime.start_background_updater();
        runtime.start_background_updater();
        let (mut stream, _) = request(&listener).await;
        assert!(runtime.external_resources_status().syncing);
        runtime.shutdown_background_updater();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        runtime.start_background_updater();
        let (stream, _) = request(&listener).await;
        reply(stream, "200 OK", "", ".ready.example").await;
        let completed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } = events.recv().await.unwrap()
                {
                    break result;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            completed.trigger,
            ExternalResourceRefreshTrigger::Background
        );
        assert_eq!(completed.updated_count, 1);
        assert!(completed.snapshot.items[0].next_check_at.is_some());
        assert!(!completed.snapshot.syncing);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        runtime.shutdown_background_updater();
    }

    #[tokio::test]
    async fn dropping_runtime_closes_background_connection() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let config = format!("[Rule]\nDOMAIN-SET,{origin}/domains,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &config).unwrap();
        let weak = Arc::downgrade(&runtime);
        runtime.start_background_updater();
        let (mut stream, _) = request(&listener).await;
        drop(runtime);
        assert!(weak.upgrade().is_none());
        assert!(
            tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn preserves_preferred_policy_when_temporarily_unavailable() {
        let data = tempfile::tempdir().unwrap();
        let original = "[Proxy Group]\nMain = select, DIRECT, REJECT\nOld = select, DIRECT\n[Rule]\nFINAL,Main\n";
        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        runtime.select_policy("Main", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        assert_eq!(runtime.status().await.selected_policies["Main"], "REJECT");
        let changed = "[Proxy Group]\nMain = select, DIRECT\n[Rule]\nFINAL,Main\n";
        fs::write(data.path().join("profiles/default.conf"), changed).unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        let expected = BTreeMap::from([("Main".into(), "DIRECT".into())]);
        assert_eq!(runtime.status().await.selected_policies, expected);
        runtime
            .save_and_apply_profile("default.conf", changed)
            .await
            .unwrap();
        assert_eq!(load_selected_policies(data.path())["Main"], "REJECT");
        runtime
            .save_and_apply_profile("default.conf", original)
            .await
            .unwrap();
        assert_eq!(runtime.status().await.selected_policies["Main"], "REJECT");
    }

    #[tokio::test]
    async fn restores_imported_profile_selections_and_migrates_lists_while_stopped() {
        let data = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().into(), "[Rule]\nFINAL,DIRECT\n").unwrap();
        let url = "https://example.com/domains.list";
        fs::create_dir_all(ruleset::remote_ruleset_dir(data.path())).unwrap();
        fs::write(
            ruleset::ruleset_list_path(data.path(), url),
            "exact.example\n.suffix.example\n",
        )
        .unwrap();
        fs::write(ruleset::ruleset_json_path(data.path(), url), r#"{"version":3,"rules":[{"domain":["exact.example"],"domain_suffix":["suffix.example"]}]}"#).unwrap();
        let profile = format!("[Proxy Group]\nImported = select, DIRECT, REJECT\n[Rule]\nDOMAIN-SET,{url},Imported\nFINAL,DIRECT\n");
        let summary = runtime
            .save_and_apply_profile("imported", &profile)
            .await
            .unwrap();
        assert!(summary
            .compiled_singbox_json
            .contains(&ruleset::ruleset_tag_for_url(url)));
        assert!(summary.compiler_warnings.is_empty());
        runtime.select_policy("Imported", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), "").unwrap();
        runtime.switch_profile("imported.conf").await.unwrap();
        let trace = runtime.test_rule(RuleEvalInput {
            url_or_host: "child.suffix.example".into(),
            ..Default::default()
        });
        assert_eq!(trace.matched_rule.unwrap().line_number, 4);
        assert_eq!(trace.final_leaf_policy, "REJECT");
    }

    #[test]
    fn delay_targets_use_direct_probe_and_only_compiled_outbounds() {
        let config = parse_surge_conf("[General]\ninternet-test-url = https://internet.example/\nproxy-test-url = https://proxy.example/\n[Proxy]\nSupported = socks5, example.com, 1080\nLegacy = snell, example.com, 443\n[Proxy Group]\nGroup = select, Direct, Supported, REJECT, Legacy, url=https://group.example/\n");
        let plan = compile_to_singbox(&config, &CompileOptions::default());
        assert_eq!(
            group_delay_targets(&config, "Group", &plan.active_outbound_tags),
            vec![
                (
                    "Direct".into(),
                    "DIRECT".into(),
                    "https://internet.example/".into()
                ),
                (
                    "Supported".into(),
                    "Supported".into(),
                    "https://group.example/".into()
                ),
            ]
        );
    }

    struct MockLinuxNetdDriver {
        running: parking_lot::Mutex<bool>,
        checked_specs: parking_lot::Mutex<Vec<LinuxDataPlaneSpec>>,
        started_specs: parking_lot::Mutex<Vec<LinuxDataPlaneSpec>>,
        fail_next_start: AtomicBool,
    }

    impl MockLinuxNetdDriver {
        fn new() -> Self {
            Self {
                running: parking_lot::Mutex::new(false),
                checked_specs: parking_lot::Mutex::new(Vec::new()),
                started_specs: parking_lot::Mutex::new(Vec::new()),
                fail_next_start: AtomicBool::new(false),
            }
        }
    }

    impl KernelDriver for MockLinuxNetdDriver {
        fn compile_target(&self) -> &CompileTarget {
            &CompileTarget::LinuxServer
        }

        fn probe_status(&self) -> crate::DriverFuture<'_, KernelStatus> {
            Box::pin(async {
                KernelStatus {
                    installed: true,
                    binary_path: None,
                    version: Some("1.14.7".into()),
                    geoip_srs_installed: false,
                }
            })
        }

        fn check_config<'a>(
            &'a self,
            _config_json: &'a str,
            _generation: u64,
            _revision: u64,
            linux_spec: Option<&'a LinuxDataPlaneSpec>,
        ) -> crate::DriverFuture<'a, Result<()>> {
            Box::pin(async move {
                let spec = linux_spec.context("LinuxServer driver requires LinuxDataPlaneSpec")?;
                spec.validate_limits()?;
                self.checked_specs.lock().push(spec.clone());
                Ok(())
            })
        }

        fn start<'a>(
            &'a self,
            request: KernelStartRequest<'a>,
        ) -> crate::DriverFuture<'a, Result<()>> {
            Box::pin(async move {
                let spec = request
                    .linux_spec
                    .context("LinuxServer start requires LinuxDataPlaneSpec")?;
                if self.fail_next_start.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("simulated netd apply failure");
                }
                self.started_specs.lock().push(spec.clone());
                *self.running.lock() = true;
                Ok(())
            })
        }

        fn stop(&self) -> crate::DriverFuture<'_, Result<()>> {
            Box::pin(async {
                *self.running.lock() = false;
                Ok(())
            })
        }

        fn running_state(&self) -> crate::DriverFuture<'_, crate::KernelRunningState> {
            Box::pin(async {
                crate::KernelRunningState {
                    running: *self.running.lock(),
                    last_exit_error: None,
                }
            })
        }

        fn supports_kernel_install(&self) -> bool {
            false
        }

        fn internal_fetch_proxy(&self) -> Option<RemoteFetchProxy> {
            Some(RemoteFetchProxy::authenticated(
                6154,
                "internal-u".into(),
                "internal-p".into(),
            ))
        }

        fn shutdown_sync(&self) {
            *self.running.lock() = false;
        }
    }

    #[tokio::test]
    async fn linux_server_runtime_persists_prefs_passes_typed_spec_and_rolls_back() {
        let data = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockLinuxNetdDriver::new());
        let runtime = SurgeRuntime::with_platform_and_driver(
            data.path().to_path_buf(),
            "[Proxy]\nRelay = socks5, 198.51.100.1, 1080\n[Proxy Group]\nMain = select, Relay, DIRECT\n[Rule]\nFINAL,Main\n",
            SurgeRuntimeOptions {
                controller_addr: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
            Arc::new(TestProxy::default()),
            driver.clone(),
        )
        .unwrap();
        runtime.set_extra_blocked_endpoints(vec![8443], Vec::new());

        assert!(runtime.start_engine().await.unwrap().engine_running);
        assert_eq!(driver.checked_specs.lock().len(), 1);
        assert_eq!(driver.started_specs.lock().len(), 1);
        let first_spec = driver.started_specs.lock()[0].clone();
        assert_eq!(first_spec.outbound_mode, OutboundMode::Rule);
        assert!(first_spec.build_surge_config().is_ok());

        // Remote fetch proxy should use driver's authenticated internal-fetch-in
        let fetch_proxy = runtime.remote_fetch_proxy().await.unwrap();
        assert_eq!(fetch_proxy.port, 6154);
        assert_eq!(
            fetch_proxy.credentials,
            Some(("internal-u".into(), "internal-p".into()))
        );

        // Save a new profile + switch outbound mode, then verify persistence across restart
        runtime
            .save_and_apply_profile("server.conf", "[Rule]\nFINAL,DIRECT\n")
            .await
            .unwrap();
        runtime
            .set_outbound_mode(OutboundMode::Global)
            .await
            .unwrap();

        // Simulate a failed reload and ensure rollback passes the previous typed LinuxDataPlaneSpec
        driver.fail_next_start.store(true, Ordering::SeqCst);
        assert!(runtime.set_outbound_mode(OutboundMode::Rule).await.is_err());
        assert_eq!(runtime.status().await.outbound_mode, OutboundMode::Global);
        let last_restored = driver.started_specs.lock().last().unwrap().clone();
        assert_eq!(last_restored.outbound_mode, OutboundMode::Global);

        runtime.stop_engine().await.unwrap();
        drop(runtime);

        // Reopen with LinuxServer target and confirm runtime-prefs.json restored active profile & mode
        let reopened = SurgeRuntime::with_platform_and_driver(
            data.path().to_path_buf(),
            "[Rule]\nFINAL,REJECT\n",
            SurgeRuntimeOptions {
                controller_addr: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
            Arc::new(TestProxy::default()),
            Arc::new(MockLinuxNetdDriver::new()),
        )
        .unwrap();
        assert_eq!(reopened.active_profile_name(), "server.conf");
        assert_eq!(reopened.status().await.outbound_mode, OutboundMode::Global);
    }

    #[tokio::test]
    async fn linux_server_select_policy_reloads_on_direct_and_auto_direct_transitions() {
        let data = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockLinuxNetdDriver::new());
        let profile = "\
[Proxy]
Relay = socks5, 198.51.100.1, 1080
[Proxy Group]
Proxy = select, Relay, DIRECT
Auto = fallback, Relay, DIRECT
Outer = select, Relay, Auto
[Rule]
DOMAIN-SUFFIX,outer.example,Outer
FINAL,Proxy
";
        let runtime = SurgeRuntime::with_platform_and_driver(
            data.path().to_path_buf(),
            profile,
            SurgeRuntimeOptions {
                controller_addr: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
            Arc::new(TestProxy::default()),
            driver.clone(),
        )
        .unwrap();

        assert!(runtime.start_engine().await.unwrap().engine_running);
        assert_eq!(driver.started_specs.lock().len(), 1);

        // 1. Switching `Proxy` from `Relay` -> `DIRECT` on LinuxServer MUST reload the kernel
        //    so sing-box recompiles with `dns-local` resolve + `post_resolve_guard_rules()`.
        runtime.select_policy("Proxy", "DIRECT").await.unwrap();
        assert_eq!(driver.started_specs.lock().len(), 2);
        assert_eq!(
            driver
                .started_specs
                .lock()
                .last()
                .unwrap()
                .selected_policies
                .get("Proxy")
                .map(String::as_str),
            Some("DIRECT")
        );

        // 2. Switching `Proxy` back `DIRECT` -> `Relay` also reloads to remove unnecessary local DNS resolve.
        runtime.select_policy("Proxy", "Relay").await.unwrap();
        assert_eq!(driver.started_specs.lock().len(), 3);

        // 3. Switching `GLOBAL` -> `DIRECT` MUST reload the kernel.
        runtime.select_policy("GLOBAL", "DIRECT").await.unwrap();
        assert_eq!(driver.started_specs.lock().len(), 4);
        assert_eq!(
            driver
                .started_specs
                .lock()
                .last()
                .unwrap()
                .selected_policies
                .get("GLOBAL")
                .map(String::as_str),
            Some("DIRECT")
        );

        // 4. Switching `Outer` from `Relay` -> `Auto` (where `Auto = fallback, Relay, DIRECT`)
        //    MUST reload because `Auto` can automatically fail over to `DIRECT`.
        runtime.select_policy("Outer", "Auto").await.unwrap();
        assert_eq!(driver.started_specs.lock().len(), 5);

        runtime.stop_engine().await.unwrap();
    }

    #[tokio::test]
    async fn linux_server_uncompiled_member_before_direct_keeps_guard_and_rejects_selection() {
        let data = tempfile::tempdir().unwrap();
        let profile = "\
[General]
[Proxy]
Legacy-Snell = snell, snell.example.com, 9000, psk=abc, version=4
Relay = socks5, 198.51.100.10, 1080
[Proxy Group]
Proxy = select, Legacy-Snell, DIRECT, Relay
[Rule]
FINAL, Proxy
";

        let parsed = parse_surge_conf(profile);
        let plan = crate::compiler::compile_linux_server(
            &parsed,
            &crate::compiler::CompileOptions {
                target: CompileTarget::LinuxServer,
                tun_enabled: true,
                controller_secret: "test-secret".into(),
                ..Default::default()
            },
            &crate::compiler::LinuxServerCompileOptions::default(),
        )
        .unwrap();
        let rules = plan.config_json["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["action"] == "resolve" && r["server"] == "dns-local"),
            "Proxy falling back to DIRECT after skipping uncompiled Legacy-Snell must emit dns-local resolve"
        );
        assert!(
            rules.iter().any(|r| {
                r["action"] == "reject"
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|cidrs| cidrs.iter().any(|c| c == "169.254.0.0/16"))
            }),
            "Proxy falling back to DIRECT must emit post_resolve_guard_rules"
        );

        let driver = Arc::new(MockLinuxNetdDriver::new());
        let runtime = SurgeRuntime::with_platform_and_driver(
            data.path().to_path_buf(),
            profile,
            SurgeRuntimeOptions {
                controller_addr: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
            Arc::new(TestProxy::default()),
            driver,
        )
        .unwrap();
        assert!(runtime.start_engine().await.unwrap().engine_running);

        let err = runtime
            .select_policy("Proxy", "Legacy-Snell")
            .await
            .expect_err("selecting uncompiled member on LinuxServer must be rejected");
        assert!(err.to_string().contains("未编译"));

        runtime.stop_engine().await.unwrap();
    }
}
