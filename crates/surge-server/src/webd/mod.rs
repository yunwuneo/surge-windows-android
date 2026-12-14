#![cfg(target_os = "linux")]

mod assets;
mod auth;
mod driver;
mod handlers_gateway;
mod handlers_mitm;
mod handlers_profiles;
mod handlers_runtime;
mod router;
mod security;
mod sse;
mod tls;

use crate::ipc::{
    self, DataPlaneState, GatewayStatus, Ipv4GatewayState, Ipv6Coverage, NetdEvent, TakeoverStatus,
    TrialState,
};
use anyhow::{bail, ensure, Context, Result};
use assets::AssetSource;
use auth::{atomic_write_0600, ensure_state_dir, AuthManager, DEFAULT_IDLE_TIMEOUT_MINS};
use driver::{LinuxNetdKernelDriver, LinuxWebPlatformHooks};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::RwLock;
use security::{collect_local_host_ips, sanitize_compiled_json_paths, HostAllowlist};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sse::SseHub;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use surge_engine::{
    CaTrustStatus, LinuxCompatibilityIssue, LinuxServerCompileOptions, MitmCaInfo, ProfileSummary,
    RuntimeEvent, RuntimeStatus, SurgeRuntime, SurgeRuntimeOptions, SystemProxyState,
};
use tls::{system_hostname, TlsManager};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsAcceptor;

const DEFAULT_PROFILE_TEMPLATE: &str = include_str!("../../../../profiles/default.conf");
const SERVER_PREFS_FILE: &str = "server-prefs.json";
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8443";
const DEFAULT_CONTROLLER_ADDR: &str = "127.0.0.1:19090";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerPreferences {
    pub session_idle_minutes: u32,
    pub allowed_hosts: Vec<String>,
    pub webui_allowed_cidrs: Vec<String>,
    pub server_prefs_revision: u64,
    #[serde(default)]
    pub telemetry_enabled: bool,
}

impl Default for ServerPreferences {
    fn default() -> Self {
        Self {
            session_idle_minutes: DEFAULT_IDLE_TIMEOUT_MINS,
            allowed_hosts: Vec::new(),
            webui_allowed_cidrs: Vec::new(),
            server_prefs_revision: 1,
            telemetry_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRuntimeStatus {
    #[serde(flatten)]
    pub base: RuntimeStatus,
    pub data_plane_state: DataPlaneState,
    pub ipv4_gateway_state: Ipv4GatewayState,
    pub ipv6_coverage: Ipv6Coverage,
    pub takeover_status: TakeoverStatus,
    pub network_revision: u64,
    pub pending_trial: Option<TrialState>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfileSummary {
    #[serde(flatten)]
    pub base: ProfileSummary,
    pub compatibility_issues: Vec<LinuxCompatibilityIssue>,
}

pub struct WebState {
    pub state_dir: PathBuf,
    pub listen_addr: SocketAddr,
    pub controller_addr: String,
    pub hostname: Option<String>,
    pub local_ips: Vec<IpAddr>,
    pub runtime: Arc<SurgeRuntime>,
    pub driver: Arc<LinuxNetdKernelDriver>,
    pub tls: Arc<TlsManager>,
    pub auth: Arc<AuthManager>,
    pub host_allowlist: Arc<HostAllowlist>,
    pub sse: Arc<SseHub>,
    pub assets: AssetSource,
    pub obs_guard: Arc<surge_engine::observability::ObservabilityGuard>,
    pub preferences: RwLock<ServerPreferences>,
    pub prefs_persist_lock: parking_lot::Mutex<()>,
    pub profile_delete_bump: AtomicU64,
    pub profile_mutation_lock: Mutex<()>,
    pub network_mutation_lock: Mutex<()>,
    pub prefs_mutation_lock: Mutex<()>,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl WebState {
    pub fn current_profile_revision(&self) -> u64 {
        self.runtime
            .profile_revision()
            .saturating_add(self.profile_delete_bump.load(Ordering::Acquire))
    }

    pub fn get_preferences(&self) -> ServerPreferences {
        self.preferences.read().clone()
    }

    pub fn update_preferences_direct(
        &self,
        session_idle_minutes: Option<u32>,
        allowed_hosts: Option<Vec<String>>,
        webui_allowed_cidrs: Option<Vec<String>>,
        telemetry_enabled: Option<bool>,
    ) -> Result<ServerPreferences> {
        let _persist_guard = self.prefs_persist_lock.lock();
        let candidate = {
            let mut prefs = self.preferences.read().clone();
            if let Some(mins) = session_idle_minutes {
                prefs.session_idle_minutes = mins.clamp(5, 720);
            }
            if let Some(hosts) = allowed_hosts {
                prefs.allowed_hosts = hosts;
            }
            if let Some(cidrs) = webui_allowed_cidrs {
                prefs.webui_allowed_cidrs = cidrs;
            }
            if let Some(telemetry) = telemetry_enabled {
                prefs.telemetry_enabled = telemetry;
            }
            prefs.server_prefs_revision = prefs.server_prefs_revision.saturating_add(1);
            prefs
        };
        let bytes = serde_json::to_vec_pretty(&candidate)?;
        atomic_write_0600(&self.state_dir.join(SERVER_PREFS_FILE), &bytes)?;
        *self.preferences.write() = candidate.clone();
        self.auth.set_idle_minutes(candidate.session_idle_minutes);
        self.host_allowlist
            .update_configured_hosts(&candidate.allowed_hosts);
        self.sync_mitm_exclusions();
        self.obs_guard.set_enabled(candidate.telemetry_enabled);
        Ok(candidate)
    }

    /// Synchronizes `webui_allowed_cidrs` in memory and `server-prefs.json` from `surge-netd`'s
    /// authoritative confirmed configuration whenever no trial is pending.
    pub fn sync_confirmed_webui_cidrs(&self, gw: &GatewayStatus) {
        if gw.pending_trial.is_some() {
            return;
        }
        let _persist_guard = self.prefs_persist_lock.lock();
        let candidate = {
            let prefs = self.preferences.read();
            if prefs.webui_allowed_cidrs == gw.config.webui_allowed_cidrs {
                return;
            }
            let mut next = prefs.clone();
            next.webui_allowed_cidrs = gw.config.webui_allowed_cidrs.clone();
            next.server_prefs_revision = next.server_prefs_revision.saturating_add(1);
            next
        };
        let Ok(bytes) = serde_json::to_vec_pretty(&candidate) else {
            return;
        };
        if let Err(err) = atomic_write_0600(&self.state_dir.join(SERVER_PREFS_FILE), &bytes) {
            tracing::warn!(%err, "failed to persist synced confirmed webui_allowed_cidrs");
            return;
        }
        *self.preferences.write() = candidate;
    }

    pub fn sync_mitm_exclusions(&self) {
        let prefs = self.get_preferences();
        let tls_sans = self.tls.sans();
        let exclusions = security::build_mandatory_mitm_exclusions(
            self.listen_addr.ip(),
            &self.local_ips,
            self.hostname.as_deref(),
            &prefs.allowed_hosts,
            &tls_sans,
        );
        self.runtime.set_mandatory_mitm_exclusions(exclusions);
    }

    pub fn sync_blocked_endpoints(&self) {
        // Only strictly internal anti-loop daemon ports are blocked globally.
        // Client-facing service ports (webui_port, explicit_proxy ports) are scoped to
        // loopback/host IPs via `ips` and sing-box `mgmt_target_cidrs`, so binding WebUI
        // to `:443` / `:8443` never breaks public HTTPS fetches or MITM.
        let mut ports = BTreeSet::new();
        if let Ok(addr) = self.controller_addr.parse::<SocketAddr>() {
            ports.insert(addr.port());
        }
        ports.insert(ipc::DEFAULT_GATEWAY_DNS_INTERNAL_PORT);
        ports.insert(ipc::DEFAULT_INTERNAL_FETCH_PORT);

        let mut ips = BTreeSet::new();
        if !self.listen_addr.ip().is_unspecified() {
            ips.insert(self.listen_addr.ip().to_canonical());
        }
        for ip in &self.local_ips {
            ips.insert(ip.to_canonical());
        }

        self.runtime
            .set_extra_blocked_endpoints(ports.into_iter().collect(), ips.into_iter().collect());
    }

    pub fn sync_blocked_endpoints_from_gateway(&self, gw: &GatewayStatus) {
        // Only strictly internal anti-loop daemon ports are blocked globally.
        // Client-facing service ports (`webui_port`, `explicit_proxy` ports) are never
        // globally blacklisted; access to them on loopback/host IPs is blocked via `ips`
        // and sing-box `mgmt_target_cidrs`.
        let mut ports = BTreeSet::new();
        ports.insert(gw.config.dns_internal_port);
        ports.insert(
            gw.internal_fetch_port
                .unwrap_or(ipc::DEFAULT_INTERNAL_FETCH_PORT),
        );
        if let Ok(addr) = self.controller_addr.parse::<SocketAddr>() {
            ports.insert(addr.port());
        }

        let mut ips = BTreeSet::new();
        if !self.listen_addr.ip().is_unspecified() {
            ips.insert(self.listen_addr.ip().to_canonical());
        }
        for ip in &self.local_ips {
            ips.insert(ip.to_canonical());
        }
        if let Some(ref gw_ip) = gw.config.gateway_ip {
            if let Ok(ip) = gw_ip.trim().parse::<IpAddr>() {
                ips.insert(ip.to_canonical());
            }
        }
        if let Some(ref lan_ip) = gw.explicit_proxy.listen_ip {
            if let Ok(ip) = lan_ip.trim().parse::<IpAddr>() {
                ips.insert(ip.to_canonical());
            }
        }

        self.runtime
            .set_extra_blocked_endpoints(ports.into_iter().collect(), ips.into_iter().collect());
    }

    pub async fn build_runtime_status(&self) -> ServerRuntimeStatus {
        let mut base = self.runtime.status().await;
        let (gw, online) = self.driver.get_gateway_status_or_degraded().await;

        base.demo_mode = false;
        base.is_elevated = false;
        base.platform = "linux-server".to_owned();
        base.system_proxy = SystemProxyState::default();
        base.kernel.binary_path = None;
        base.mitm.ca = sanitize_mitm_ca_info(base.mitm.ca);
        base.profile_revision = self.current_profile_revision();

        if online {
            base.tun_enabled = gw.local_tun_enabled;
            base.engine_running =
                base.engine_running || matches!(gw.data_plane_state, DataPlaneState::Running);
        } else if base.last_error.is_none() {
            base.last_error = gw.last_error.clone();
        }

        ServerRuntimeStatus {
            base,
            data_plane_state: gw.data_plane_state,
            ipv4_gateway_state: gw.ipv4_gateway_state,
            ipv6_coverage: gw.ipv6_coverage,
            takeover_status: gw.takeover_status,
            network_revision: gw.network_revision,
            pending_trial: gw.pending_trial,
        }
    }

    pub fn build_profile_summary(&self) -> ServerProfileSummary {
        let (mut base, report) = self
            .runtime
            .current_linux_profile_summary_and_validation(&LinuxServerCompileOptions::default());
        base.profile_revision = self.current_profile_revision();
        base.compiled_singbox_json = sanitize_compiled_json_paths(&base.compiled_singbox_json);

        ServerProfileSummary {
            base,
            compatibility_issues: report.compatibility_issues,
        }
    }
}

pub fn sanitize_mitm_ca_info(mut info: MitmCaInfo) -> MitmCaInfo {
    info.cert_pem_path = PathBuf::new();
    info.trust_store_location = None;
    info.trust_status = if info.exists {
        CaTrustStatus::ManualRequired
    } else {
        CaTrustStatus::Missing
    };
    info
}

fn load_preferences(state_dir: &Path) -> ServerPreferences {
    let path = state_dir.join(SERVER_PREFS_FILE);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => ServerPreferences::default(),
    }
}

// --- CLI Entry Points ---

struct WebdConfig {
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    netd_socket: PathBuf,
    listen_addr: SocketAddr,
    controller_addr: String,
    webui_dir: Option<PathBuf>,
}

impl WebdConfig {
    fn parse(args: &[OsString]) -> Result<Self> {
        let mut state_dir = env_path("SURGE_WEBD_STATE_DIR", ipc::DEFAULT_WEBD_STATE_DIR)?;
        let mut runtime_dir = env_path("SURGE_WEBD_RUNTIME_DIR", ipc::DEFAULT_WEBD_RUNTIME_DIR)?;
        let mut netd_socket = env_path("SURGE_NETD_SOCKET", ipc::DEFAULT_NETD_SOCKET_PATH)?;
        let mut listen_raw =
            std::env::var("SURGE_WEBD_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_owned());
        let mut controller_addr = std::env::var("SURGE_WEBD_CONTROLLER_ADDR")
            .unwrap_or_else(|_| DEFAULT_CONTROLLER_ADDR.to_owned());
        let mut webui_dir = std::env::var_os("SURGE_WEBUI_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        let mut i = 0;
        while i < args.len() {
            let flag = args[i].to_string_lossy();
            let next = |idx: usize| -> Result<OsString> {
                args.get(idx + 1)
                    .cloned()
                    .with_context(|| format!("Missing value for {flag}"))
            };
            match flag.as_ref() {
                "--state-dir" => {
                    state_dir = PathBuf::from(next(i)?);
                    i += 2;
                }
                "--runtime-dir" => {
                    runtime_dir = PathBuf::from(next(i)?);
                    i += 2;
                }
                "--netd-socket" => {
                    netd_socket = PathBuf::from(next(i)?);
                    i += 2;
                }
                "--listen" => {
                    listen_raw = next(i)?.to_string_lossy().into_owned();
                    i += 2;
                }
                "--controller-addr" => {
                    controller_addr = next(i)?.to_string_lossy().into_owned();
                    i += 2;
                }
                "--webui-dir" => {
                    webui_dir = Some(PathBuf::from(next(i)?));
                    i += 2;
                }
                "--help" | "-h" => {
                    println!(
                        "Usage: surge-server webd [--listen <ip:port>] [--state-dir <abs-path>] [--runtime-dir <abs-path>] [--netd-socket <abs-path>] [--webui-dir <abs-path>] [--controller-addr <loopback:port>]"
                    );
                    std::process::exit(0);
                }
                other => bail!("Unknown surge-server webd argument: {other}"),
            }
        }

        ensure!(
            state_dir.is_absolute(),
            "state-dir must be an absolute path"
        );
        ensure!(
            runtime_dir.is_absolute(),
            "runtime-dir must be an absolute path"
        );
        ensure!(
            netd_socket.is_absolute(),
            "netd-socket must be an absolute path"
        );
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .with_context(|| format!("Invalid webd listen address: {listen_raw}"))?;
        ensure!(listen_addr.port() != 0, "webd listen port must be non-zero");
        let ctrl: SocketAddr = controller_addr
            .parse()
            .with_context(|| format!("Invalid controller address: {controller_addr}"))?;
        ensure!(
            ctrl.ip().is_loopback() && ctrl.port() != 0,
            "controller-addr must be a loopback socket address"
        );

        Ok(Self {
            state_dir,
            runtime_dir,
            netd_socket,
            listen_addr,
            controller_addr,
            webui_dir,
        })
    }
}

fn env_path(name: &str, default: &str) -> Result<PathBuf> {
    let p = std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(default), PathBuf::from);
    ensure!(p.is_absolute(), "{name} must be an absolute path");
    Ok(p)
}

pub fn run_webd(args: &[OsString]) -> Result<()> {
    let cfg = WebdConfig::parse(args)?;
    let obs_guard = Arc::new(surge_engine::observability::init_observability("surge-webd"));

    let res = (|| -> Result<()> {
        ensure_state_dir(&cfg.state_dir)?;
        ensure_state_dir(&cfg.runtime_dir)?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("Failed to start Tokio runtime for surge-webd")?;

        rt.block_on(serve_webd(cfg, Arc::clone(&obs_guard)))
    })();

    if let Err(ref err) = res {
        let error_text = surge_engine::observability::sanitize_text(&format!("{err:#}"));
        tracing::error!(
            log_type = "exception",
            error = %error_text,
            "surge-webd exited with error"
        );
    }

    obs_guard.flush_and_shutdown();
    res
}

async fn serve_webd(
    cfg: WebdConfig,
    obs_guard: Arc<surge_engine::observability::ObservabilityGuard>,
) -> Result<()> {
    let hostname = system_hostname();
    let local_ips = collect_local_host_ips();
    let prefs = load_preferences(&cfg.state_dir);
    obs_guard.set_enabled(prefs.telemetry_enabled);

    let tls = TlsManager::load_or_generate(
        &cfg.state_dir,
        cfg.listen_addr,
        &local_ips,
        hostname.as_deref(),
    )?;
    let tls_config = tls.build_server_config()?;
    let tls_acceptor = TlsAcceptor::from(tls_config);

    let auth = AuthManager::new(cfg.state_dir.clone(), prefs.session_idle_minutes)?;
    let assets = AssetSource::from_dir_or_embedded(cfg.webui_dir)?;
    let host_allowlist = Arc::new(HostAllowlist::new(
        cfg.listen_addr,
        &local_ips,
        hostname.as_deref(),
        &tls.sans(),
        &prefs.allowed_hosts,
    ));

    let driver = LinuxNetdKernelDriver::new(cfg.netd_socket.clone());
    let platform = Arc::new(LinuxWebPlatformHooks);
    let runtime = SurgeRuntime::with_platform_and_driver(
        cfg.state_dir.clone(),
        DEFAULT_PROFILE_TEMPLATE,
        SurgeRuntimeOptions {
            controller_addr: Some(cfg.controller_addr.clone()),
            controller_secret: None,
        },
        platform,
        driver.clone(),
    )
    .context("Failed to initialize SurgeRuntime in surge-webd")?;
    runtime.start_background_updater();

    let sse = SseHub::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let state = Arc::new(WebState {
        state_dir: cfg.state_dir.clone(),
        listen_addr: cfg.listen_addr,
        controller_addr: cfg.controller_addr.clone(),
        hostname,
        local_ips,
        runtime,
        driver,
        tls,
        auth,
        host_allowlist,
        sse,
        assets,
        obs_guard,
        preferences: RwLock::new(prefs),
        prefs_persist_lock: parking_lot::Mutex::new(()),
        profile_delete_bump: AtomicU64::new(0),
        profile_mutation_lock: Mutex::new(()),
        network_mutation_lock: Mutex::new(()),
        prefs_mutation_lock: Mutex::new(()),
        shutdown_rx: shutdown_rx.clone(),
    });

    // Block management & internal ports from MITM loopback forwarding and QuickJS $httpClient,
    // and enforce mandatory management exclusions in MITM hostname matching.
    state.sync_blocked_endpoints();
    state.sync_mitm_exclusions();
    if let Ok(gw) = state.driver.get_gateway_status().await {
        state.sync_blocked_endpoints_from_gateway(&gw);
        state.sync_confirmed_webui_cidrs(&gw);
    }

    // Spawn background event bridges (SurgeRuntime -> SSE, netd -> SSE, telemetry -> SSE).
    let runtime_bridge = spawn_runtime_event_bridge(Arc::clone(&state), shutdown_rx.clone());
    let netd_bridge = spawn_netd_event_bridge(Arc::clone(&state), shutdown_rx.clone());
    let telemetry_bridge = spawn_telemetry_bridge(Arc::clone(&state), shutdown_rx.clone());

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .with_context(|| format!("Failed to bind HTTPS listener on {}", cfg.listen_addr))?;

    tracing::info!(
        listen = %cfg.listen_addr,
        netd_socket = %state.driver.socket_path().display(),
        tls_fingerprint = %state.tls.info().sha256_fingerprint,
        "surge-webd HTTPS management server listening"
    );

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("Failed to register SIGTERM handler")?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("Failed to register SIGINT handler")?;

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("Received SIGTERM; shutting down surge-webd gracefully");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("Received SIGINT; shutting down surge-webd gracefully");
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(%err, "TCP accept error");
                        continue;
                    }
                };
                let acceptor = tls_acceptor.clone();
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let tls_stream = match tokio::time::timeout(
                        Duration::from_secs(10),
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            tracing::debug!(peer = %peer_addr, %err, "TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(peer = %peer_addr, "TLS handshake timed out");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = service_fn(move |req| {
                        router::handle_http_request(Arc::clone(&state), peer_addr, req)
                    });
                    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(15));
                    builder.http2().timer(TokioTimer::new());
                    if let Err(err) = builder.serve_connection(io, service).await {
                        tracing::debug!(peer = %peer_addr, %err, "HTTP connection ended");
                    }
                });
            }
        }
    }

    let _ = shutdown_tx.send(true);
    state.runtime.shutdown_background_updater();
    runtime_bridge.abort();
    netd_bridge.abort();
    telemetry_bridge.abort();
    Ok(())
}

fn spawn_runtime_event_bridge(
    state: Arc<WebState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rx = state.runtime.subscribe_events();
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                ev = rx.recv() => {
                    match ev {
                        Ok(RuntimeEvent::ProfileRevisionChanged {
                            profile_revision,
                            active_profile_name,
                            reason,
                        }) => {
                            let effective = profile_revision.saturating_add(
                                state.profile_delete_bump.load(Ordering::Acquire),
                            );
                            state.sse.publish(
                                "profileRevisionChanged",
                                &json!({
                                    "profileRevision": effective,
                                    "activeProfileName": active_profile_name,
                                    "reason": reason,
                                }),
                            );
                        }
                        Ok(RuntimeEvent::ExternalResourcesUpdated { snapshot, result }) => {
                            state.sse.publish(
                                "externalResourcesUpdated",
                                &json!({
                                    "snapshot": snapshot,
                                    "result": result,
                                }),
                            );
                        }
                        Ok(RuntimeEvent::MitmStatusChanged { mut mitm }) => {
                            mitm.ca = sanitize_mitm_ca_info(mitm.ca);
                            state.sse.publish("mitmStatusChanged", &json!({ "mitm": mitm }));
                        }
                        Ok(RuntimeEvent::ScriptLogsUpdated {
                            revision,
                            error_count,
                        }) => {
                            state.sse.publish(
                                "scriptLogsUpdated",
                                &json!({
                                    "revision": revision,
                                    "errorCount": error_count,
                                }),
                            );
                        }
                        Ok(RuntimeEvent::ScriptNotification {
                            script_name,
                            title,
                            subtitle,
                            body,
                            timestamp,
                        }) => {
                            state.sse.publish(
                                "scriptNotification",
                                &json!({
                                    "scriptName": script_name,
                                    "title": title,
                                    "subtitle": subtitle,
                                    "body": body,
                                    "timestamp": timestamp.to_rfc3339(),
                                }),
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    })
}

fn spawn_netd_event_bridge(
    state: Arc<WebState>,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let state_for_cb = Arc::clone(&state);
    state.driver.spawn_event_subscriber(
        shutdown,
        Arc::new(move |event| match event {
            NetdEvent::GatewayStateChanged { status } => {
                state_for_cb.sync_blocked_endpoints_from_gateway(&status);
                state_for_cb.sync_confirmed_webui_cidrs(&status);
                state_for_cb.sse.publish("gatewayStatus", &status);
            }
            NetdEvent::TrialTick { trial } => {
                state_for_cb
                    .sse
                    .publish("trialState", &json!({ "trial": trial }));
            }
            NetdEvent::WatchdogAlert {
                snapshot,
                phase,
                message,
            } => {
                tracing::error!(
                    log_type = "exception",
                    gateway_phase = ?phase,
                    consecutive_failures = snapshot.consecutive_failures,
                    alert = %message,
                    "Received surge-netd watchdog alert"
                );
                let st = Arc::clone(&state_for_cb);
                tokio::spawn(async move {
                    let runtime_status = st.build_runtime_status().await;
                    st.sse.publish("runtimeStatus", &runtime_status);
                    let (gw, online) = st.driver.get_gateway_status_or_degraded().await;
                    if online {
                        st.sse.publish("gatewayStatus", &gw);
                    }
                });
            }
            NetdEvent::DataPlaneExited { state, reason } => {
                tracing::error!(
                    log_type = "exception",
                    data_plane_state = ?state,
                    reason = %reason,
                    "surge-netd data plane exited"
                );
                let st = Arc::clone(&state_for_cb);
                tokio::spawn(async move {
                    let runtime_status = st.build_runtime_status().await;
                    st.sse.publish("runtimeStatus", &runtime_status);
                    let (gw, online) = st.driver.get_gateway_status_or_degraded().await;
                    if online {
                        st.sse.publish("gatewayStatus", &gw);
                    }
                });
            }
        }),
    )
}

fn spawn_telemetry_bridge(
    state: Arc<WebState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if state.sse.active_connections() == 0 {
                        continue;
                    }
                    let mut snap = state.runtime.telemetry_snapshot();
                    if snap.active_connections > 0 || snap.upload_bps > 0 || snap.download_bps > 0 {
                        for req in &mut snap.requests {
                            req.process_path = None;
                        }
                        state.sse.publish("telemetry", &snap);
                    }
                }
            }
        }
    })
}

/// Local administrator CLI: `surge-server web <bootstrap-token|reset-password|cert-info>`.
pub fn run_web_cli(args: &[OsString]) -> Result<()> {
    const USAGE: &str =
        "Usage: surge-server web <bootstrap-token|reset-password|cert-info> [--state-dir <abs-path>] [--password-stdin] [--json]";

    let Some((cmd, rest)) = args.split_first() else {
        bail!("{USAGE}");
    };
    let cmd = cmd.to_string_lossy();
    if cmd == "--help" || cmd == "-h" {
        println!("{USAGE}");
        return Ok(());
    }

    let mut state_dir = env_path("SURGE_WEBD_STATE_DIR", ipc::DEFAULT_WEBD_STATE_DIR)?;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].to_string_lossy();
        match flag.as_ref() {
            "--state-dir" => {
                let val = rest.get(i + 1).context("Missing value for --state-dir")?;
                state_dir = PathBuf::from(val);
                i += 2;
            }
            "--password-stdin" => {
                password_stdin = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => bail!("Unknown surge-server web flag: {other}\n{USAGE}"),
        }
    }
    ensure!(
        state_dir.is_absolute(),
        "state-dir must be an absolute path"
    );

    match cmd.as_ref() {
        "bootstrap-token" => {
            let token = auth::mint_bootstrap_token_on_disk(&state_dir)?;
            if as_json {
                println!("{}", json!({ "bootstrapToken": token }));
            } else {
                println!("{token}");
            }
            Ok(())
        }
        "reset-password" => {
            let mut raw = String::new();
            if password_stdin {
                std::io::stdin()
                    .take(512)
                    .read_to_string(&mut raw)
                    .context("Failed to read new password from stdin")?;
            } else {
                eprint!("New admin password (12-128 chars): ");
                std::io::stdin()
                    .take(512)
                    .read_to_string(&mut raw)
                    .context("Failed to read new password from stdin")?;
            }
            let password = raw.trim_end_matches(['\r', '\n']);
            auth::reset_password_on_disk(&state_dir, password)?;
            println!("Admin password updated; all existing web sessions have been revoked.");
            Ok(())
        }
        "cert-info" => {
            let info = TlsManager::inspect_on_disk(&state_dir)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("Subject:            {}", info.subject);
                println!("Self-Signed:        {}", info.self_signed);
                println!("SHA-256 Fingerprint: {}", info.sha256_fingerprint);
                println!("SANs:               {}", info.sans.join(", "));
                println!("Not Before:         {}", info.not_before);
                println!("Not After:          {}", info.not_after);
            }
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}
