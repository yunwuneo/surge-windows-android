#![cfg(target_os = "linux")]

use crate::ipc::{
    self, DataPlaneState, GatewayPhase, GatewayStatus, Ipv4GatewayState, Ipv6Coverage, NetdEvent,
    NetdReply, NetdRequest, StopReason, SystemDiagnostics, TakeoverStatus,
};
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::RwLock;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use surge_engine::{
    CaTrustStatus, CompileTarget, DriverFuture, KernelDriver, KernelRunningState,
    KernelStartRequest, KernelStatus, LinuxDataPlaneSpec, PlatformNetworkHooks, RemoteFetchProxy,
    SystemProxyState, TunDescriptor, TunPreparation,
};
use tokio::sync::watch;

/// Unprivileged platform hooks for `surge-webd`.
/// All privileged networking, TUN, and `sing-box` management is delegated to `surge-netd`.
pub struct LinuxWebPlatformHooks;

impl PlatformNetworkHooks for LinuxWebPlatformHooks {
    fn platform_name(&self) -> &'static str {
        "linux-server"
    }

    fn is_elevated(&self) -> bool {
        false
    }

    fn get_system_proxy(&self) -> Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }

    fn set_system_proxy(&self, _enabled: bool, _server: &str, _bypass: &[String]) -> Result<()> {
        Ok(())
    }

    fn check_tun_available(&self) -> Result<()> {
        Ok(())
    }

    fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
        Ok(TunPreparation::ManagedByCore)
    }

    fn check_ca_trust(&self, cert_der: &[u8], _sha256_fingerprint: &str) -> Result<CaTrustStatus> {
        if cert_der.is_empty() {
            Ok(CaTrustStatus::Missing)
        } else {
            Ok(CaTrustStatus::ManualRequired)
        }
    }

    fn install_ca_trust(&self, _cert_der: &[u8]) -> Result<CaTrustStatus> {
        Ok(CaTrustStatus::ManualRequired)
    }

    fn uninstall_ca_trust(&self, _cert_der: &[u8], _sha256_fingerprint: &str) -> Result<bool> {
        Ok(false)
    }

    fn restrict_private_key_file(&self, path: &Path) -> Result<()> {
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn trust_store_location(&self) -> Option<&'static str> {
        None
    }
}

/// `KernelDriver` implementation communicating with `surge-netd` over a strongly-typed
/// Unix domain socket (`SURGE_NETD_SOCKET`).
///
/// Tolerates `surge-netd` being offline or restarting without crashing `surge-webd`,
/// and NEVER terminates `surge-netd` or `sing-box` when `surge-webd` exits.
pub struct LinuxNetdKernelDriver {
    socket_path: PathBuf,
    internal_fetch: RwLock<Option<RemoteFetchProxy>>,
    local_tun_override: RwLock<Option<bool>>,
    last_status: RwLock<Option<GatewayStatus>>,
    netd_online: AtomicBool,
}

impl LinuxNetdKernelDriver {
    pub fn new(socket_path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            socket_path,
            internal_fetch: RwLock::new(None),
            local_tun_override: RwLock::new(None),
            last_status: RwLock::new(None),
            netd_online: AtomicBool::new(false),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn set_local_tun_override(&self, enabled: bool) {
        *self.local_tun_override.write() = Some(enabled);
    }

    pub fn update_cached_status(&self, status: GatewayStatus) {
        self.netd_online.store(true, Ordering::Release);
        *self.local_tun_override.write() = Some(status.local_tun_enabled);
        *self.last_status.write() = Some(status);
    }

    pub fn mark_offline(&self) {
        self.netd_online.store(false, Ordering::Release);
    }

    pub async fn call(&self, request: &NetdRequest) -> Result<NetdReply> {
        match ipc::call_netd_async(&self.socket_path, request).await {
            Ok(reply) => {
                self.netd_online.store(true, Ordering::Release);
                match &reply {
                    NetdReply::Status { status }
                    | NetdReply::DataPlaneApplied { status, .. }
                    | NetdReply::TrialStarted { status, .. }
                    | NetdReply::TrialResolved { status, .. } => {
                        *self.local_tun_override.write() = Some(status.local_tun_enabled);
                        *self.last_status.write() = Some((**status).clone());
                    }
                    NetdReply::Ok {
                        status: Some(status),
                        ..
                    } => {
                        *self.local_tun_override.write() = Some(status.local_tun_enabled);
                        *self.last_status.write() = Some((**status).clone());
                    }
                    _ => {}
                }
                Ok(reply)
            }
            Err(err) => {
                self.netd_online.store(false, Ordering::Release);
                Err(err)
            }
        }
    }

    pub async fn get_gateway_status(&self) -> Result<GatewayStatus> {
        match self.call(&NetdRequest::GetStatus {}).await? {
            NetdReply::Status { status } => Ok(*status),
            NetdReply::Error { code, message } => bail!("netd error ({code}): {message}"),
            other => bail!("Unexpected netd reply for GetStatus: {other:?}"),
        }
    }

    /// Returns `(status, netd_online)`. Never errors when `surge-netd` is offline so
    /// administrators can always log into `surge-webd` and inspect degraded status.
    pub async fn get_gateway_status_or_degraded(&self) -> (GatewayStatus, bool) {
        match self.get_gateway_status().await {
            Ok(status) => (status, true),
            Err(_) => {
                let mut fallback = self.last_status.read().clone().unwrap_or_default();
                fallback.data_plane_state = DataPlaneState::Degraded;
                fallback.ipv4_gateway_state = Ipv4GatewayState::Disabled;
                fallback.phase = GatewayPhase::Disabled;
                fallback.ipv6_coverage = Ipv6Coverage::Unverified;
                fallback.takeover_status = TakeoverStatus::Disabled;
                fallback.kernel_pid = None;
                fallback.kernel_version = crate::kernel::VERSION.to_owned();
                fallback.last_error =
                    Some("surge-netd IPC 服务当前离线，数据面与网关控制暂不可用".to_owned());
                (fallback, false)
            }
        }
    }

    pub async fn get_diagnostics_or_degraded(&self) -> SystemDiagnostics {
        match self.call(&NetdRequest::GetDiagnostics {}).await {
            Ok(NetdReply::Diagnostics { diagnostics }) => *diagnostics,
            _ => SystemDiagnostics {
                firewall_warnings: vec![
                    "surge-netd IPC 服务当前离线，无法获取实时网卡、53 端口与防火墙诊断".to_owned(),
                ],
                recovery_guide: vec![
                    "检查网络服务状态：sudo systemctl status surge-netd".to_owned(),
                    "重启网络服务：sudo systemctl restart surge-netd".to_owned(),
                    "紧急恢复网关规则：sudo surge-server gateway recover".to_owned(),
                ],
                ..SystemDiagnostics::default()
            },
        }
    }

    fn patch_spec(&self, spec: &LinuxDataPlaneSpec) -> LinuxDataPlaneSpec {
        let mut cloned = spec.clone();
        if let Some(tun) = *self.local_tun_override.read() {
            cloned.local_tun_enabled = tun;
        }
        cloned
    }

    /// Background task subscribing to `surge-netd` `SubscribeEvents` with exponential backoff
    /// when `netd` is offline or restarts.
    pub fn spawn_event_subscriber(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
        on_event: Arc<dyn Fn(NetdEvent) + Send + Sync>,
    ) -> tokio::task::JoinHandle<()> {
        let driver = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff_ms = 500u64;
            let mut disconnected_or_offline = false;
            loop {
                if *shutdown.borrow() {
                    break;
                }
                match tokio::net::UnixStream::connect(&driver.socket_path).await {
                    Ok(mut stream) => {
                        let req = NetdRequest::SubscribeEvents {};
                        let init = async {
                            ipc::write_frame_async(
                                &mut stream,
                                &req,
                                ipc::MAX_IPC_FRAME_BYTES,
                                ipc::IPC_FRAME_TIMEOUT,
                            )
                            .await?;
                            let reply: NetdReply = ipc::read_frame_async(
                                &mut stream,
                                ipc::MAX_IPC_FRAME_BYTES,
                                ipc::IPC_FRAME_TIMEOUT,
                            )
                            .await?;
                            match reply {
                                NetdReply::Subscribed {} => Ok(()),
                                NetdReply::Error { code, message } => {
                                    bail!("SubscribeEvents rejected ({code}): {message}")
                                }
                                other => bail!("Unexpected SubscribeEvents reply: {other:?}"),
                            }
                        }
                        .await;

                        if let Err(err) = init {
                            tracing::debug!(error = %format!("{err:#}"), "netd event subscription handshake failed");
                            if !disconnected_or_offline {
                                tracing::warn!(
                                    log_type = "runtime",
                                    error = %format!("{err:#}"),
                                    socket = %driver.socket_path.display(),
                                    "surge-netd IPC event subscription handshake failed"
                                );
                                disconnected_or_offline = true;
                            }
                            driver.mark_offline();
                        } else {
                            driver.netd_online.store(true, Ordering::Release);
                            if disconnected_or_offline {
                                tracing::warn!(
                                    log_type = "runtime",
                                    socket = %driver.socket_path.display(),
                                    "surge-netd IPC event stream recovered"
                                );
                                disconnected_or_offline = false;
                            }
                            backoff_ms = 500;
                            loop {
                                tokio::select! {
                                    res = shutdown.wait_for(|&v| v) => {
                                        let _ = res;
                                        return;
                                    }
                                    frame = ipc::read_frame_async_idle::<NetdEvent>(
                                        &mut stream,
                                        ipc::MAX_IPC_FRAME_BYTES,
                                        ipc::IPC_FRAME_TIMEOUT,
                                    ) => {
                                        match frame {
                                            Ok(event) => {
                                                if let NetdEvent::GatewayStateChanged { ref status } = event {
                                                    driver.update_cached_status((**status).clone());
                                                }
                                                on_event(event);
                                            }
                                            Err(err) => {
                                                tracing::warn!(
                                                    log_type = "runtime",
                                                    error = %format!("{err:#}"),
                                                    socket = %driver.socket_path.display(),
                                                    "surge-netd IPC event stream disconnected"
                                                );
                                                disconnected_or_offline = true;
                                                driver.mark_offline();
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if !disconnected_or_offline {
                            tracing::warn!(
                                log_type = "runtime",
                                error = %format!("{err:#}"),
                                socket = %driver.socket_path.display(),
                                "surge-netd IPC service offline"
                            );
                            disconnected_or_offline = true;
                        }
                        driver.mark_offline();
                    }
                }

                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(5_000);
            }
        })
    }
}

impl KernelDriver for LinuxNetdKernelDriver {
    fn compile_target(&self) -> &CompileTarget {
        &CompileTarget::LinuxServer
    }

    fn ensure_available(&self) -> Result<()> {
        Ok(())
    }

    fn probe_status(&self) -> DriverFuture<'_, KernelStatus> {
        Box::pin(async move {
            let geoip_srs_installed = Path::new(ipc::DEFAULT_GEOIP_CN_PATH).is_file();
            match self.get_gateway_status().await {
                Ok(status) => KernelStatus {
                    installed: status.kernel_verified,
                    binary_path: None,
                    version: Some(if status.kernel_version.is_empty() {
                        crate::kernel::VERSION.to_owned()
                    } else {
                        status.kernel_version
                    }),
                    geoip_srs_installed,
                },
                Err(_) => KernelStatus {
                    installed: false,
                    binary_path: None,
                    version: Some(crate::kernel::VERSION.to_owned()),
                    geoip_srs_installed,
                },
            }
        })
    }

    fn check_config<'a>(
        &'a self,
        _config_json: &'a str,
        _generation: u64,
        _revision: u64,
        linux_spec: Option<&'a LinuxDataPlaneSpec>,
    ) -> DriverFuture<'a, Result<()>> {
        Box::pin(async move {
            let spec = linux_spec
                .context("Missing LinuxDataPlaneSpec for LinuxNetdKernelDriver::check_config")?;
            let patched = self.patch_spec(spec);
            let reply = self
                .call(&NetdRequest::CheckDataPlane {
                    spec: Box::new(patched),
                })
                .await
                .context("surge-netd IPC 离线，无法校验候选配置")?;
            match reply {
                NetdReply::CheckResult { valid: true, .. } => Ok(()),
                NetdReply::CheckResult {
                    valid: false,
                    errors,
                    ..
                } => {
                    let msg = if errors.is_empty() {
                        "候选配置未通过 surge-netd 校验".to_owned()
                    } else {
                        errors.join("\n")
                    };
                    Err(anyhow!(msg))
                }
                NetdReply::Error { message, .. } => Err(anyhow!(message)),
                other => Err(anyhow!("Unexpected netd CheckDataPlane reply: {other:?}")),
            }
        })
    }

    fn start<'a>(&'a self, request: KernelStartRequest<'a>) -> DriverFuture<'a, Result<()>> {
        Box::pin(async move {
            let spec = request
                .linux_spec
                .context("Missing LinuxDataPlaneSpec for LinuxNetdKernelDriver::start")?;
            let patched = self.patch_spec(spec);
            let reply = self
                .call(&NetdRequest::ApplyDataPlane {
                    spec: Box::new(patched),
                })
                .await
                .context("surge-netd IPC 离线，无法启动数据面")?;
            match reply {
                NetdReply::DataPlaneApplied {
                    status,
                    internal_fetch,
                    ..
                } => {
                    *self.internal_fetch.write() = internal_fetch.map(|creds| {
                        RemoteFetchProxy::authenticated(creds.port, creds.username, creds.password)
                    });
                    self.update_cached_status(*status);
                    Ok(())
                }
                NetdReply::Error { message, .. } => Err(anyhow!(message)),
                other => Err(anyhow!("Unexpected netd ApplyDataPlane reply: {other:?}")),
            }
        })
    }

    fn stop(&self) -> DriverFuture<'_, Result<()>> {
        Box::pin(async move {
            let reply = self
                .call(&NetdRequest::StopDataPlane {
                    reason: StopReason::AdminRequested,
                })
                .await
                .context("surge-netd IPC 离线，无法停止数据面")?;
            *self.internal_fetch.write() = None;
            match reply {
                NetdReply::Ok { .. } | NetdReply::Status { .. } => Ok(()),
                NetdReply::Error { message, .. } => Err(anyhow!(message)),
                other => Err(anyhow!("Unexpected netd StopDataPlane reply: {other:?}")),
            }
        })
    }

    fn running_state(&self) -> DriverFuture<'_, KernelRunningState> {
        Box::pin(async move {
            match self.get_gateway_status().await {
                Ok(status) => KernelRunningState {
                    running: matches!(
                        status.data_plane_state,
                        DataPlaneState::Running | DataPlaneState::Starting
                    ),
                    last_exit_error: status.last_error,
                },
                Err(_) => KernelRunningState {
                    running: false,
                    last_exit_error: None,
                },
            }
        })
    }

    fn supports_kernel_install(&self) -> bool {
        false
    }

    fn is_stopped_at_initialization(&self) -> bool {
        false
    }

    fn internal_fetch_proxy(&self) -> Option<RemoteFetchProxy> {
        self.internal_fetch.read().clone()
    }

    fn shutdown_sync(&self) {
        // Intentionally a no-op: stopping or crashing `surge-webd` MUST NOT disturb
        // the running `surge-netd` data plane or fail-closed gateway protection.
    }
}
