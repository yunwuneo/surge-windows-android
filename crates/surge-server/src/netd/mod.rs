#![cfg(target_os = "linux")]

pub mod cli;
pub mod conntrack;
pub mod dns;
pub mod ipv6;
pub mod nftables;
pub mod routing;
pub mod sysctl;
pub mod trial;
pub mod watchdog;

pub use cli::{run_gateway_cli, run_netd_protect, run_netd_stop_guard, run_netd_sysctl};

use crate::ipc::{
    authorize_stream, collect_local_host_ips, ct_mark_for, read_frame_async, resolve_webd_uid,
    write_frame_async, DataPlaneState, ExplicitProxyConfig, FailurePolicy, FallbackAction,
    FallbackRecord, GatewayConfig, GatewayPhase, GatewayStatus, InternalFetchCredentials,
    Ipv4GatewayState, Ipv6CheckReport, LinuxDataPlaneSpec, NetdEvent, NetdReply, NetdRequest,
    NetworkTrialCandidate, PeerRole, PreflightCheckItem, PreflightCheckStatus, PreflightReport,
    StopReason, SystemDiagnostics, TrialState, WatchdogSnapshot, CT_MARK_CLASS_DIRECT,
    CT_MARK_CLASS_DNS, CT_MARK_CLASS_PROXY, DEFAULT_GATEWAY_HOST_CONFIG, DEFAULT_GEOIP_CN_PATH,
    DEFAULT_INTERNAL_FETCH_PORT, DEFAULT_KERNEL_PATH, DEFAULT_NETD_RUNTIME_DIR,
    DEFAULT_NETD_SOCKET_PATH, DEFAULT_NETD_STATE_DIR, IPC_FRAME_TIMEOUT, MAX_IPC_FRAME_BYTES,
    MAX_TRIAL_TTL_SECS, MIN_TRIAL_TTL_SECS,
};
use crate::kernel::{verified_kernel, VERSION as KERNEL_VERSION};
use crate::netd::conntrack::{flush_conntrack_flows, FlushFilter};
use crate::netd::dns::{
    check_port53_and_internal, effective_watchdog_probe_domain, preflight_fallback_path,
};
use crate::netd::ipv6::check_ipv6_coverage;
use crate::netd::nftables::{
    apply_gateway_ruleset, delete_surge_gateway_table, detect_foreign_forward_drop_warnings,
    detect_ssh_ports, effective_bypass_destinations, parse_ipv4_cidrs, surge_gateway_table_exists,
    NftGatewayMode, NftGatewaySpec,
};
use crate::netd::routing::{
    check_gateway_routing_conflicts, has_cap_net_admin, has_gateway_routing_residual,
    has_tun_device_node, has_tun_up, install_gateway_baseline, install_gateway_proxy_route,
    list_network_interfaces, remove_gateway_proxy_route, remove_gateway_routing_all,
    resolve_lan_interface, ResolvedLanInterface,
};
use crate::netd::sysctl::{
    inspect_sysctl_status, load_gateway_host_config, validate_lan_interface_name,
};
use crate::netd::trial::{ConfirmedNetworkState, PersistedDataPlane, PersistedTrial, StateStore};
use crate::netd::watchdog::{
    execute_watchdog_probe, phase_needs_watchdog, probe_clash_version, WatchdogProbeParams,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use rand::{rngs::OsRng, TryRngCore};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use surge_engine::compiler::{
    compile_linux_server, validate_linux_server_profile, CompileOptions, CompileTarget,
    CompiledSingBoxPlan, LanListenEndpoint, LinuxServerCompileOptions, LoopbackAuthInbound,
};
use surge_engine::{default_platform_hooks, redact_singbox_stderr, PlatformNetworkHooks};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, Mutex};

const KERNEL_READY_TIMEOUT: Duration = Duration::from_secs(8);
const KERNEL_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const KERNEL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_WATCHDOG_HISTORY: usize = 50;
const MAX_FALLBACK_HISTORY: usize = 50;
const EVENT_CHANNEL_CAPACITY: usize = 128;
const MAX_STAGED_RULESET_FILES: usize = 128;
const MAX_STAGED_RULESETS_BYTES: u64 = 24 * 1024 * 1024;
const MAX_GEOIP_SRS_BYTES: usize = 16 * 1024 * 1024;

/// Extract explicit non-systemd `--unsafe-test-host-config <abs-path>` flag for isolated test labs.
/// Refuses to operate when invoked under systemd (`INVOCATION_ID` set).
pub(crate) fn strip_test_host_config_flag(
    args: &[OsString],
) -> Result<(Option<PathBuf>, Vec<OsString>)> {
    let mut override_path: Option<PathBuf> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--unsafe-test-host-config" {
            ensure!(
                std::env::var_os("INVOCATION_ID").is_none(),
                "--unsafe-test-host-config is forbidden under systemd"
            );
            let val = args
                .get(i + 1)
                .context("--unsafe-test-host-config requires an absolute file path")?;
            let path = PathBuf::from(val);
            ensure!(
                path.is_absolute(),
                "--unsafe-test-host-config must be an absolute path"
            );
            override_path = Some(path);
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((override_path, rest))
}

#[derive(Debug, Clone)]
pub struct NetdPaths {
    pub socket: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub host_config: PathBuf,
    pub kernel: PathBuf,
    pub geoip_cn: PathBuf,
}

impl NetdPaths {
    #[allow(dead_code)]
    pub fn from_env() -> Result<Self> {
        Self::from_env_with_test_host_config(None)
    }

    pub fn from_env_with_test_host_config(test_host_config: Option<PathBuf>) -> Result<Self> {
        fn abs(var: &str, default: &str) -> Result<PathBuf> {
            let path = std::env::var_os(var).map_or_else(|| PathBuf::from(default), PathBuf::from);
            ensure!(path.is_absolute(), "{var} must be an absolute path");
            Ok(path)
        }
        // In production builds, NEVER trust `SURGE_GATEWAY_HOST_CONFIG` env var so privileged
        // root `netd-sysctl` / `gateway` commands remain locked to `/etc/surge-server/`.
        let host_config = if let Some(path) = test_host_config {
            ensure!(
                path.is_absolute(),
                "test host config path must be an absolute path"
            );
            path
        } else {
            #[cfg(test)]
            {
                abs("SURGE_GATEWAY_HOST_CONFIG", DEFAULT_GATEWAY_HOST_CONFIG)?
            }
            #[cfg(not(test))]
            {
                PathBuf::from(DEFAULT_GATEWAY_HOST_CONFIG)
            }
        };
        Ok(Self {
            socket: abs("SURGE_NETD_SOCKET", DEFAULT_NETD_SOCKET_PATH)?,
            state_dir: abs("SURGE_NETD_STATE_DIR", DEFAULT_NETD_STATE_DIR)?,
            runtime_dir: abs("SURGE_NETD_RUNTIME_DIR", DEFAULT_NETD_RUNTIME_DIR)?,
            host_config,
            kernel: abs("SURGE_KERNEL", DEFAULT_KERNEL_PATH)?,
            geoip_cn: abs("SURGE_GEOIP_CN", DEFAULT_GEOIP_CN_PATH)?,
        })
    }
}

fn random_hex(num_bytes: usize) -> Result<String> {
    let mut bytes = vec![0u8; num_bytes];
    OsRng
        .try_fill_bytes(&mut bytes)
        .context("generate random bytes from OsRng")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn lookup_gid_by_name(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut grp = MaybeUninit::<libc::group>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::group = std::ptr::null_mut();
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        Some(unsafe { (*result).gr_gid })
    } else {
        None
    }
}

fn effective_min_trial_ttl_secs() -> u16 {
    if let Ok(raw) = std::env::var("SURGE_NETD_TRIAL_MIN_SECS") {
        if let Ok(val) = raw.trim().parse::<u16>() {
            if (1..=MIN_TRIAL_TTL_SECS).contains(&val) {
                return val;
            }
        }
    }
    MIN_TRIAL_TTL_SECS
}

fn validate_incoming_request(req: &NetdRequest) -> Result<()> {
    if let NetdRequest::BeginNetworkTrial { ttl_secs, .. } = req {
        let min_ttl = effective_min_trial_ttl_secs();
        ensure!(
            (min_ttl..=MAX_TRIAL_TTL_SECS).contains(ttl_secs),
            "Trial TTL must be between {min_ttl} and {MAX_TRIAL_TTL_SECS} seconds"
        );
        return Ok(());
    }
    req.validate()
}

struct SpawnRequest {
    executable: String,
    binary_fd: std::os::fd::RawFd,
    workdir: PathBuf,
    verb: &'static str,
    config_file: File,
    keep_tun_cap: bool,
    capture_stderr: bool,
    reply: std::sync::mpsc::SyncSender<Result<Child>>,
}

/// Manages the verified `sing-box` descriptor and spawns children from a dedicated long-lived
/// OS thread. On Linux, `PR_SET_PDEATHSIG(SIGKILL)` tracks the spawning *thread* (not the whole
/// thread group), so spawning from a transient `tokio::spawn_blocking` worker would falsely kill
/// `sing-box` when tokio retires an idle worker thread. Using a dedicated spawner thread that
/// lives for the full lifetime of `surge-netd` avoids false triggers while guaranteeing instant
/// `SIGKILL` delivery whenever `surge-netd` crashes or is `SIGKILL`ed.
struct ManagedKernel {
    binary: File,
    binary_stamp: (u64, i64, i64),
    spawner_tx: std::sync::mpsc::Sender<SpawnRequest>,
}

impl ManagedKernel {
    fn new(binary: File) -> Result<Self> {
        let flags = unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_GETFD) };
        ensure!(flags >= 0, "inspect verified sing-box descriptor flags");
        if flags & libc::FD_CLOEXEC == 0 {
            ensure!(
                unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) }
                    == 0,
                "set FD_CLOEXEC on verified sing-box descriptor"
            );
        }
        let meta = binary.metadata()?;
        let stamp = (meta.size(), meta.ctime(), meta.ctime_nsec());
        let (spawner_tx, spawner_rx) = std::sync::mpsc::channel::<SpawnRequest>();
        std::thread::Builder::new()
            .name("surge-kernel-spawner".into())
            .spawn(move || {
                while let Ok(req) = spawner_rx.recv() {
                    let res = execute_singbox_spawn(
                        req.executable,
                        req.binary_fd,
                        &req.workdir,
                        req.verb,
                        &req.config_file,
                        req.keep_tun_cap,
                        req.capture_stderr,
                    );
                    let _ = req.reply.send(res);
                }
            })
            .context("start persistent kernel spawner thread")?;
        Ok(Self {
            binary,
            binary_stamp: stamp,
            spawner_tx,
        })
    }

    fn verify_unchanged(&self) -> Result<()> {
        let meta = self.binary.metadata()?;
        ensure!(
            (meta.size(), meta.ctime(), meta.ctime_nsec()) == self.binary_stamp,
            "verified sing-box binary changed; restart surge-netd to re-verify"
        );
        Ok(())
    }

    fn spawn_singbox(
        &self,
        workdir: &Path,
        verb: &'static str,
        config_file: &File,
        keep_tun_cap: bool,
        capture_stderr: bool,
    ) -> Result<Child> {
        self.verify_unchanged()?;
        let binary_fd = self.binary.as_raw_fd();
        let executable = format!("/proc/self/fd/{binary_fd}");
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let req = SpawnRequest {
            executable,
            binary_fd,
            workdir: workdir.to_path_buf(),
            verb,
            config_file: config_file.try_clone()?,
            keep_tun_cap,
            capture_stderr,
            reply: reply_tx,
        };
        self.spawner_tx
            .send(req)
            .map_err(|_| anyhow!("kernel spawner thread is unavailable"))?;
        reply_rx
            .recv()
            .map_err(|_| anyhow!("kernel spawner thread closed without reply"))?
    }

    fn check_config_json(
        &self,
        runtime_dir: &Path,
        config_json: &serde_json::Value,
    ) -> Result<File> {
        let mut config = tempfile::tempfile_in(runtime_dir)
            .context("create anonymous kernel configuration file")?;
        serde_json::to_writer(&config, config_json)
            .map_err(|_| anyhow!("serialize compiled sing-box configuration"))?;
        config.seek(SeekFrom::Start(0))?;

        let mut child = self.spawn_singbox(runtime_dir, "check", &config, false, true)?;
        let deadline = Instant::now() + KERNEL_READY_TIMEOUT;
        loop {
            match child.try_wait()? {
                Some(status) if status.success() => {
                    config.seek(SeekFrom::Start(0))?;
                    return Ok(config);
                }
                Some(_) => {
                    let mut stderr = String::new();
                    if let Some(pipe) = child.stderr.take() {
                        let mut buf = Vec::new();
                        let _ = pipe.take(8192).read_to_end(&mut buf);
                        stderr = redact_singbox_stderr(&buf, config_json);
                    }
                    if stderr.is_empty() {
                        bail!("sing-box check rejected compiled configuration");
                    }
                    bail!("sing-box check rejected compiled configuration: {stderr}");
                }
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("sing-box check timed out");
                }
                None => std::thread::sleep(KERNEL_POLL_INTERVAL),
            }
        }
    }
}

fn execute_singbox_spawn(
    executable: String,
    binary_fd: std::os::fd::RawFd,
    workdir: &Path,
    verb: &'static str,
    config_file: &File,
    keep_tun_cap: bool,
    capture_stderr: bool,
) -> Result<Child> {
    let parent_pid = unsafe { libc::getpid() };
    let mut cmd = Command::new(executable);
    cmd.args([verb, "-c", "/proc/self/fd/0"])
        .current_dir(workdir)
        .env_clear()
        .stdin(Stdio::from(config_file.try_clone()?))
        .stdout(Stdio::null())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            let flags = libc::fcntl(binary_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(binary_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !keep_tun_cap
                && libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
        .with_context(|| format!("spawn verified sing-box {verb}"))
}

struct RunningKernel {
    child: Child,
    controller_addr: String,
    controller_secret: String,
    mixed_port: u16,
    tun_enabled_in_kernel: bool,
    gateway_dns_listen: Option<(Ipv4Addr, u16)>,
    internal_fetch: InternalFetchCredentials,
}

impl RunningKernel {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        unsafe {
            let _ = libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + KERNEL_STOP_TIMEOUT;
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(KERNEL_POLL_INTERVAL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RunningKernel {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct ActiveTrial {
    persisted: PersistedTrial,
    deadline: Instant,
}

struct NetdCore {
    paths: NetdPaths,
    store: StateStore,
    kernel: ManagedKernel,
    platform: Arc<dyn PlatformNetworkHooks>,
    events: broadcast::Sender<NetdEvent>,

    // Active (possibly under-trial) configuration
    gateway: GatewayConfig,
    explicit_proxy: ExplicitProxyConfig,
    local_tun_enabled: bool,
    local_tun_active_routes: bool,
    ipv6_confirmed_ipv4_only: bool,
    network_revision: u64,
    epoch: u32,

    // Runtime & state machine
    running: Option<RunningKernel>,
    last_spec: Option<LinuxDataPlaneSpec>,
    stopped_by_admin: bool,
    data_plane_state: DataPlaneState,
    phase: GatewayPhase,
    ipv4_gateway_state: Ipv4GatewayState,
    last_error: Option<String>,

    active_trial: Option<ActiveTrial>,
    active_fallback: Option<FallbackRecord>,
    fallback_history: Vec<FallbackRecord>,
    watchdog: WatchdogSnapshot,
    watchdog_history: VecDeque<WatchdogSnapshot>,
    watchdog_generation: u64,
    ipv6_report: Ipv6CheckReport,
}

impl NetdCore {
    fn init(
        paths: NetdPaths,
        store: StateStore,
        kernel: ManagedKernel,
        events: broadcast::Sender<NetdEvent>,
    ) -> Result<Self> {
        let platform = default_platform_hooks();
        let _ = platform.cleanup_local_tun(&paths.state_dir);

        // If a pending_trial.json survived a crash/restart, discard the unconfirmed trial
        // and strictly restore confirmed_config.json!
        let had_pending_trial = store.load_pending_trial()?.is_some();
        if had_pending_trial {
            tracing::warn!("detected unconfirmed pending_trial.json on startup; rolling back to confirmed_config.json");
            store.clear_pending_trial()?;
        }

        let confirmed = store.load_confirmed()?.unwrap_or_default();
        let last_dp = store.load_last_dataplane()?;

        let mut core = Self {
            paths,
            store,
            kernel,
            platform,
            events,
            gateway: confirmed.gateway,
            explicit_proxy: confirmed.explicit_proxy,
            local_tun_enabled: confirmed.local_tun_enabled,
            local_tun_active_routes: false,
            ipv6_confirmed_ipv4_only: confirmed.ipv6_confirmed_ipv4_only,
            network_revision: confirmed.network_revision.max(1),
            epoch: confirmed.epoch.max(1),
            running: None,
            last_spec: last_dp.as_ref().map(|d| d.spec.clone()),
            stopped_by_admin: last_dp.as_ref().is_some_and(|d| d.stopped_by_admin),
            data_plane_state: DataPlaneState::Stopped,
            phase: GatewayPhase::Disabled,
            ipv4_gateway_state: Ipv4GatewayState::Disabled,
            last_error: None,
            active_trial: None,
            active_fallback: None,
            fallback_history: confirmed.fallback_history,
            watchdog: WatchdogSnapshot::default(),
            watchdog_history: VecDeque::with_capacity(MAX_WATCHDOG_HISTORY),
            watchdog_generation: 1,
            ipv6_report: Ipv6CheckReport::default(),
        };

        if core.gateway.enabled {
            // Immediately enforce FailClosed BEFORE launching sing-box (zero leak window).
            if let Err(err) =
                core.apply_gateway_network_mode(NftGatewayMode::FailClosed, None, true, true)
            {
                core.last_error = Some(format!("启动安装 FailClosed 保护失败: {err:#}"));
                core.phase = GatewayPhase::DegradedFailClosed;
                core.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
            } else {
                core.phase = if core.stopped_by_admin {
                    GatewayPhase::StoppedFailClosed
                } else {
                    GatewayPhase::InitializingFailClosed
                };
                core.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
            }
        } else if had_pending_trial
            || surge_gateway_table_exists().unwrap_or(false)
            || has_gateway_routing_residual()
        {
            // Clean up any residual nftables table / policy routes left behind by an
            // unconfirmed `disabled -> enabled` trial crash so management & LAN never stay locked.
            tracing::warn!(
                had_pending_trial,
                "gateway is disabled in confirmed_config.json but residual gateway rules/routes exist; cleaning up"
            );
            if let Err(err) = delete_surge_gateway_table() {
                tracing::error!(%err, "failed to delete residual table ip surge_gateway on startup");
            }
            if let Err(err) = remove_gateway_routing_all() {
                tracing::error!(%err, "failed to remove residual gateway policy routing on startup");
            }
        }

        core.refresh_ipv6_report();

        // Automatically resume last applied data plane on daemon restart unless admin explicitly stopped it.
        if let Some(spec) = core.last_spec.clone() {
            if !core.stopped_by_admin {
                if let Err(err) = core.launch_data_plane(&spec, false) {
                    tracing::error!(%err, "failed to auto-resume data plane on startup");
                    core.data_plane_state = DataPlaneState::Error;
                    core.last_error = Some(format!("重启自动恢复数据面失败: {err:#}"));
                    if core.gateway.enabled {
                        core.phase = GatewayPhase::DegradedFailClosed;
                        core.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                    }
                }
            }
        }

        Ok(core)
    }

    fn next_epoch(&mut self) -> u32 {
        let next = (self.epoch.wrapping_add(1)) & 0x0fff;
        self.epoch = if next == 0 { 1 } else { next };
        self.epoch
    }

    fn persist_confirmed(&self) -> Result<()> {
        let state = ConfirmedNetworkState {
            version: 1,
            gateway: self.gateway.clone(),
            explicit_proxy: self.explicit_proxy.clone(),
            local_tun_enabled: self.local_tun_enabled,
            ipv6_confirmed_ipv4_only: self.ipv6_confirmed_ipv4_only,
            network_revision: self.network_revision,
            epoch: self.epoch,
            fallback_history: self.fallback_history.clone(),
        };
        self.store.save_confirmed(&state)
    }

    fn persist_last_dataplane(&self) -> Result<()> {
        if let Some(spec) = &self.last_spec {
            let dp = PersistedDataPlane::new(spec.clone(), self.stopped_by_admin);
            self.store.save_last_dataplane(&dp)?;
        }
        Ok(())
    }

    fn emit_status_changed(&mut self) {
        let status = self.build_status();
        let _ = self.events.send(NetdEvent::GatewayStateChanged {
            status: Box::new(status),
        });
    }

    fn emit_trial_tick(&self) {
        let trial = self.current_trial_state();
        let _ = self.events.send(NetdEvent::TrialTick { trial });
    }

    fn current_trial_state(&self) -> Option<TrialState> {
        let active = self.active_trial.as_ref()?;
        let remaining_secs = active
            .deadline
            .checked_duration_since(Instant::now())
            .map_or(0, |d| d.as_secs());
        let mut t = active.persisted.trial.clone();
        t.remaining_secs = remaining_secs;
        Some(t)
    }

    fn refresh_ipv6_report(&mut self) {
        let managed =
            parse_ipv4_cidrs(&self.gateway.managed_clients, "managedClients").unwrap_or_default();
        self.ipv6_report = check_ipv6_coverage(
            self.gateway.enabled,
            &self.gateway.lan_interface,
            &managed,
            self.ipv6_confirmed_ipv4_only,
        );
    }

    fn build_status(&mut self) -> GatewayStatus {
        self.refresh_ipv6_report();
        let host_ready = load_gateway_host_config(&self.paths.host_config, false)
            .ok()
            .flatten()
            .is_some();
        let kernel_pid =
            self.running
                .as_mut()
                .and_then(|k| if k.is_alive() { Some(k.pid()) } else { None });
        let internal_fetch_port = self.running.as_ref().map(|k| k.internal_fetch.port);

        GatewayStatus {
            data_plane_state: self.data_plane_state,
            ipv4_gateway_state: self.ipv4_gateway_state,
            phase: self.phase,
            ipv6_coverage: self.ipv6_report.coverage,
            takeover_status: self.ipv6_report.takeover_status,
            local_tun_enabled: self.local_tun_enabled,
            gateway_host_ready: host_ready,
            local_tun_capable: has_cap_net_admin() && has_tun_device_node(),
            kernel_version: KERNEL_VERSION.to_owned(),
            kernel_verified: true,
            kernel_pid,
            internal_fetch_port,
            active_epoch: self.epoch,
            last_error: self.last_error.clone(),
            pending_trial: self.current_trial_state(),
            active_fallback: self.active_fallback.clone(),
            fallback_history: self.fallback_history.clone(),
            watchdog: self.watchdog.clone(),
            ipv6_report: self.ipv6_report.clone(),
            config: self.gateway.clone(),
            explicit_proxy: self.explicit_proxy.clone(),
            network_revision: self.network_revision,
        }
    }

    fn build_diagnostics(&mut self) -> SystemDiagnostics {
        self.refresh_ipv6_report();
        let host_cfg = load_gateway_host_config(&self.paths.host_config, false)
            .ok()
            .flatten();
        let allowed_ifaces = host_cfg
            .as_ref()
            .map(|c| c.allowed_lan_interfaces.clone())
            .unwrap_or_default();
        let interfaces = list_network_interfaces(&allowed_ifaces).unwrap_or_default();

        let lan_iface = if !self.gateway.lan_interface.trim().is_empty() {
            Some(self.gateway.lan_interface.as_str())
        } else {
            host_cfg
                .as_ref()
                .and_then(|c| c.primary_lan_interface.as_deref())
        };
        let resolved_gw_ip = lan_iface.and_then(|iface| {
            resolve_lan_interface(iface, self.gateway.gateway_ip.as_deref())
                .ok()
                .map(|r| r.gateway_ip)
        });
        let owned_dns = self.running.as_ref().and_then(|k| k.gateway_dns_listen);
        let port53_check =
            check_port53_and_internal(resolved_gw_ip, self.gateway.dns_internal_port, owned_dns);
        let sysctl_status = inspect_sysctl_status(lan_iface);
        let firewall_warnings = detect_foreign_forward_drop_warnings();

        SystemDiagnostics {
            interfaces,
            port53_check,
            sysctl_status,
            firewall_warnings,
            ipv6_check: self.ipv6_report.clone(),
            watchdog_history: self.watchdog_history.iter().cloned().collect(),
            recovery_guide: vec![
                "查看状态：sudo surge-server gateway status".into(),
                "立即回滚试用：sudo surge-server gateway rollback".into(),
                "紧急停用网关并彻底清理规则/路由/sysctl：sudo surge-server gateway recover --disable".into(),
            ],
        }
    }

    fn resolve_explicit_listen_ip(&self, ep: &ExplicitProxyConfig) -> Result<Option<Ipv4Addr>> {
        if !ep.lan_enabled {
            return Ok(None);
        }
        if let Some(ip_str) = ep
            .listen_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ip: Ipv4Addr = ip_str
                .parse()
                .with_context(|| format!("invalid explicitProxy.listenIp '{ip_str}'"))?;
            ensure!(
                !ip.is_unspecified(),
                "explicitProxy.listenIp must not be 0.0.0.0"
            );
            return Ok(Some(ip));
        }
        if let Some(iface) = ep
            .listen_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let resolved = resolve_lan_interface(iface, None)?;
            return Ok(Some(resolved.gateway_ip));
        }
        if !self.gateway.lan_interface.trim().is_empty() {
            let resolved = resolve_lan_interface(
                &self.gateway.lan_interface,
                self.gateway.gateway_ip.as_deref(),
            )?;
            return Ok(Some(resolved.gateway_ip));
        }
        bail!(
            "explicitProxy.lanEnabled requires listenIp, listenInterface, or gateway.lanInterface"
        )
    }

    fn build_nft_spec(
        &self,
        gw: &GatewayConfig,
        ep: &ExplicitProxyConfig,
        mode: NftGatewayMode,
        epoch: u32,
        fallback_dns_ip: Option<Ipv4Addr>,
    ) -> Result<(NftGatewaySpec, ResolvedLanInterface)> {
        let resolved = resolve_lan_interface(&gw.lan_interface, gw.gateway_ip.as_deref())?;
        let managed = parse_ipv4_cidrs(&gw.managed_clients, "managedClients")?;
        let bypass = parse_ipv4_cidrs(&gw.bypass_destinations, "bypassDestinations")?;
        let dns_allowed = if gw.dns_allowed_cidrs.is_empty() {
            managed.clone()
        } else {
            parse_ipv4_cidrs(&gw.dns_allowed_cidrs, "dnsAllowedCidrs")?
        };
        let webui_allowed = parse_ipv4_cidrs(&gw.webui_allowed_cidrs, "webuiAllowedCidrs")?;
        let explicit_proxy_allowed =
            parse_ipv4_cidrs(&ep.allowed_cidrs, "explicitProxy.allowedCidrs")?;

        let mut lan_explicit_ports = Vec::new();
        if ep.lan_enabled {
            if ep.http_port > 0 {
                lan_explicit_ports.push(ep.http_port);
            }
            if let Some(sp) = ep.socks_port.filter(|p| *p > 0 && *p != ep.http_port) {
                lan_explicit_ports.push(sp);
            }
        }

        let spec = NftGatewaySpec {
            mode,
            epoch,
            lan_interface: resolved.iface.clone(),
            gateway_ip: resolved.gateway_ip,
            lan_subnet: Some(resolved.lan_subnet),
            managed_clients: managed,
            bypass_destinations: bypass,
            explicit_proxy_allowed,
            dns_allowed,
            webui_allowed,
            ssh_ports: detect_ssh_ports(),
            dns_internal_port: gw.dns_internal_port.max(1),
            fallback_dns_ip,
            webui_port: gw.webui_port,
            enforce_webui_acl: gw.webui_port > 0,
            lan_explicit_ports,
        };
        Ok((spec, resolved))
    }

    fn bump_watchdog_generation(&mut self) {
        self.watchdog_generation = self.watchdog_generation.wrapping_add(1);
    }

    fn apply_gateway_network_mode(
        &mut self,
        mode: NftGatewayMode,
        fallback_dns_ip: Option<Ipv4Addr>,
        bump_epoch: bool,
        flush_conntrack: bool,
    ) -> Result<()> {
        let epoch = if bump_epoch {
            self.bump_watchdog_generation();
            self.next_epoch()
        } else {
            self.epoch.max(1)
        };
        let (nft_spec, resolved) = self.build_nft_spec(
            &self.gateway,
            &self.explicit_proxy,
            mode,
            epoch,
            fallback_dns_ip,
        )?;
        let effective_bypass =
            effective_bypass_destinations(nft_spec.lan_subnet, &nft_spec.bypass_destinations);

        match mode {
            NftGatewayMode::FailClosed => {
                apply_gateway_ruleset(&nft_spec)?;
                install_gateway_baseline(&resolved.iface)?;
                let _ = remove_gateway_proxy_route();
                if flush_conntrack {
                    let summary = flush_conntrack_flows(&FlushFilter {
                        flush_stale_direct: true,
                        purge_managed_non_current: false,
                        managed_clients: nft_spec.managed_clients.clone(),
                        bypass_destinations: effective_bypass,
                        dns_allowed: nft_spec.dns_allowed.clone(),
                        gateway_ip: Some(resolved.gateway_ip),
                        keep_marks: Vec::new(),
                    });
                    tracing::info!(
                        method = summary.method,
                        inspected = summary.inspected,
                        deleted = summary.deleted,
                        warning = ?summary.warning,
                        "flushed conntrack flows on FailClosed transition"
                    );
                }
            }
            NftGatewayMode::ProxyActive => {
                install_gateway_baseline(&resolved.iface)?;
                install_gateway_proxy_route()?;
                apply_gateway_ruleset(&nft_spec)?;
                if flush_conntrack {
                    let keep_marks = vec![
                        ct_mark_for(epoch, CT_MARK_CLASS_PROXY),
                        ct_mark_for(epoch, CT_MARK_CLASS_DNS),
                    ];
                    let summary = flush_conntrack_flows(&FlushFilter {
                        flush_stale_direct: true,
                        purge_managed_non_current: true,
                        managed_clients: nft_spec.managed_clients.clone(),
                        bypass_destinations: effective_bypass,
                        dns_allowed: nft_spec.dns_allowed.clone(),
                        gateway_ip: Some(resolved.gateway_ip),
                        keep_marks,
                    });
                    tracing::info!(
                        method = summary.method,
                        inspected = summary.inspected,
                        deleted = summary.deleted,
                        warning = ?summary.warning,
                        "flushed stale direct/unmarked conntrack flows on ProxyActive transition"
                    );
                }
            }
            NftGatewayMode::DirectFallback => {
                install_gateway_baseline(&resolved.iface)?;
                let _ = remove_gateway_proxy_route();
                apply_gateway_ruleset(&nft_spec)?;
                if flush_conntrack {
                    let keep_marks = vec![ct_mark_for(epoch, CT_MARK_CLASS_DIRECT)];
                    let summary = flush_conntrack_flows(&FlushFilter {
                        flush_stale_direct: true,
                        purge_managed_non_current: true,
                        managed_clients: nft_spec.managed_clients.clone(),
                        bypass_destinations: effective_bypass,
                        dns_allowed: nft_spec.dns_allowed.clone(),
                        gateway_ip: Some(resolved.gateway_ip),
                        keep_marks,
                    });
                    tracing::info!(
                        method = summary.method,
                        inspected = summary.inspected,
                        deleted = summary.deleted,
                        warning = ?summary.warning,
                        "flushed non-current managed conntrack flows on DirectFallback transition"
                    );
                }
            }
        }
        Ok(())
    }

    fn stage_rulesets_into(
        &self,
        spec: &LinuxDataPlaneSpec,
        rulesets_dir: &Path,
        enforce_quota: bool,
    ) -> Result<(
        BTreeMap<String, PathBuf>,
        Option<PathBuf>,
        BTreeSet<OsString>,
        Vec<PathBuf>,
    )> {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(rulesets_dir)
            .with_context(|| format!("create private rulesets dir {}", rulesets_dir.display()))?;
        fs::set_permissions(rulesets_dir, fs::Permissions::from_mode(0o700))?;

        let mut existing_files = 0usize;
        let mut existing_bytes = 0u64;
        if enforce_quota {
            if let Ok(entries) = fs::read_dir(rulesets_dir) {
                for entry in entries.flatten() {
                    if let Ok(meta) = entry.metadata() {
                        if meta.is_file() {
                            existing_files += 1;
                            existing_bytes = existing_bytes.saturating_add(meta.len());
                        }
                    }
                }
            }
        }

        let mut mapped = BTreeMap::new();
        let mut active_names = BTreeSet::new();
        let mut newly_created = Vec::new();
        for rs in &spec.inline_rule_sets {
            ensure!(
                rs.sha256.len() == 64
                    && rs
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "inline rule-set sha256 must be 64 lowercase hex characters"
            );
            let filename = format!("{}.json", rs.sha256);
            let target = rulesets_dir.join(&filename);
            if !target.is_file() {
                if enforce_quota {
                    existing_files += 1;
                    existing_bytes = existing_bytes.saturating_add(rs.content_json.len() as u64);
                    ensure!(
                        existing_files <= MAX_STAGED_RULESET_FILES
                            && existing_bytes <= MAX_STAGED_RULESETS_BYTES,
                        "staged rulesets directory quota exceeded (files={existing_files}/{MAX_STAGED_RULESET_FILES}, bytes={existing_bytes}/{MAX_STAGED_RULESETS_BYTES})"
                    );
                }
                let mut temp = tempfile::Builder::new()
                    .prefix(".rs-")
                    .tempfile_in(rulesets_dir)?;
                temp.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600))?;
                temp.as_file_mut().write_all(rs.content_json.as_bytes())?;
                temp.as_file_mut().flush()?;
                temp.persist(&target).map_err(|e| e.error)?;
                newly_created.push(target.clone());
            }
            active_names.insert(OsString::from(filename));
            mapped.insert(rs.url.clone(), target);
        }

        let staged_geoip = if spec.use_geoip_cn {
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.paths.geoip_cn)
            {
                Ok(file) => {
                    let meta = file.metadata().context("inspect geoip-cn.srs fd")?;
                    ensure!(
                        meta.is_file() && meta.uid() == 0,
                        "geoip-cn.srs {} must be a root-owned regular file",
                        self.paths.geoip_cn.display()
                    );
                    ensure!(
                        meta.len() <= MAX_GEOIP_SRS_BYTES as u64,
                        "geoip-cn.srs exceeds size limit ({MAX_GEOIP_SRS_BYTES} bytes)"
                    );
                    let mut bytes = Vec::with_capacity(meta.len() as usize);
                    file.take((MAX_GEOIP_SRS_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .context("read geoip-cn.srs for staging")?;
                    ensure!(
                        bytes.len() <= MAX_GEOIP_SRS_BYTES,
                        "geoip-cn.srs exceeds size limit ({MAX_GEOIP_SRS_BYTES} bytes)"
                    );
                    let dest = rulesets_dir.join("geoip-cn.srs");
                    let mut temp = tempfile::Builder::new()
                        .prefix(".geoip-")
                        .tempfile_in(rulesets_dir)?;
                    temp.as_file()
                        .set_permissions(fs::Permissions::from_mode(0o600))?;
                    temp.as_file_mut().write_all(&bytes)?;
                    temp.as_file_mut().flush()?;
                    let existed = dest.is_file();
                    temp.persist(&dest).map_err(|e| e.error)?;
                    if !existed {
                        newly_created.push(dest.clone());
                    }
                    active_names.insert(OsString::from("geoip-cn.srs"));
                    Some(dest)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "open geoip-cn.srs {} with O_NOFOLLOW",
                            self.paths.geoip_cn.display()
                        )
                    });
                }
            }
        } else {
            None
        };

        Ok((mapped, staged_geoip, active_names, newly_created))
    }

    fn gc_unreferenced_rulesets(&self, rulesets_dir: &Path, keep_names: &BTreeSet<OsString>) {
        let Ok(entries) = fs::read_dir(rulesets_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !keep_names.contains(&name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn build_compile_options(
        &self,
        spec: &LinuxDataPlaneSpec,
        rulesets_dir: PathBuf,
        remote_rule_sets: BTreeMap<String, PathBuf>,
        staged_geoip: Option<PathBuf>,
        local_tun: bool,
    ) -> Result<(
        CompileOptions,
        LinuxServerCompileOptions,
        InternalFetchCredentials,
        Option<(Ipv4Addr, u16)>,
    )> {
        let mut fetch_port = DEFAULT_INTERNAL_FETCH_PORT;
        if fetch_port == spec.mixed_port || Some(fetch_port) == spec.socks_port {
            fetch_port = 16154;
        }
        let fetch_creds = InternalFetchCredentials {
            port: fetch_port,
            username: format!("surge-{}", random_hex(8)?),
            password: random_hex(16)?,
        };

        let mut gateway_dns_listen = None;
        let mut gateway_dns_pair = None;
        let mut blocked_internal_ports = Vec::new();
        let mut blocked_cidr_set = BTreeSet::new();
        let mut push_host_ip = |ip: IpAddr| {
            let canon = ip.to_canonical();
            if canon.is_unspecified() {
                return;
            }
            match canon {
                IpAddr::V4(v4) => {
                    blocked_cidr_set.insert(format!("{v4}/32"));
                    blocked_cidr_set.insert(format!("{}/128", v4.to_ipv6_mapped()));
                }
                IpAddr::V6(v6) => {
                    blocked_cidr_set.insert(format!("{v6}/128"));
                }
            }
        };
        for host_ip in collect_local_host_ips() {
            push_host_ip(host_ip);
        }

        if self.gateway.webui_port > 0 {
            blocked_internal_ports.push(self.gateway.webui_port);
        }

        if self.gateway.enabled {
            let resolved = resolve_lan_interface(
                &self.gateway.lan_interface,
                self.gateway.gateway_ip.as_deref(),
            )?;
            let dns_port = self.gateway.dns_internal_port.max(1);
            gateway_dns_listen = Some(LanListenEndpoint {
                listen: resolved.gateway_ip.to_string(),
                port: dns_port,
            });
            gateway_dns_pair = Some((resolved.gateway_ip, dns_port));
            blocked_internal_ports.push(dns_port);
            push_host_ip(IpAddr::V4(resolved.gateway_ip));
        }

        let mut lan_mixed_listen = None;
        let mut lan_socks_listen = None;
        if self.explicit_proxy.lan_enabled {
            if let Some(ip) = self.resolve_explicit_listen_ip(&self.explicit_proxy)? {
                lan_mixed_listen = Some(LanListenEndpoint {
                    listen: ip.to_string(),
                    port: self.explicit_proxy.http_port,
                });
                if let Some(sp) = self
                    .explicit_proxy
                    .socks_port
                    .filter(|p| *p > 0 && *p != self.explicit_proxy.http_port)
                {
                    lan_socks_listen = Some(LanListenEndpoint {
                        listen: ip.to_string(),
                        port: sp,
                    });
                }
                push_host_ip(IpAddr::V4(ip));
            }
        }
        let blocked_internal_cidrs: Vec<String> = blocked_cidr_set.into_iter().collect();

        let opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            outbound_mode: spec.outbound_mode,
            tun_enabled: local_tun,
            tun_file_descriptor: None,
            mixed_port: spec.mixed_port,
            socks_port: spec.socks_port,
            controller_addr: spec.controller_addr.clone(),
            controller_secret: spec.controller_secret.clone(),
            redact_controller_secret_for_preview: false,
            selected_policies: spec.selected_policies.clone(),
            local_geoip_cn_srs: staged_geoip,
            remote_rule_sets,
            mitm: spec.mitm.as_ref().map(|m| m.to_compile_bridge(false)),
        };

        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: self.gateway.enabled,
            gateway_dns_listen,
            lan_mixed_listen,
            lan_socks_listen,
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: fetch_creds.port,
                username: fetch_creds.username.clone(),
                password: fetch_creds.password.clone(),
            }),
            blocked_internal_ports,
            blocked_internal_cidrs,
            trusted_ruleset_dir: Some(rulesets_dir),
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: spec.mandatory_mitm_exclusions.clone(),
            dns_probe_domain: self
                .gateway
                .enabled
                .then(|| effective_watchdog_probe_domain(self.gateway.dns_probe_domain.as_deref())),
        };

        Ok((opts, linux_opts, fetch_creds, gateway_dns_pair))
    }

    fn handle_check_dataplane(&self, spec: &LinuxDataPlaneSpec) -> NetdReply {
        if let Err(err) = spec.validate_limits() {
            return NetdReply::CheckResult {
                valid: false,
                errors: vec![format!("{err:#}")],
                warnings: Vec::new(),
            };
        }
        let surge_cfg = match spec.build_surge_config() {
            Ok(cfg) => cfg,
            Err(err) => {
                return NetdReply::CheckResult {
                    valid: false,
                    errors: vec![format!("{err:#}")],
                    warnings: Vec::new(),
                };
            }
        };
        // Stage dry-run check rulesets strictly inside a disposable temp directory
        // (automatically removed when dropped) so repeated checks cannot fill `/run/surge-net/rulesets/`.
        let check_dir = match tempfile::Builder::new()
            .prefix(".check-rulesets-")
            .tempdir_in(&self.paths.runtime_dir)
        {
            Ok(d) => d,
            Err(err) => {
                return NetdReply::CheckResult {
                    valid: false,
                    errors: vec![format!(
                        "create temporary check rulesets dir failed: {err:#}"
                    )],
                    warnings: Vec::new(),
                };
            }
        };
        let (mapped, geoip, _, _) = match self.stage_rulesets_into(spec, check_dir.path(), false) {
            Ok(v) => v,
            Err(err) => {
                return NetdReply::CheckResult {
                    valid: false,
                    errors: vec![format!("{err:#}")],
                    warnings: Vec::new(),
                };
            }
        };
        let (opts, linux_opts, _, _) = match self.build_compile_options(
            spec,
            check_dir.path().to_path_buf(),
            mapped,
            geoip,
            spec.local_tun_enabled,
        ) {
            Ok(v) => v,
            Err(err) => {
                return NetdReply::CheckResult {
                    valid: false,
                    errors: vec![format!("{err:#}")],
                    warnings: Vec::new(),
                };
            }
        };

        let report = validate_linux_server_profile(&surge_cfg, &opts, &linux_opts);
        if !report.valid {
            return NetdReply::CheckResult {
                valid: false,
                errors: report.errors,
                warnings: report.warnings,
            };
        }

        match compile_linux_server(&surge_cfg, &opts, &linux_opts).and_then(|plan| {
            self.kernel
                .check_config_json(&self.paths.runtime_dir, &plan.config_json)?;
            Ok(plan.warnings)
        }) {
            Ok(warnings) => NetdReply::CheckResult {
                valid: true,
                errors: Vec::new(),
                warnings,
            },
            Err(err) => NetdReply::CheckResult {
                valid: false,
                errors: vec![format!("{err:#}")],
                warnings: report.warnings,
            },
        }
    }

    fn launch_data_plane(
        &mut self,
        spec: &LinuxDataPlaneSpec,
        sync_local_tun_from_spec: bool,
    ) -> Result<(CompiledSingBoxPlan, InternalFetchCredentials)> {
        spec.validate_limits()?;
        let surge_cfg = spec.build_surge_config()?;
        let effective_local_tun = if sync_local_tun_from_spec {
            spec.local_tun_enabled
        } else {
            self.local_tun_enabled
        };

        let rulesets_dir = self.paths.runtime_dir.join("rulesets");
        let (mapped, geoip, active_names, newly_created) =
            self.stage_rulesets_into(spec, &rulesets_dir, true)?;
        let cleanup_new = |files: &[PathBuf]| {
            for p in files {
                let _ = fs::remove_file(p);
            }
        };
        let (opts, linux_opts, fetch_creds, gateway_dns_pair) = match self.build_compile_options(
            spec,
            rulesets_dir.clone(),
            mapped,
            geoip,
            effective_local_tun,
        ) {
            Ok(v) => v,
            Err(err) => {
                cleanup_new(&newly_created);
                return Err(err);
            }
        };

        let plan = match compile_linux_server(&surge_cfg, &opts, &linux_opts) {
            Ok(p) => p,
            Err(err) => {
                cleanup_new(&newly_created);
                return Err(err);
            }
        };
        let config_file = match self
            .kernel
            .check_config_json(&self.paths.runtime_dir, &plan.config_json)
        {
            Ok(f) => f,
            Err(err) => {
                cleanup_new(&newly_created);
                return Err(err);
            }
        };

        // Invalidate any in-flight watchdog probe from the previous kernel instance.
        self.bump_watchdog_generation();

        // Before stopping existing sing-box, make sure gateway is in FailClosed (and any DirectFallback closed)
        // so there is ZERO direct leak window during kernel switch!
        let coming_from_fallback = self.phase == GatewayPhase::DirectFallback;
        if self.gateway.enabled {
            self.close_active_fallback();
            self.apply_gateway_network_mode(
                NftGatewayMode::FailClosed,
                None,
                true,
                coming_from_fallback,
            )?;
            self.phase = GatewayPhase::InitializingFailClosed;
            self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
        }

        // Stop previous kernel and clean up M1 local TUN table 20530 before relaunch.
        self.stop_running_kernel_only();
        self.data_plane_state = DataPlaneState::Starting;

        let needs_tun = effective_local_tun || self.gateway.enabled;
        if effective_local_tun {
            self.platform
                .preflight_local_tun(&self.paths.state_dir)
                .context("local TUN preflight failed")?;
        }

        let mut child = self.kernel.spawn_singbox(
            &self.paths.runtime_dir,
            "run",
            &config_file,
            needs_tun,
            false,
        )?;

        // Wait for controller API, mixed proxy port, and (if TUN enabled) surgetun0 UP.
        let deadline = Instant::now() + KERNEL_READY_TIMEOUT;
        let ready = loop {
            if let Some(status) = child.try_wait()? {
                break Err(anyhow!(
                    "sing-box exited prematurely during startup ({status})"
                ));
            }
            let ctrl_ok = probe_clash_version(&spec.controller_addr, &spec.controller_secret);
            let mixed_ok = TcpStream::connect_timeout(
                &SocketAddr::from((Ipv4Addr::LOCALHOST, spec.mixed_port)),
                Duration::from_millis(250),
            )
            .is_ok();
            let tun_ok = !needs_tun || has_tun_up();
            if ctrl_ok && mixed_ok && tun_ok {
                break Ok(());
            }
            if Instant::now() >= deadline {
                break Err(anyhow!(
                    "sing-box readiness timed out (controller={ctrl_ok}, mixed={mixed_ok}, tun={tun_ok})"
                ));
            }
            std::thread::sleep(KERNEL_POLL_INTERVAL);
        };

        if let Err(err) = ready {
            let _ = child.kill();
            let _ = child.wait();
            self.data_plane_state = DataPlaneState::Error;
            self.last_error = Some(format!("{err:#}"));
            if self.gateway.enabled {
                self.phase = GatewayPhase::DegradedFailClosed;
                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
            }
            return Err(err);
        }

        if effective_local_tun {
            if let Err(err) = self.platform.activate_local_tun(&self.paths.state_dir) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
                self.data_plane_state = DataPlaneState::Error;
                self.last_error = Some(format!("activate local TUN failed: {err:#}"));
                return Err(err);
            }
            self.local_tun_active_routes = true;
        }

        self.running = Some(RunningKernel {
            child,
            controller_addr: spec.controller_addr.clone(),
            controller_secret: spec.controller_secret.clone(),
            mixed_port: spec.mixed_port,
            tun_enabled_in_kernel: needs_tun,
            gateway_dns_listen: gateway_dns_pair,
            internal_fetch: fetch_creds.clone(),
        });
        self.local_tun_enabled = effective_local_tun;
        self.last_spec = Some(spec.clone());
        self.stopped_by_admin = false;
        self.data_plane_state = DataPlaneState::Running;
        self.last_error = None;
        self.watchdog.consecutive_failures = 0;
        self.watchdog.consecutive_successes = 0;
        self.bump_watchdog_generation();
        // Now that the new sing-box instance is live, garbage-collect unreferenced staged rulesets.
        self.gc_unreferenced_rulesets(&rulesets_dir, &active_names);

        let _ = self.persist_last_dataplane();
        if sync_local_tun_from_spec {
            let _ = self.persist_confirmed();
        }
        self.emit_status_changed();
        Ok((plan, fetch_creds))
    }

    fn stop_running_kernel_only(&mut self) {
        if let Some(mut k) = self.running.take() {
            k.stop();
        }
        if self.local_tun_active_routes {
            let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
            self.local_tun_active_routes = false;
        }
    }

    fn close_active_fallback(&mut self) {
        if let Some(mut rec) = self.active_fallback.take() {
            rec.ended_at = Some(Utc::now().to_rfc3339());
            self.fallback_history.push(rec);
            while self.fallback_history.len() > MAX_FALLBACK_HISTORY {
                self.fallback_history.remove(0);
            }
            let _ = self.persist_confirmed();
        }
    }

    fn handle_stop_dataplane(&mut self, reason: StopReason) -> Result<GatewayStatus> {
        let was_fallback = self.phase == GatewayPhase::DirectFallback;
        self.bump_watchdog_generation();
        self.close_active_fallback();
        self.stop_running_kernel_only();
        self.data_plane_state = DataPlaneState::Stopped;
        self.stopped_by_admin =
            matches!(reason, StopReason::AdminRequested | StopReason::Emergency);
        let _ = self.persist_last_dataplane();

        if self.gateway.enabled {
            // Stopping the engine while gateway is enabled MUST keep FailClosed (NEVER open direct forwarding!).
            self.apply_gateway_network_mode(NftGatewayMode::FailClosed, None, true, was_fallback)?;
            self.phase = GatewayPhase::StoppedFailClosed;
            self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
        }
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn handle_set_local_tun(&mut self, enabled: bool) -> Result<GatewayStatus> {
        if self.local_tun_enabled == enabled && self.local_tun_active_routes == enabled {
            return Ok(self.build_status());
        }
        if let Some(ref mut spec) = self.last_spec {
            spec.local_tun_enabled = enabled;
        }

        if self.running.as_mut().is_some_and(|k| k.is_alive()) {
            let tun_already_up = self
                .running
                .as_ref()
                .is_some_and(|k| k.tun_enabled_in_kernel && has_tun_up());
            if enabled {
                if tun_already_up {
                    // surgetun0 is already up (shared with gateway); install M1 table 20530 & rules 32762-32765 directly!
                    self.platform
                        .activate_local_tun(&self.paths.state_dir)
                        .context("activate M1 local TUN routes on shared surgetun0")?;
                    self.local_tun_active_routes = true;
                    self.local_tun_enabled = true;
                } else if let Some(spec) = self.last_spec.clone() {
                    self.launch_data_plane(&spec, true)?;
                }
            } else {
                let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
                self.local_tun_active_routes = false;
                self.local_tun_enabled = false;
                if !self.gateway.enabled {
                    if let Some(spec) = self.last_spec.clone() {
                        self.launch_data_plane(&spec, true)?;
                    }
                }
            }
        } else {
            self.local_tun_enabled = enabled;
        }

        self.network_revision = self.network_revision.saturating_add(1);
        self.persist_confirmed()?;
        let _ = self.persist_last_dataplane();
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn handle_set_explicit_proxy(&mut self, config: ExplicitProxyConfig) -> Result<GatewayStatus> {
        // Validate CIDRs & listen endpoint upfront.
        let _ = parse_ipv4_cidrs(&config.allowed_cidrs, "explicitProxy.allowedCidrs")?;
        if config.lan_enabled {
            ensure!(config.http_port > 0, "explicitProxy.httpPort must be > 0");
            let _ = self.resolve_explicit_listen_ip(&config)?;
        }
        let listener_changed = self.explicit_proxy.lan_enabled != config.lan_enabled
            || self.explicit_proxy.listen_ip != config.listen_ip
            || self.explicit_proxy.listen_interface != config.listen_interface
            || self.explicit_proxy.http_port != config.http_port
            || self.explicit_proxy.socks_port != config.socks_port;

        self.explicit_proxy = config;
        self.network_revision = self.network_revision.saturating_add(1);
        self.persist_confirmed()?;

        if self.gateway.enabled {
            let mode = self.current_nft_mode();
            let fb_dns = self.current_fallback_dns();
            // Pure explicit-proxy ACL/port update does not change forwarding mode or managed scope:
            // keep epoch unchanged so active ProxyActive flows are never blackholed.
            self.apply_gateway_network_mode(mode, fb_dns, false, false)?;
        }

        if listener_changed && self.running.as_mut().is_some_and(|k| k.is_alive()) {
            if let Some(spec) = self.last_spec.clone() {
                self.launch_data_plane(&spec, false)?;
            }
        }

        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn current_nft_mode(&self) -> NftGatewayMode {
        match self.phase {
            GatewayPhase::ProxyActive => NftGatewayMode::ProxyActive,
            GatewayPhase::DirectFallback => NftGatewayMode::DirectFallback,
            _ => NftGatewayMode::FailClosed,
        }
    }

    fn current_fallback_dns(&self) -> Option<Ipv4Addr> {
        self.active_fallback
            .as_ref()
            .and_then(|f| f.fallback_dns.as_deref())
            .or(self.gateway.fallback_dns.as_deref())
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
    }

    fn handle_preflight_gateway(&self, candidate: &GatewayConfig) -> PreflightReport {
        let mut checks = Vec::new();
        let mut warnings = Vec::new();
        let mut errors = Vec::new();

        let mut push_check = |id: &str,
                              label: &str,
                              status: PreflightCheckStatus,
                              detail: String,
                              rem: Option<String>| {
            match status {
                PreflightCheckStatus::Fail => errors.push(detail.clone()),
                PreflightCheckStatus::Warn => warnings.push(detail.clone()),
                PreflightCheckStatus::Pass => {}
            }
            checks.push(PreflightCheckItem {
                id: id.into(),
                label: label.into(),
                status,
                detail,
                remediation: rem,
            });
        };

        if !candidate.enabled {
            push_check(
                "gateway_disabled",
                "旁路网关模式",
                PreflightCheckStatus::Pass,
                "候选配置为停用旁路网关".into(),
                None,
            );
            return PreflightReport {
                ok: true,
                checks,
                warnings,
                errors,
            };
        }

        // 1. Capabilities & /dev/net/tun
        let cap_ok = has_cap_net_admin();
        let tun_ok = has_tun_device_node();
        if cap_ok && tun_ok {
            push_check(
                "capabilities",
                "内核网络权限与 TUN 设备",
                PreflightCheckStatus::Pass,
                "CAP_NET_ADMIN 与 /dev/net/tun 均就绪".into(),
                None,
            );
        } else {
            push_check(
                "capabilities",
                "内核网络权限与 TUN 设备",
                PreflightCheckStatus::Fail,
                format!("缺少必需权限或设备（CAP_NET_ADMIN={cap_ok}, /dev/net/tun={tun_ok}）"),
                Some("请启用 surge-netd-gateway.conf drop-in 并确认宿主机存在 /dev/net/tun".into()),
            );
        }

        // 2. Host allowlist (`gateway-host.json`)
        let host_cfg = match load_gateway_host_config(&self.paths.host_config, false) {
            Ok(Some(cfg)) => {
                if cfg
                    .allowed_lan_interfaces
                    .iter()
                    .any(|i| i == &candidate.lan_interface)
                {
                    push_check(
                        "host_allowlist",
                        "宿主机网关接口白名单",
                        PreflightCheckStatus::Pass,
                        format!("接口 '{}' 在宿主机允许列表中", candidate.lan_interface),
                        None,
                    );
                } else {
                    push_check(
                        "host_allowlist",
                        "宿主机网关接口白名单",
                        PreflightCheckStatus::Fail,
                        format!(
                            "接口 '{}' 不在 {} 允许列表中",
                            candidate.lan_interface,
                            self.paths.host_config.display()
                        ),
                        Some(format!(
                            "请在本机运行：sudo surge-server gateway setup --iface {}",
                            candidate.lan_interface
                        )),
                    );
                }
                Some(cfg)
            }
            Ok(None) => {
                push_check(
                    "host_allowlist",
                    "宿主机网关接口白名单",
                    PreflightCheckStatus::Fail,
                    format!(
                        "未找到宿主机网关配置文件 {}",
                        self.paths.host_config.display()
                    ),
                    Some(format!(
                        "请在本机运行：sudo surge-server gateway setup --iface {}",
                        if candidate.lan_interface.is_empty() {
                            "<lan_iface>"
                        } else {
                            candidate.lan_interface.as_str()
                        }
                    )),
                );
                None
            }
            Err(err) => {
                push_check(
                    "host_allowlist",
                    "宿主机网关接口白名单",
                    PreflightCheckStatus::Fail,
                    format!("宿主机网关配置无效: {err:#}"),
                    Some("请重新运行 sudo surge-server gateway setup --iface <lan_iface>".into()),
                );
                None
            }
        };
        let _ = host_cfg;

        // 3. LAN interface & IPv4 resolution
        let resolved = match validate_lan_interface_name(&candidate.lan_interface).and_then(|()| {
            resolve_lan_interface(&candidate.lan_interface, candidate.gateway_ip.as_deref())
        }) {
            Ok(r) => {
                push_check(
                    "lan_interface",
                    "LAN 网卡与 IPv4 地址",
                    PreflightCheckStatus::Pass,
                    format!(
                        "接口 {} UP，网关 IP {}，直连网段 {}",
                        r.iface, r.gateway_ip, r.lan_subnet
                    ),
                    None,
                );
                Some(r)
            }
            Err(err) => {
                push_check(
                    "lan_interface",
                    "LAN 网卡与 IPv4 地址",
                    PreflightCheckStatus::Fail,
                    format!("LAN 网卡校验失败: {err:#}"),
                    Some("请检查网卡名称、UP 状态及静态 IPv4 配置".into()),
                );
                None
            }
        };

        // 4. CIDR validation
        let cidrs_res = parse_ipv4_cidrs(&candidate.managed_clients, "managedClients")
            .and_then(|_| parse_ipv4_cidrs(&candidate.bypass_destinations, "bypassDestinations"))
            .and_then(|_| parse_ipv4_cidrs(&candidate.dns_allowed_cidrs, "dnsAllowedCidrs"))
            .and_then(|_| parse_ipv4_cidrs(&candidate.webui_allowed_cidrs, "webuiAllowedCidrs"));
        match cidrs_res {
            Ok(_) => push_check(
                "cidrs",
                "客户端与访问控制 CIDR",
                PreflightCheckStatus::Pass,
                "全部 IPv4/CIDR 列表格式有效".into(),
                None,
            ),
            Err(err) => push_check(
                "cidrs",
                "客户端与访问控制 CIDR",
                PreflightCheckStatus::Fail,
                format!("CIDR 校验失败: {err:#}"),
                Some("请修正无效的 IPv4 地址或 CIDR 网段".into()),
            ),
        }

        // 4b. Watchdog DNS probe domain validation
        let probe_domain = effective_watchdog_probe_domain(candidate.dns_probe_domain.as_deref());
        if surge_engine::is_valid_dns_probe_domain(&probe_domain) {
            push_check(
                "dns_probe_domain",
                "看门狗 DNS 探测域名",
                PreflightCheckStatus::Pass,
                format!("DNS 探测域名有效（{probe_domain}）"),
                None,
            );
        } else {
            push_check(
                "dns_probe_domain",
                "看门狗 DNS 探测域名",
                PreflightCheckStatus::Fail,
                format!(
                    "dnsProbeDomain '{}' 格式无效（仅允许标准域名标签且总长不超过 253）",
                    candidate.dns_probe_domain.as_deref().unwrap_or("")
                ),
                Some("请留空使用默认 watchdog.surge.invalid，或填写合法域名（例如 probe.example.com）".into()),
            );
        }

        // 5. Policy routing conflict (table 20532 & priority 32751)
        match check_gateway_routing_conflicts() {
            Ok(()) => push_check(
                "routing_table",
                "策略路由表 20532 与规则 32751",
                PreflightCheckStatus::Pass,
                "表 20532 与优先级 32751 无第三方冲突".into(),
                None,
            ),
            Err(err) => push_check(
                "routing_table",
                "策略路由表 20532 与规则 32751",
                PreflightCheckStatus::Fail,
                format!("策略路由冲突: {err:#}"),
                Some("请排查占用优先级 32751 或路由表 20532 的既有规则".into()),
            ),
        }

        // 6. Port 53 & internal DNS port conflict check
        let gw_ip = resolved.as_ref().map(|r| r.gateway_ip);
        let owned_dns = self.running.as_ref().and_then(|k| k.gateway_dns_listen);
        let p53 = check_port53_and_internal(gw_ip, candidate.dns_internal_port, owned_dns);
        if p53.conflict || !p53.internal_port_free {
            push_check(
                "port53",
                "53 端口与内部 DNS 端口占用",
                PreflightCheckStatus::Fail,
                p53.detail,
                Some(
                    "请停用监听 0.0.0.0:53 或网关 IP:53 的 dnsmasq/bind9，或调整内部 DNS 端口"
                        .into(),
                ),
            );
        } else {
            push_check(
                "port53",
                "53 端口与内部 DNS 端口占用",
                PreflightCheckStatus::Pass,
                p53.detail,
                None,
            );
        }

        // 7. Sysctl status
        let sysctl = inspect_sysctl_status(resolved.as_ref().map(|r| r.iface.as_str()));
        if sysctl.ready {
            push_check(
                "sysctl",
                "内核转发与对称路由 sysctl",
                PreflightCheckStatus::Pass,
                format!(
                    "ip_forward={:?}, send_redirects={:?}/{:?}, accept_redirects={:?}/{:?}, rp_filter={:?}/{:?}",
                    sysctl.ip_forward,
                    sysctl.all_send_redirects,
                    sysctl.lan_send_redirects,
                    sysctl.all_accept_redirects,
                    sysctl.lan_accept_redirects,
                    sysctl.all_rp_filter,
                    sysctl.lan_rp_filter
                ),
                None,
            );
        } else {
            push_check(
                "sysctl",
                "内核转发与对称路由 sysctl",
                PreflightCheckStatus::Fail,
                format!(
                    "内核参数未就绪：ip_forward={:?}, send_redirects={:?}/{:?}, accept_redirects={:?}/{:?}, rp_filter={:?}/{:?}",
                    sysctl.ip_forward,
                    sysctl.all_send_redirects,
                    sysctl.lan_send_redirects,
                    sysctl.all_accept_redirects,
                    sysctl.lan_accept_redirects,
                    sysctl.all_rp_filter,
                    sysctl.lan_rp_filter
                ),
                Some("请执行 surge-server netd-protect 后再执行 sudo surge-server netd-sysctl apply".into()),
            );
        }

        // 8. Foreign host firewall `FORWARD` default DROP warning (advisory only)
        let fw_warnings = detect_foreign_forward_drop_warnings();
        if fw_warnings.is_empty() {
            push_check(
                "host_firewall",
                "宿主既有防火墙 FORWARD 策略",
                PreflightCheckStatus::Pass,
                "未发现会阻断转发的第三方 forward drop 链".into(),
                None,
            );
        } else {
            for w in fw_warnings {
                push_check(
                    "host_firewall",
                    "宿主既有防火墙 FORWARD 策略",
                    PreflightCheckStatus::Warn,
                    w,
                    Some(
                        "请按需在宿主机防火墙放行 LAN 与 surgetun0 转发，Surge 不会修改第三方表"
                            .into(),
                    ),
                );
            }
        }

        // 9. Optional fallback DNS validation if fail_open_direct is selected
        if candidate.failure_policy == FailurePolicy::FailOpenDirect {
            match candidate
                .fallback_dns
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
            {
                Some(fb_ip) => {
                    if let Some(ref r) = resolved {
                        match preflight_fallback_path(
                            &r.iface,
                            candidate.upstream_router_ip.as_deref(),
                            fb_ip,
                            candidate.dns_probe_domain.as_deref(),
                        ) {
                            Ok(()) => push_check(
                                "fallback_dns",
                                "显式直连回退备用 DNS 预检",
                                PreflightCheckStatus::Pass,
                                format!("备用 DNS {fb_ip}:53 (UDP/TCP) 与主路由可达"),
                                None,
                            ),
                            Err(err) => push_check(
                                "fallback_dns",
                                "显式直连回退备用 DNS 预检",
                                PreflightCheckStatus::Warn,
                                format!("备用 DNS {fb_ip}:53 预检失败（触发故障时将保持 fail_closed）: {err:#}"),
                                Some("请确认 fallbackDns 可从网关主路由直达且支持 UDP/TCP 53".into()),
                            ),
                        }
                    }
                }
                None => push_check(
                    "fallback_dns",
                    "显式直连回退备用 DNS 预检",
                    PreflightCheckStatus::Fail,
                    "failurePolicy=fail_open_direct 需要配置有效的 IPv4 fallbackDns".into(),
                    Some(
                        "请填写可达的 IPv4 fallbackDns 地址，或改用默认的 fail_closed 策略".into(),
                    ),
                ),
            }
        }

        PreflightReport {
            ok: errors.is_empty(),
            checks,
            warnings,
            errors,
        }
    }

    fn handle_begin_trial(
        &mut self,
        candidate: NetworkTrialCandidate,
        ttl_secs: u16,
    ) -> Result<(TrialState, GatewayStatus)> {
        ensure!(
            self.active_trial.is_none(),
            "a network change trial is already active; confirm or roll it back first"
        );

        let mut next_gw = candidate.gateway.unwrap_or_else(|| self.gateway.clone());
        if let Some(webui_cidrs) = candidate.webui_allowed_cidrs {
            next_gw.webui_allowed_cidrs = webui_cidrs;
        }
        let next_ep = candidate
            .explicit_proxy
            .unwrap_or_else(|| self.explicit_proxy.clone());
        let next_local_tun = candidate
            .local_tun_enabled
            .unwrap_or(self.local_tun_enabled);

        // Validate candidate before touching kernel state!
        let _ = parse_ipv4_cidrs(&next_ep.allowed_cidrs, "explicitProxy.allowedCidrs")?;
        if next_gw.enabled {
            let report = self.handle_preflight_gateway(&next_gw);
            ensure!(
                report.ok,
                "gateway preflight failed: {}",
                report.errors.join("; ")
            );
        }

        // Persist confirmed baseline first so crash/restart can always restore it cleanly.
        self.persist_confirmed()?;

        let trial_id = format!("trial-{}", random_hex(8)?);
        let now = Utc::now();
        let expires = now + ChronoDuration::seconds(i64::from(ttl_secs));
        let trial_state = TrialState {
            trial_id,
            started_at: now.to_rfc3339(),
            expires_at: expires.to_rfc3339(),
            deadline_epoch_ms: expires.timestamp_millis(),
            remaining_secs: u64::from(ttl_secs),
            total_secs: ttl_secs,
            summary: candidate
                .summary
                .unwrap_or_else(|| "高风险网络配置试用变更".to_owned()),
        };

        let persisted = PersistedTrial::new(
            trial_state.clone(),
            self.gateway.clone(),
            self.explicit_proxy.clone(),
            self.local_tun_enabled,
            self.phase,
            self.stopped_by_admin,
        );
        self.store.save_pending_trial(&persisted)?;

        if let Err(err) = self.apply_network_config_overlay(next_gw, next_ep, next_local_tun, None)
        {
            // Roll back immediately on failure to apply candidate.
            let _ = self.store.clear_pending_trial();
            let _ = self.apply_network_config_overlay(
                persisted.previous_gateway,
                persisted.previous_explicit_proxy,
                persisted.previous_local_tun_enabled,
                Some(persisted.previous_phase),
            );
            return Err(err);
        }

        self.active_trial = Some(ActiveTrial {
            persisted,
            deadline: Instant::now() + Duration::from_secs(u64::from(ttl_secs)),
        });

        self.emit_trial_tick();
        self.emit_status_changed();
        Ok((trial_state, self.build_status()))
    }

    fn apply_network_config_overlay(
        &mut self,
        next_gw: GatewayConfig,
        next_ep: ExplicitProxyConfig,
        next_local_tun: bool,
        restore_target_phase: Option<GatewayPhase>,
    ) -> Result<()> {
        let prev_gw = self.gateway.clone();
        let prev_ep = self.explicit_proxy.clone();
        let prev_local_tun = self.local_tun_enabled;
        let prev_phase = self.phase;

        let kernel_needs_restart = self.running.as_mut().is_some_and(|k| k.is_alive())
            && (prev_gw.enabled != next_gw.enabled
                || (next_gw.enabled
                    && (prev_gw.lan_interface != next_gw.lan_interface
                        || prev_gw.gateway_ip != next_gw.gateway_ip
                        || prev_gw.webui_port != next_gw.webui_port
                        || prev_gw.dns_internal_port != next_gw.dns_internal_port
                        || prev_gw.dns_probe_domain != next_gw.dns_probe_domain))
                || prev_ep.lan_enabled != next_ep.lan_enabled
                || prev_ep.listen_ip != next_ep.listen_ip
                || prev_ep.listen_interface != next_ep.listen_interface
                || prev_ep.http_port != next_ep.http_port
                || prev_ep.socks_port != next_ep.socks_port
                || (prev_local_tun != next_local_tun && !next_gw.enabled));

        self.gateway = next_gw;
        self.explicit_proxy = next_ep;
        self.local_tun_enabled = next_local_tun;
        if let Some(ref mut spec) = self.last_spec {
            spec.local_tun_enabled = next_local_tun;
        }

        if !self.gateway.enabled {
            self.bump_watchdog_generation();
            self.close_active_fallback();
            delete_surge_gateway_table()?;
            remove_gateway_routing_all()?;
            self.phase = GatewayPhase::Disabled;
            self.ipv4_gateway_state = Ipv4GatewayState::Disabled;
        } else {
            let desired_phase = match restore_target_phase {
                Some(target) => target,
                None => {
                    if !prev_gw.enabled {
                        GatewayPhase::InitializingFailClosed
                    } else {
                        prev_phase
                    }
                }
            };
            let nft_mode = match desired_phase {
                GatewayPhase::ProxyActive if !kernel_needs_restart && has_tun_up() => {
                    NftGatewayMode::ProxyActive
                }
                GatewayPhase::DirectFallback if !kernel_needs_restart => {
                    NftGatewayMode::DirectFallback
                }
                _ => NftGatewayMode::FailClosed,
            };
            let fb_dns = if nft_mode == NftGatewayMode::DirectFallback {
                self.current_fallback_dns()
            } else {
                None
            };
            // Only bump epoch & flush conntrack when mode or forwarding scope (`managed_clients`,
            // `bypass_destinations`, `lan_interface`, `gateway_ip`) actually changed. Pure ACL
            // updates (`webui_allowed_cidrs`, `explicit_proxy.allowed_cidrs`, `dns_allowed_cidrs`)
            // MUST preserve `epoch` so established ProxyActive TCP/UDP flows are never disrupted!
            let mode_changed = !prev_gw.enabled
                || nft_mode
                    != match prev_phase {
                        GatewayPhase::ProxyActive => NftGatewayMode::ProxyActive,
                        GatewayPhase::DirectFallback => NftGatewayMode::DirectFallback,
                        _ => NftGatewayMode::FailClosed,
                    };
            let forwarding_scope_changed = prev_gw.managed_clients != self.gateway.managed_clients
                || prev_gw.bypass_destinations != self.gateway.bypass_destinations
                || prev_gw.lan_interface != self.gateway.lan_interface
                || prev_gw.gateway_ip != self.gateway.gateway_ip;
            let bump_epoch = mode_changed || forwarding_scope_changed;
            self.apply_gateway_network_mode(nft_mode, fb_dns, bump_epoch, bump_epoch)?;
            self.phase = match nft_mode {
                NftGatewayMode::ProxyActive => GatewayPhase::ProxyActive,
                NftGatewayMode::DirectFallback => GatewayPhase::DirectFallback,
                NftGatewayMode::FailClosed => match desired_phase {
                    GatewayPhase::StoppedFailClosed => GatewayPhase::StoppedFailClosed,
                    GatewayPhase::DegradedFailClosed => GatewayPhase::DegradedFailClosed,
                    _ => GatewayPhase::InitializingFailClosed,
                },
            };
            self.ipv4_gateway_state = match nft_mode {
                NftGatewayMode::ProxyActive => Ipv4GatewayState::ProxyActive,
                NftGatewayMode::DirectFallback => Ipv4GatewayState::DirectFallback,
                NftGatewayMode::FailClosed => Ipv4GatewayState::FailClosed,
            };
        }

        if kernel_needs_restart {
            if let Some(spec) = self.last_spec.clone() {
                self.launch_data_plane(&spec, false)?;
            }
        } else if self.local_tun_enabled != self.local_tun_active_routes
            && self.running.as_mut().is_some_and(|k| k.is_alive())
        {
            if self.local_tun_enabled && has_tun_up() {
                self.platform.activate_local_tun(&self.paths.state_dir)?;
                self.local_tun_active_routes = true;
            } else if !self.local_tun_enabled {
                let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
                self.local_tun_active_routes = false;
            }
        }

        Ok(())
    }

    fn handle_confirm_trial(&mut self, trial_id: &str) -> Result<GatewayStatus> {
        let active = self
            .active_trial
            .as_ref()
            .context("no network change trial is currently active")?;
        ensure!(
            active.persisted.trial.trial_id == trial_id,
            "trial_id mismatch (active='{}')",
            active.persisted.trial.trial_id
        );
        ensure!(
            Instant::now() < active.deadline,
            "network change trial has already expired"
        );

        self.active_trial = None;
        self.store.clear_pending_trial()?;
        self.network_revision = self.network_revision.saturating_add(1);
        self.persist_confirmed()?;
        let _ = self.persist_last_dataplane();
        self.emit_trial_tick();
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn handle_rollback_trial(&mut self, trial_id: Option<&str>) -> Result<GatewayStatus> {
        let active = self
            .active_trial
            .take()
            .context("no network change trial is currently active")?;
        if let Some(expected) = trial_id {
            if active.persisted.trial.trial_id != expected {
                self.active_trial = Some(active);
                bail!("trial_id mismatch");
            }
        }
        self.store.clear_pending_trial()?;
        self.apply_network_config_overlay(
            active.persisted.previous_gateway,
            active.persisted.previous_explicit_proxy,
            active.persisted.previous_local_tun_enabled,
            Some(active.persisted.previous_phase),
        )?;
        self.stopped_by_admin = active.persisted.previous_was_stopped;
        self.emit_trial_tick();
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn handle_set_fallback_override(&mut self, action: FallbackAction) -> Result<GatewayStatus> {
        ensure!(
            self.gateway.enabled,
            "cannot change fallback mode while bypass gateway is disabled"
        );
        match action {
            FallbackAction::ActivateDirect { fallback_dns } => {
                let dns_raw = fallback_dns
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        self.gateway
                            .fallback_dns
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .context("activate_direct requires a fallbackDns IPv4 address")?;
                let fb_ip: Ipv4Addr = dns_raw
                    .parse()
                    .with_context(|| format!("invalid fallbackDns IPv4 '{dns_raw}'"))?;

                if let Err(err) = preflight_fallback_path(
                    &self.gateway.lan_interface,
                    self.gateway.upstream_router_ip.as_deref(),
                    fb_ip,
                    self.gateway.dns_probe_domain.as_deref(),
                ) {
                    let msg = format!("显式直连回退预检失败，保持 fail_closed 阻断: {err:#}");
                    self.last_error = Some(msg.clone());
                    let _ = self.events.send(NetdEvent::WatchdogAlert {
                        snapshot: self.watchdog.clone(),
                        phase: self.phase,
                        message: msg.clone(),
                    });
                    bail!("{msg}");
                }

                self.apply_gateway_network_mode(
                    NftGatewayMode::DirectFallback,
                    Some(fb_ip),
                    true,
                    true,
                )?;
                self.phase = GatewayPhase::DirectFallback;
                self.ipv4_gateway_state = Ipv4GatewayState::DirectFallback;
                self.last_error = None;
                self.active_fallback = Some(FallbackRecord {
                    id: format!("fb-{}", random_hex(6)?),
                    started_at: Utc::now().to_rfc3339(),
                    ended_at: None,
                    reason: "管理员显式启用直连回退".into(),
                    fallback_dns: Some(fb_ip.to_string()),
                    manual_override: true,
                });
                self.emit_status_changed();
                Ok(self.build_status())
            }
            FallbackAction::RestoreFailClosed {} => {
                self.close_active_fallback();
                self.apply_gateway_network_mode(NftGatewayMode::FailClosed, None, true, true)?;
                self.phase = if self.stopped_by_admin {
                    GatewayPhase::StoppedFailClosed
                } else {
                    GatewayPhase::DegradedFailClosed
                };
                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                self.watchdog.consecutive_successes = 0;
                self.emit_status_changed();
                Ok(self.build_status())
            }
        }
    }

    fn handle_set_ipv6_confirmation(&mut self, confirmed_ipv4_only: bool) -> Result<GatewayStatus> {
        self.ipv6_confirmed_ipv4_only = confirmed_ipv4_only;
        self.network_revision = self.network_revision.saturating_add(1);
        self.persist_confirmed()?;
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn handle_emergency_recover(&mut self, disable_gateway: bool) -> Result<GatewayStatus> {
        // Cancel any pending trial first.
        self.bump_watchdog_generation();
        self.active_trial = None;
        let _ = self.store.clear_pending_trial();

        if disable_gateway {
            self.close_active_fallback();
            self.stop_running_kernel_only();
            self.data_plane_state = DataPlaneState::Stopped;
            self.stopped_by_admin = true;
            let _ = delete_surge_gateway_table();
            let _ = remove_gateway_routing_all();
            let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
            self.gateway.enabled = false;
            self.local_tun_enabled = false;
            self.local_tun_active_routes = false;
            self.phase = GatewayPhase::Disabled;
            self.ipv4_gateway_state = Ipv4GatewayState::Disabled;
            self.last_error = None;
            self.network_revision = self.network_revision.saturating_add(1);
            self.persist_confirmed()?;
            let _ = self.persist_last_dataplane();
        } else {
            self.close_active_fallback();
            let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
            self.local_tun_active_routes = false;
            if self.gateway.enabled {
                self.apply_gateway_network_mode(NftGatewayMode::FailClosed, None, true, true)?;
                self.phase = if self.stopped_by_admin {
                    GatewayPhase::StoppedFailClosed
                } else {
                    GatewayPhase::DegradedFailClosed
                };
                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                self.watchdog.consecutive_successes = 0;
            }
        }

        self.emit_trial_tick();
        self.emit_status_changed();
        Ok(self.build_status())
    }

    fn prepare_watchdog_probe(&mut self) -> Option<(u64, WatchdogProbeParams)> {
        if !self.gateway.enabled || !phase_needs_watchdog(self.phase) {
            return None;
        }
        let generation = self.watchdog_generation;
        let process_alive = match self.running.as_mut() {
            Some(k) => {
                if k.is_alive() {
                    true
                } else {
                    // Kernel exited unexpectedly (e.g. SIGKILL/OOM); reap & clean M1 local TUN immediately!
                    self.running = None;
                    if self.local_tun_active_routes {
                        let _ = self.platform.cleanup_local_tun(&self.paths.state_dir);
                        self.local_tun_active_routes = false;
                    }
                    self.data_plane_state = DataPlaneState::Error;
                    let _ = self.events.send(NetdEvent::DataPlaneExited {
                        state: DataPlaneState::Error,
                        reason: "sing-box process exited unexpectedly".into(),
                    });
                    false
                }
            }
            None => false,
        };

        let (controller_addr, controller_secret, mixed_port, gw_dns_ip) =
            match self.running.as_ref() {
                Some(k) => (
                    k.controller_addr.clone(),
                    k.controller_secret.clone(),
                    k.mixed_port,
                    k.gateway_dns_listen.map(|(ip, _)| ip),
                ),
                None => (
                    "127.0.0.1:19090".into(),
                    String::new(),
                    6152,
                    resolve_lan_interface(
                        &self.gateway.lan_interface,
                        self.gateway.gateway_ip.as_deref(),
                    )
                    .ok()
                    .map(|r| r.gateway_ip),
                ),
            };

        Some((
            generation,
            WatchdogProbeParams {
                process_alive,
                controller_addr,
                controller_secret,
                mixed_port,
                gateway_ip: gw_dns_ip,
                dns_internal_port: self.gateway.dns_internal_port.max(1),
                dns_probe_domain: self.gateway.dns_probe_domain.clone(),
                require_proxy_route: self.phase == GatewayPhase::ProxyActive,
            },
        ))
    }

    fn apply_watchdog_outcome(
        &mut self,
        probe_generation: u64,
        mut outcome: watchdog::WatchdogProbeOutcome,
    ) {
        if probe_generation != self.watchdog_generation {
            tracing::debug!(
                probe_generation,
                current_generation = self.watchdog_generation,
                "ignoring stale watchdog probe result from prior data-plane/mode generation"
            );
            return;
        }
        if !self.gateway.enabled || !phase_needs_watchdog(self.phase) {
            return;
        }
        let fail_threshold = u32::from(self.gateway.watchdog_failure_threshold.max(1));
        let recover_threshold = u32::from(self.gateway.watchdog_recovery_threshold.max(1));

        if outcome.all_healthy {
            self.watchdog.consecutive_failures = 0;
            self.watchdog.consecutive_successes =
                self.watchdog.consecutive_successes.saturating_add(1);
        } else {
            self.watchdog.consecutive_successes = 0;
            if outcome.hard_down {
                self.watchdog.consecutive_failures = fail_threshold;
            } else {
                self.watchdog.consecutive_failures =
                    self.watchdog.consecutive_failures.saturating_add(1);
            }
        }

        outcome.snapshot.consecutive_failures = self.watchdog.consecutive_failures;
        outcome.snapshot.consecutive_successes = self.watchdog.consecutive_successes;
        self.watchdog = outcome.snapshot.clone();
        self.watchdog_history.push_back(outcome.snapshot);
        while self.watchdog_history.len() > MAX_WATCHDOG_HISTORY {
            self.watchdog_history.pop_front();
        }

        if outcome.all_healthy {
            if self.watchdog.consecutive_successes >= recover_threshold {
                match self.phase {
                    GatewayPhase::InitializingFailClosed | GatewayPhase::DegradedFailClosed => {
                        if let Err(err) = self.apply_gateway_network_mode(
                            NftGatewayMode::ProxyActive,
                            None,
                            true,
                            true,
                        ) {
                            self.last_error = Some(format!("切换至 ProxyActive 失败: {err:#}"));
                        } else {
                            self.phase = GatewayPhase::ProxyActive;
                            self.ipv4_gateway_state = Ipv4GatewayState::ProxyActive;
                            self.data_plane_state = DataPlaneState::Running;
                            self.last_error = None;
                            self.emit_status_changed();
                        }
                    }
                    GatewayPhase::DirectFallback => {
                        let manual = self
                            .active_fallback
                            .as_ref()
                            .is_some_and(|f| f.manual_override);
                        if !manual {
                            // Two-step leak-free recovery: DirectFallback -> FailClosed + CTNETLINK -> ProxyActive.
                            let step1 = self.apply_gateway_network_mode(
                                NftGatewayMode::FailClosed,
                                None,
                                true,
                                true,
                            );
                            let step2 = step1.and_then(|()| {
                                self.apply_gateway_network_mode(
                                    NftGatewayMode::ProxyActive,
                                    None,
                                    true,
                                    true,
                                )
                            });
                            if let Err(err) = step2 {
                                self.last_error = Some(format!(
                                    "从 DirectFallback 恢复 ProxyActive 失败: {err:#}"
                                ));
                                self.phase = GatewayPhase::DegradedFailClosed;
                                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                            } else {
                                self.close_active_fallback();
                                self.phase = GatewayPhase::ProxyActive;
                                self.ipv4_gateway_state = Ipv4GatewayState::ProxyActive;
                                self.data_plane_state = DataPlaneState::Running;
                                self.last_error = None;
                            }
                            self.emit_status_changed();
                        }
                    }
                    _ => {}
                }
            }
        } else if self.watchdog.consecutive_failures >= fail_threshold {
            let reason = outcome
                .failure_reason
                .unwrap_or_else(|| "看门狗健康检查连续失败".into());
            let new_dp_state = if outcome.hard_down {
                DataPlaneState::Error
            } else {
                DataPlaneState::Degraded
            };

            if self.phase == GatewayPhase::ProxyActive {
                let _ =
                    self.apply_gateway_network_mode(NftGatewayMode::FailClosed, None, true, true);
                self.phase = GatewayPhase::DegradedFailClosed;
                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                self.data_plane_state = new_dp_state;
                self.last_error = Some(reason.clone());
                let _ = self.events.send(NetdEvent::WatchdogAlert {
                    snapshot: self.watchdog.clone(),
                    phase: self.phase,
                    message: reason.clone(),
                });

                // Automatic fail_open_direct (only if explicitly configured AND fallback preflight passes).
                if self.gateway.failure_policy == FailurePolicy::FailOpenDirect {
                    self.try_auto_fail_open_direct(&reason);
                }
                self.emit_status_changed();
            } else if self.phase == GatewayPhase::InitializingFailClosed && outcome.hard_down {
                self.phase = GatewayPhase::DegradedFailClosed;
                self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
                self.data_plane_state = new_dp_state;
                self.last_error = Some(reason.clone());
                self.emit_status_changed();
            }
        }
    }

    fn try_auto_fail_open_direct(&mut self, trigger_reason: &str) {
        let Some(fb_ip) = self
            .gateway
            .fallback_dns
            .as_deref()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        else {
            let msg = "fail_open_direct 缺少有效 fallbackDns，保持 fail_closed".to_owned();
            self.last_error = Some(msg.clone());
            let _ = self.events.send(NetdEvent::WatchdogAlert {
                snapshot: self.watchdog.clone(),
                phase: self.phase,
                message: msg,
            });
            return;
        };

        if let Err(err) = preflight_fallback_path(
            &self.gateway.lan_interface,
            self.gateway.upstream_router_ip.as_deref(),
            fb_ip,
            self.gateway.dns_probe_domain.as_deref(),
        ) {
            let msg = format!("fail_open_direct 预检失败，保持 fail_closed: {err:#}");
            self.last_error = Some(msg.clone());
            let _ = self.events.send(NetdEvent::WatchdogAlert {
                snapshot: self.watchdog.clone(),
                phase: self.phase,
                message: msg,
            });
            return;
        }

        if let Err(err) =
            self.apply_gateway_network_mode(NftGatewayMode::DirectFallback, Some(fb_ip), true, true)
        {
            self.last_error = Some(format!(
                "切换 DirectFallback 失败，保持 fail_closed: {err:#}"
            ));
            return;
        }
        self.phase = GatewayPhase::DirectFallback;
        self.ipv4_gateway_state = Ipv4GatewayState::DirectFallback;
        self.active_fallback = Some(FallbackRecord {
            id: format!("fb-{}", random_hex(6).unwrap_or_else(|_| "auto".into())),
            started_at: Utc::now().to_rfc3339(),
            ended_at: None,
            reason: format!("自动故障回退: {trigger_reason}"),
            fallback_dns: Some(fb_ip.to_string()),
            manual_override: false,
        });
    }

    fn shutdown_clean(&mut self) {
        let was_fallback = self.phase == GatewayPhase::DirectFallback;
        self.close_active_fallback();
        self.stop_running_kernel_only();
        self.data_plane_state = DataPlaneState::Stopped;
        if self.gateway.enabled {
            let _ = self.apply_gateway_network_mode(
                NftGatewayMode::FailClosed,
                None,
                true,
                was_fallback,
            );
            self.phase = GatewayPhase::StoppedFailClosed;
            self.ipv4_gateway_state = Ipv4GatewayState::FailClosed;
        }
    }
}

fn prepare_runtime_dir_and_socket(paths: &NetdPaths) -> Result<UnixListener> {
    if let Some(parent) = paths.socket.parent() {
        if !parent.exists() {
            DirBuilder::new()
                .mode(0o750)
                .recursive(true)
                .create(parent)
                .with_context(|| format!("create netd socket directory {}", parent.display()))?;
        }
    }
    if !paths.runtime_dir.exists() {
        DirBuilder::new()
            .mode(0o750)
            .recursive(true)
            .create(&paths.runtime_dir)
            .with_context(|| {
                format!(
                    "create netd runtime directory {}",
                    paths.runtime_dir.display()
                )
            })?;
    }

    let ipc_group_name =
        std::env::var("SURGE_NETD_IPC_GROUP").unwrap_or_else(|_| "surge-net-ipc".into());
    let ipc_gid = lookup_gid_by_name(&ipc_group_name);
    if let Some(gid) = ipc_gid {
        if let Ok(c_dir) = CString::new(paths.runtime_dir.as_os_str().as_encoded_bytes()) {
            unsafe {
                let _ = libc::chown(c_dir.as_ptr(), u32::MAX, gid);
            }
        }
        let _ = fs::set_permissions(&paths.runtime_dir, fs::Permissions::from_mode(0o750));
    }

    match fs::symlink_metadata(&paths.socket) {
        Ok(meta) => {
            let euid = unsafe { libc::geteuid() };
            ensure!(
                meta.file_type().is_socket() && (meta.uid() == euid || euid == 0),
                "netd socket path {} is occupied by a non-socket or different owner",
                paths.socket.display()
            );
            fs::remove_file(&paths.socket).context("remove stale netd.sock")?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("inspect netd socket path"),
    }

    let listener = UnixListener::bind(&paths.socket)
        .with_context(|| format!("bind netd socket at {}", paths.socket.display()))?;
    if let Some(gid) = ipc_gid {
        if let Ok(c_sock) = CString::new(paths.socket.as_os_str().as_encoded_bytes()) {
            unsafe {
                let _ = libc::chown(c_sock.as_ptr(), u32::MAX, gid);
            }
        }
    }
    fs::set_permissions(&paths.socket, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod 0660 on {}", paths.socket.display()))?;
    Ok(listener)
}

async fn handle_client_connection(
    mut stream: UnixStream,
    core: Arc<Mutex<NetdCore>>,
    events_tx: broadcast::Sender<NetdEvent>,
    webd_uid: Option<u32>,
) {
    let role = match authorize_stream(&stream, webd_uid) {
        Ok(role) => role,
        Err(err) => {
            tracing::warn!(%err, "rejected unauthorized netd IPC client");
            return;
        }
    };

    let req: NetdRequest =
        match read_frame_async(&mut stream, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT).await {
            Ok(req) => req,
            Err(err) => {
                let _ = write_frame_async(
                    &mut stream,
                    &NetdReply::Error {
                        code: "bad_request".into(),
                        message: format!("{err:#}"),
                    },
                    MAX_IPC_FRAME_BYTES,
                    IPC_FRAME_TIMEOUT,
                )
                .await;
                return;
            }
        };

    if !req.allowed_for(role) {
        let _ = write_frame_async(
            &mut stream,
            &NetdReply::Error {
                code: "forbidden".into(),
                message: format!("IPC command is not allowed for role {role:?}"),
            },
            MAX_IPC_FRAME_BYTES,
            IPC_FRAME_TIMEOUT,
        )
        .await;
        return;
    }

    if let Err(err) = validate_incoming_request(&req) {
        let _ = write_frame_async(
            &mut stream,
            &NetdReply::Error {
                code: "invalid_argument".into(),
                message: format!("{err:#}"),
            },
            MAX_IPC_FRAME_BYTES,
            IPC_FRAME_TIMEOUT,
        )
        .await;
        return;
    }

    if matches!(req, NetdRequest::SubscribeEvents {}) {
        let mut rx = events_tx.subscribe();
        if write_frame_async(
            &mut stream,
            &NetdReply::Subscribed {},
            MAX_IPC_FRAME_BYTES,
            IPC_FRAME_TIMEOUT,
        )
        .await
        .is_err()
        {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(event) => {
                    if write_frame_async(
                        &mut stream,
                        &event,
                        MAX_IPC_FRAME_BYTES,
                        IPC_FRAME_TIMEOUT,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        return;
    }

    let reply = dispatch_request(core, role, req).await;
    let _ = write_frame_async(&mut stream, &reply, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT).await;
}

async fn dispatch_request(
    core: Arc<Mutex<NetdCore>>,
    _role: PeerRole,
    req: NetdRequest,
) -> NetdReply {
    // Run synchronous kernel/nft/ip/DNS operations inside spawn_blocking while holding the
    // serialized state mutex so tokio's async reactor stays responsive for SubscribeEvents & timers.
    tokio::task::spawn_blocking(move || {
        let mut guard = core.blocking_lock();
        match req {
            NetdRequest::GetStatus {} => NetdReply::Status {
                status: Box::new(guard.build_status()),
            },
            NetdRequest::GetDiagnostics {} => NetdReply::Diagnostics {
                diagnostics: Box::new(guard.build_diagnostics()),
            },
            NetdRequest::CheckDataPlane { spec } => guard.handle_check_dataplane(&spec),
            NetdRequest::ApplyDataPlane { spec } => match guard.launch_data_plane(&spec, false) {
                Ok((plan, creds)) => NetdReply::DataPlaneApplied {
                    status: Box::new(guard.build_status()),
                    warnings: plan.warnings,
                    internal_fetch: Some(creds),
                },
                Err(err) => NetdReply::Error {
                    code: "apply_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::StopDataPlane { reason } => match guard.handle_stop_dataplane(reason) {
                Ok(status) => NetdReply::Ok {
                    message: Some("data plane stopped".into()),
                    status: Some(Box::new(status)),
                },
                Err(err) => NetdReply::Error {
                    code: "stop_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::SetLocalTun { enabled } => match guard.handle_set_local_tun(enabled) {
                Ok(status) => NetdReply::Ok {
                    message: Some(if enabled {
                        "local TUN enabled".into()
                    } else {
                        "local TUN disabled".into()
                    }),
                    status: Some(Box::new(status)),
                },
                Err(err) => NetdReply::Error {
                    code: "local_tun_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::SetExplicitProxy { config } => {
                match guard.handle_set_explicit_proxy(config) {
                    Ok(status) => NetdReply::Ok {
                        message: Some("explicit proxy updated".into()),
                        status: Some(Box::new(status)),
                    },
                    Err(err) => NetdReply::Error {
                        code: "explicit_proxy_failed".into(),
                        message: format!("{err:#}"),
                    },
                }
            }
            NetdRequest::PreflightGateway { candidate } => NetdReply::Preflight {
                report: guard.handle_preflight_gateway(&candidate),
            },
            NetdRequest::BeginNetworkTrial {
                candidate,
                ttl_secs,
            } => match guard.handle_begin_trial(candidate, ttl_secs) {
                Ok((trial, status)) => NetdReply::TrialStarted {
                    trial,
                    status: Box::new(status),
                },
                Err(err) => NetdReply::Error {
                    code: "trial_start_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::ConfirmNetworkTrial { trial_id } => {
                match guard.handle_confirm_trial(&trial_id) {
                    Ok(status) => NetdReply::TrialResolved {
                        confirmed: true,
                        rolled_back: false,
                        status: Box::new(status),
                    },
                    Err(err) => NetdReply::Error {
                        code: "trial_confirm_failed".into(),
                        message: format!("{err:#}"),
                    },
                }
            }
            NetdRequest::RollbackNetworkTrial { trial_id } => {
                match guard.handle_rollback_trial(trial_id.as_deref()) {
                    Ok(status) => NetdReply::TrialResolved {
                        confirmed: false,
                        rolled_back: true,
                        status: Box::new(status),
                    },
                    Err(err) => NetdReply::Error {
                        code: "trial_rollback_failed".into(),
                        message: format!("{err:#}"),
                    },
                }
            }
            NetdRequest::SetFallbackOverride { action } => {
                match guard.handle_set_fallback_override(action) {
                    Ok(status) => NetdReply::Ok {
                        message: Some("fallback state updated".into()),
                        status: Some(Box::new(status)),
                    },
                    Err(err) => NetdReply::Error {
                        code: "fallback_failed".into(),
                        message: format!("{err:#}"),
                    },
                }
            }
            NetdRequest::SetIpv6Confirmation {
                confirmed_ipv4_only,
            } => match guard.handle_set_ipv6_confirmation(confirmed_ipv4_only) {
                Ok(status) => NetdReply::Ok {
                    message: Some("IPv6 confirmation updated".into()),
                    status: Some(Box::new(status)),
                },
                Err(err) => NetdReply::Error {
                    code: "ipv6_confirm_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::EmergencyRecover { disable_gateway } => {
                match guard.handle_emergency_recover(disable_gateway) {
                    Ok(status) => NetdReply::Ok {
                        message: Some("emergency recovery complete".into()),
                        status: Some(Box::new(status)),
                    },
                    Err(err) => NetdReply::Error {
                        code: "recover_failed".into(),
                        message: format!("{err:#}"),
                    },
                }
            }
            NetdRequest::ForceDisableGateway {} => match guard.handle_emergency_recover(true) {
                Ok(status) => NetdReply::Ok {
                    message: Some("gateway disabled".into()),
                    status: Some(Box::new(status)),
                },
                Err(err) => NetdReply::Error {
                    code: "disable_failed".into(),
                    message: format!("{err:#}"),
                },
            },
            NetdRequest::SubscribeEvents {} => NetdReply::Subscribed {},
        }
    })
    .await
    .unwrap_or_else(|err| NetdReply::Error {
        code: "internal_error".into(),
        message: format!("netd worker task failed: {err}"),
    })
}

pub fn run_netd(args: &[OsString]) -> Result<()> {
    let (test_host_config, clean_args) = strip_test_host_config_flag(args)?;
    if matches!(clean_args.as_slice(), [help] if help == "--help" || help == "-h") {
        println!("Usage: surge-server netd");
        return Ok(());
    }
    ensure!(clean_args.is_empty(), "Usage: surge-server netd");

    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let paths = NetdPaths::from_env_with_test_host_config(test_host_config)?;
    let store = StateStore::open(&paths.state_dir, true, false)?
        .context("open surge-netd state directory")?;
    let _state_lock = store.lock("netd.lock")?;

    let verified = verified_kernel(&paths.kernel)?;
    let kernel = ManagedKernel::new(verified)?;
    let webd_uid = resolve_webd_uid();

    let (events_tx, _) = broadcast::channel::<NetdEvent>(EVENT_CHANNEL_CAPACITY);
    let init_core = NetdCore::init(paths.clone(), store, kernel, events_tx.clone())?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .context("initialize surge-netd tokio runtime")?;

    let socket_path_cleanup = paths.socket.clone();
    let result = rt.block_on(async move {
        let listener = prepare_runtime_dir_and_socket(&paths)?;
        let core = Arc::new(Mutex::new(init_core));

        // 1. Independent background watchdog loop (never holds lock across blocking I/O).
        let wd_core = core.clone();
        let wd_handle = tokio::spawn(async move {
            loop {
                let (interval_ms, probe) = {
                    let mut guard = wd_core.lock().await;
                    let interval = guard.gateway.watchdog_interval_ms.clamp(500, 30_000);
                    let probe = guard.prepare_watchdog_probe();
                    (interval, probe)
                };
                if let Some((probe_gen, params)) = probe {
                    if let Ok(outcome) =
                        tokio::task::spawn_blocking(move || execute_watchdog_probe(&params)).await
                    {
                        let mut guard = wd_core.lock().await;
                        guard.apply_watchdog_outcome(probe_gen, outcome);
                    }
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        });

        // 2. Independent background trial countdown & automatic rollback loop (independent of browser & webd).
        let trial_core = core.clone();
        let trial_handle = tokio::spawn(async move {
            let mut last_emitted_rem: Option<u64> = None;
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let expired = {
                    let guard = trial_core.lock().await;
                    match guard.active_trial.as_ref() {
                        Some(active) => {
                            let now = Instant::now();
                            if now >= active.deadline {
                                true
                            } else {
                                let rem = active
                                    .deadline
                                    .saturating_duration_since(now)
                                    .as_secs();
                                if last_emitted_rem != Some(rem) {
                                    last_emitted_rem = Some(rem);
                                    guard.emit_trial_tick();
                                }
                                false
                            }
                        }
                        None => {
                            last_emitted_rem = None;
                            false
                        }
                    }
                };
                if expired {
                    last_emitted_rem = None;
                    let core_ref = trial_core.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut guard = core_ref.blocking_lock();
                        if guard
                            .active_trial
                            .as_ref()
                            .is_some_and(|a| Instant::now() >= a.deadline)
                        {
                            tracing::warn!("network trial expired without confirmation; rolling back automatically");
                            if let Err(err) = guard.handle_rollback_trial(None) {
                                tracing::error!(%err, "automatic trial rollback failed");
                            }
                        }
                    })
                    .await;
                }
            }
        });

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .context("install SIGTERM handler")?;
        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .context("install SIGINT handler")?;

        tracing::info!("surge-netd listening and ready");

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    tracing::info!("surge-netd received SIGTERM; shutting down cleanly");
                    break;
                }
                _ = sigint.recv() => {
                    tracing::info!("surge-netd received SIGINT; shutting down cleanly");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let c = core.clone();
                            let tx = events_tx.clone();
                            tokio::spawn(async move {
                                handle_client_connection(stream, c, tx, webd_uid).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%err, "netd accept error");
                        }
                    }
                }
            }
        }

        wd_handle.abort();
        trial_handle.abort();

        let shutdown_core = core.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let mut guard = shutdown_core.blocking_lock();
            guard.shutdown_clean();
        })
        .await;

        Ok::<(), anyhow::Error>(())
    });

    let _ = fs::remove_file(&socket_path_cleanup);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_netd_core(tmp: &Path) -> NetdCore {
        let state_dir = tmp.join("state");
        let runtime_dir = tmp.join("run");
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&state_dir)
            .unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        let dummy_bin_path = tmp.join("dummy-sing-box");
        fs::write(&dummy_bin_path, b"dummy").unwrap();
        let dummy_bin = File::open(&dummy_bin_path).unwrap();
        let paths = NetdPaths {
            socket: runtime_dir.join("netd.sock"),
            state_dir: state_dir.clone(),
            runtime_dir,
            host_config: tmp.join("gateway-host.json"),
            kernel: dummy_bin_path,
            geoip_cn: tmp.join("geoip-cn.srs"),
        };
        let store = StateStore::open(&state_dir, true, false).unwrap().unwrap();
        let kernel = ManagedKernel::new(dummy_bin).unwrap();
        let (events, _) = broadcast::channel(16);
        NetdCore::init(paths, store, kernel, events).unwrap()
    }

    #[test]
    fn build_compile_options_collects_all_host_interface_ips_even_when_gateway_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let mut core = test_netd_core(tmp.path());
        core.gateway.enabled = false;
        core.gateway.webui_port = 443;

        let spec = LinuxDataPlaneSpec {
            profile_text: "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n".into(),
            applied_modules: Vec::new(),
            policy_path_lists: BTreeMap::new(),
            inline_rule_sets: Vec::new(),
            use_geoip_cn: false,
            outbound_mode: surge_engine::OutboundMode::Rule,
            selected_policies: BTreeMap::new(),
            local_tun_enabled: false,
            mixed_port: 6152,
            socks_port: Some(6153),
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            mitm: None,
            mandatory_mitm_exclusions: Vec::new(),
            profile_revision: 1,
            config_generation: 1,
        };
        let rulesets_dir = tmp.path().join("rulesets");
        fs::create_dir_all(&rulesets_dir).unwrap();

        let (opts, linux_opts, _creds, _dns) = core
            .build_compile_options(&spec, rulesets_dir, BTreeMap::new(), None, false)
            .unwrap();

        let local_ips = collect_local_host_ips();
        assert!(
            !local_ips.is_empty(),
            "host should report at least 127.0.0.1"
        );
        for ip in &local_ips {
            match ip.to_canonical() {
                IpAddr::V4(v4) => {
                    assert!(
                        linux_opts
                            .blocked_internal_cidrs
                            .contains(&format!("{v4}/32")),
                        "missing IPv4 host CIDR {v4}/32 in {:?}",
                        linux_opts.blocked_internal_cidrs
                    );
                    assert!(
                        linux_opts
                            .blocked_internal_cidrs
                            .contains(&format!("{}/128", v4.to_ipv6_mapped())),
                        "missing IPv4-mapped host CIDR for {v4} in {:?}",
                        linux_opts.blocked_internal_cidrs
                    );
                }
                IpAddr::V6(v6) => {
                    assert!(
                        linux_opts
                            .blocked_internal_cidrs
                            .contains(&format!("{v6}/128")),
                        "missing IPv6 host CIDR {v6}/128 in {:?}",
                        linux_opts.blocked_internal_cidrs
                    );
                }
            }
        }

        let cfg = spec.build_surge_config().unwrap();
        let plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();
        let rules = plan.config_json["route"]["rules"].as_array().unwrap();
        // Verify webui_port=443 is NOT globally blocked on internal-fetch-in, while host IPs ARE.
        let fetch_port_rule = rules
            .iter()
            .find(|r| {
                r["inbound"] == serde_json::json!(["internal-fetch-in"])
                    && r["action"] == "reject"
                    && r.get("port").is_some()
            })
            .expect("internal-fetch-in port rule");
        assert!(
            !fetch_port_rule["port"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!(443)),
            "webui_port 443 must not be globally blocked on internal-fetch-in"
        );
    }

    #[test]
    fn preflight_gateway_validates_dns_probe_domain_early() {
        let tmp = tempfile::tempdir().unwrap();
        let core = test_netd_core(tmp.path());

        let mut bad_cfg = GatewayConfig::default();
        bad_cfg.enabled = true;
        bad_cfg.lan_interface = "eth0".into();
        for invalid in ["bad..domain", "http://probe.example", ".", "has space.test"] {
            bad_cfg.dns_probe_domain = Some(invalid.into());
            let report = core.handle_preflight_gateway(&bad_cfg);
            assert!(
                report
                    .checks
                    .iter()
                    .any(|c| c.id == "dns_probe_domain" && c.status == PreflightCheckStatus::Fail),
                "invalid dns_probe_domain `{invalid}` must fail preflight: {report:?}"
            );
        }

        for valid in [
            None,
            Some(""),
            Some("probe.example.com"),
            Some("ok_1.test."),
        ] {
            bad_cfg.dns_probe_domain = valid.map(str::to_owned);
            let report = core.handle_preflight_gateway(&bad_cfg);
            assert!(
                report
                    .checks
                    .iter()
                    .any(|c| c.id == "dns_probe_domain" && c.status == PreflightCheckStatus::Pass),
                "valid dns_probe_domain `{valid:?}` must pass dns_probe_domain check: {report:?}"
            );
        }
    }
}
