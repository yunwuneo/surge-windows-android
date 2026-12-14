#![cfg(target_os = "linux")]
#![allow(dead_code, unused_imports)]

use anyhow::{bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::CString,
    io::{self, Read, Write},
    mem::{size_of, MaybeUninit},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use surge_engine::{
    InlineModule, InlineRuleSet, LinuxDataPlaneSpec, LinuxMitmSpec, MAX_LINUX_PROFILE_BYTES,
    MAX_LINUX_RULESETS_COUNT, MAX_LINUX_RULESETS_TOTAL_BYTES,
};

// Default filesystem & socket paths for split surge-netd / surge-webd services.
pub const DEFAULT_NETD_SOCKET_PATH: &str = "/run/surge-net/netd.sock";
pub const DEFAULT_NETD_STATE_DIR: &str = "/var/lib/surge-net";
pub const DEFAULT_NETD_RUNTIME_DIR: &str = "/run/surge-net";
pub const DEFAULT_WEBD_STATE_DIR: &str = "/var/lib/surge-web";
pub const DEFAULT_WEBD_RUNTIME_DIR: &str = "/run/surge-web";
pub const DEFAULT_GATEWAY_HOST_CONFIG: &str = "/etc/surge-server/gateway-host.json";
pub const DEFAULT_KERNEL_PATH: &str = "/usr/lib/surge-server/sing-box";
pub const DEFAULT_GEOIP_CN_PATH: &str = "/usr/lib/surge-server/geoip-cn.srs";

// IPC framing & timeout limits (Architecture Doc Section 1.3).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IPC_PROFILE_BYTES: usize = MAX_LINUX_PROFILE_BYTES;
pub const MAX_IPC_RULESETS_TOTAL_BYTES: usize = MAX_LINUX_RULESETS_TOTAL_BYTES;
pub const MAX_IPC_RULESETS_COUNT: usize = MAX_LINUX_RULESETS_COUNT;
pub const IPC_FRAME_TIMEOUT: Duration = Duration::from_secs(2);
pub const IPC_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

// Trial confirmation bounds.
pub const DEFAULT_TRIAL_TTL_SECS: u16 = 60;
pub const MIN_TRIAL_TTL_SECS: u16 = 5;
pub const MAX_TRIAL_TTL_SECS: u16 = 300;

// Network stack & port constants (Architecture Doc Sections 2.1 - 2.4).
pub const DEFAULT_GATEWAY_DNS_INTERNAL_PORT: u16 = 1053;
pub const DEFAULT_INTERNAL_FETCH_PORT: u16 = 6154;
pub const DEFAULT_WEBUI_PORT: u16 = 8443;
pub const GATEWAY_ROUTE_TABLE: u32 = 20532;
pub const GATEWAY_RULE_PRIORITY: u32 = 32751;
pub const ENGINE_BYPASS_FWMARK: u32 = 0x5355;
pub const GATEWAY_FWMARK: u32 = 0x5356;
pub const STALE_DIRECT_DROP_FWMARK: u32 = 0x5357;
pub const CT_MARK_MAGIC_PREFIX: u32 = 0x5350_0000;
pub const CT_MARK_CLASS_MASK: u32 = 0xffff_000f;
pub const CT_MARK_CLASS_PROXY: u32 = 0x1;
pub const CT_MARK_CLASS_DIRECT: u32 = 0x2;
pub const CT_MARK_CLASS_BYPASS: u32 = 0x3;
pub const CT_MARK_CLASS_DNS: u32 = 0x4;

/// Encode a 32-bit Netfilter `ct mark` value with 12-bit monotonic epoch and 4-bit traffic class.
pub const fn ct_mark_for(epoch: u32, class: u32) -> u32 {
    CT_MARK_MAGIC_PREFIX | ((epoch & 0x0fff) << 4) | (class & 0x000f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Local root or same effective UID as `surge-netd` (local CLI / emergency recovery).
    Root,
    /// Unprivileged `surge-webd` process (`surge-web` UID or `SURGE_WEBD_UID`).
    WebDaemon,
}

pub fn read_peer_credentials(stream: &impl AsRawFd) -> io::Result<PeerCredentials> {
    let mut cred = MaybeUninit::<libc::ucred>::uninit();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete SO_PEERCRED payload",
        ));
    }
    let cred = unsafe { cred.assume_init() };
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Resolve the allowed `surge-webd` UID via `SURGE_WEBD_UID` (for isolated test labs) or `getpwnam("surge-web")`.
pub fn resolve_webd_uid() -> Option<u32> {
    if let Ok(raw) = std::env::var("SURGE_WEBD_UID") {
        if let Ok(uid) = raw.trim().parse::<u32>() {
            return Some(uid);
        }
    }
    lookup_uid_by_name("surge-web")
}

pub fn lookup_uid_by_name(username: &str) -> Option<u32> {
    let name = CString::new(username).ok()?;
    let mut pwd = MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        Some(unsafe { (*result).pw_uid })
    } else {
        None
    }
}

pub fn authorize_peer(creds: PeerCredentials, webd_uid: Option<u32>) -> Result<PeerRole> {
    let self_uid = unsafe { libc::geteuid() };
    if creds.uid == 0 || creds.uid == self_uid {
        Ok(PeerRole::Root)
    } else if webd_uid.is_some_and(|uid| creds.uid == uid) {
        Ok(PeerRole::WebDaemon)
    } else {
        bail!(
            "Unauthorized netd IPC peer (pid={}, uid={}, gid={})",
            creds.pid,
            creds.uid,
            creds.gid
        )
    }
}

pub fn authorize_stream(stream: &impl AsRawFd, webd_uid: Option<u32>) -> Result<PeerRole> {
    let creds = read_peer_credentials(stream).context("Could not read SO_PEERCRED")?;
    authorize_peer(creds, webd_uid)
}

/// Discover all non-unspecified local interface IP addresses via `libc::getifaddrs`
/// (zero external commands). Shared by `surge-netd` and `surge-webd` so host public and
/// management IPs are consistently blocked across `sing-box`, `RemoteFetchGuard`, and MITM.
pub fn collect_local_host_ips() -> Vec<IpAddr> {
    let mut out = BTreeSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 || ifap.is_null() {
        return Vec::new();
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_unspecified() {
                    out.insert(IpAddr::V4(ip));
                }
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if !ip.is_unspecified() {
                    out.insert(ip.to_canonical());
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    out.into_iter().collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataPlaneState {
    #[default]
    Stopped,
    Starting,
    Running,
    Degraded,
    Error,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv4GatewayState {
    #[default]
    Disabled,
    FailClosed,
    ProxyActive,
    DirectFallback,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayPhase {
    #[default]
    Disabled,
    InitializingFailClosed,
    ProxyActive,
    DegradedFailClosed,
    DirectFallback,
    StoppedFailClosed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Coverage {
    BypassDetected,
    #[default]
    Unverified,
    Ipv4OnlyConfirmed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverStatus {
    #[default]
    Disabled,
    PartialTakeover,
    Ipv4OnlyProtected,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    #[default]
    FailClosed,
    FailOpenDirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    AdminRequested,
    Reloading,
    Shutdown,
    Emergency,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum FallbackAction {
    ActivateDirect {
        #[serde(default, rename = "fallbackDns")]
        fallback_dns: Option<String>,
    },
    RestoreFailClosed {},
}

fn default_gateway_dns_internal_port() -> u16 {
    DEFAULT_GATEWAY_DNS_INTERNAL_PORT
}

fn default_watchdog_interval_ms() -> u64 {
    3_000
}

fn default_watchdog_failure_threshold() -> u8 {
    3
}

fn default_watchdog_recovery_threshold() -> u8 {
    3
}

fn default_webui_port() -> u16 {
    DEFAULT_WEBUI_PORT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExplicitProxyConfig {
    pub lan_enabled: bool,
    #[serde(default)]
    pub listen_interface: Option<String>,
    #[serde(default)]
    pub listen_ip: Option<String>,
    pub http_port: u16,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
}

impl Default for ExplicitProxyConfig {
    fn default() -> Self {
        Self {
            lan_enabled: false,
            listen_interface: None,
            listen_ip: None,
            http_port: 6152,
            socks_port: Some(6153),
            allowed_cidrs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayConfig {
    pub enabled: bool,
    #[serde(default)]
    pub lan_interface: String,
    #[serde(default)]
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub upstream_router_ip: Option<String>,
    #[serde(default)]
    pub managed_clients: Vec<String>,
    #[serde(default)]
    pub bypass_destinations: Vec<String>,
    #[serde(default)]
    pub dns_allowed_cidrs: Vec<String>,
    #[serde(default = "default_gateway_dns_internal_port")]
    pub dns_internal_port: u16,
    #[serde(default)]
    pub failure_policy: FailurePolicy,
    #[serde(default)]
    pub fallback_dns: Option<String>,
    #[serde(default)]
    pub dns_probe_domain: Option<String>,
    #[serde(default = "default_watchdog_interval_ms")]
    pub watchdog_interval_ms: u64,
    #[serde(default = "default_watchdog_failure_threshold")]
    pub watchdog_failure_threshold: u8,
    #[serde(default = "default_watchdog_recovery_threshold")]
    pub watchdog_recovery_threshold: u8,
    #[serde(default = "default_webui_port")]
    pub webui_port: u16,
    #[serde(default)]
    pub webui_allowed_cidrs: Vec<String>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lan_interface: String::new(),
            gateway_ip: None,
            upstream_router_ip: None,
            managed_clients: Vec::new(),
            bypass_destinations: Vec::new(),
            dns_allowed_cidrs: Vec::new(),
            dns_internal_port: default_gateway_dns_internal_port(),
            failure_policy: FailurePolicy::FailClosed,
            fallback_dns: None,
            dns_probe_domain: None,
            watchdog_interval_ms: default_watchdog_interval_ms(),
            watchdog_failure_threshold: default_watchdog_failure_threshold(),
            watchdog_recovery_threshold: default_watchdog_recovery_threshold(),
            webui_port: default_webui_port(),
            webui_allowed_cidrs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkTrialCandidate {
    #[serde(default)]
    pub gateway: Option<GatewayConfig>,
    #[serde(default)]
    pub explicit_proxy: Option<ExplicitProxyConfig>,
    #[serde(default)]
    pub local_tun_enabled: Option<bool>,
    #[serde(default)]
    pub webui_allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrialState {
    pub trial_id: String,
    pub started_at: String,
    pub expires_at: String,
    pub deadline_epoch_ms: i64,
    pub remaining_secs: u64,
    pub total_secs: u16,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FallbackRecord {
    pub id: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub reason: String,
    pub fallback_dns: Option<String>,
    pub manual_override: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WatchdogSnapshot {
    pub last_check_at: Option<String>,
    pub process_alive: bool,
    pub tun_up: bool,
    pub controller_ok: bool,
    pub socks_probe_ok: bool,
    pub dns_udp_probe_ok: bool,
    pub dns_tcp_probe_ok: bool,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub last_failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ipv6BypassPeer {
    pub ipv4: String,
    pub mac: String,
    pub ipv6_addresses: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ipv6CheckReport {
    pub coverage: Ipv6Coverage,
    pub takeover_status: TakeoverStatus,
    pub has_lan_default_route: bool,
    pub lan_global_addresses: Vec<String>,
    pub bypass_peers: Vec<Ipv6BypassPeer>,
    pub confirmed_ipv4_only: bool,
    pub checked_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayStatus {
    pub data_plane_state: DataPlaneState,
    pub ipv4_gateway_state: Ipv4GatewayState,
    pub phase: GatewayPhase,
    pub ipv6_coverage: Ipv6Coverage,
    pub takeover_status: TakeoverStatus,
    pub local_tun_enabled: bool,
    pub gateway_host_ready: bool,
    pub local_tun_capable: bool,
    pub kernel_version: String,
    pub kernel_verified: bool,
    pub kernel_pid: Option<u32>,
    pub internal_fetch_port: Option<u16>,
    pub active_epoch: u32,
    pub last_error: Option<String>,
    pub pending_trial: Option<TrialState>,
    pub active_fallback: Option<FallbackRecord>,
    pub fallback_history: Vec<FallbackRecord>,
    pub watchdog: WatchdogSnapshot,
    pub ipv6_report: Ipv6CheckReport,
    pub config: GatewayConfig,
    pub explicit_proxy: ExplicitProxyConfig,
    pub network_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightCheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreflightCheckItem {
    pub id: String,
    pub label: String,
    pub status: PreflightCheckStatus,
    pub detail: String,
    #[serde(default)]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreflightReport {
    pub ok: bool,
    pub checks: Vec<PreflightCheckItem>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub is_up: bool,
    pub mac: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub default_gateway_ipv4: Option<String>,
    pub is_allowed_gateway_iface: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Port53CheckReport {
    pub conflict: bool,
    pub loopback_resolver_detected: bool,
    pub listeners: Vec<String>,
    pub internal_port_free: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SysctlStatusReport {
    pub ip_forward: Option<i32>,
    pub all_send_redirects: Option<i32>,
    pub lan_send_redirects: Option<i32>,
    pub all_accept_redirects: Option<i32>,
    pub lan_accept_redirects: Option<i32>,
    pub all_rp_filter: Option<i32>,
    pub lan_rp_filter: Option<i32>,
    pub tun_rp_filter: Option<i32>,
    pub ready: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemDiagnostics {
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub port53_check: Port53CheckReport,
    pub sysctl_status: SysctlStatusReport,
    pub firewall_warnings: Vec<String>,
    pub ipv6_check: Ipv6CheckReport,
    pub watchdog_history: Vec<WatchdogSnapshot>,
    pub recovery_guide: Vec<String>,
}

/// Root-owned (`/etc/surge-server/gateway-host.json`, `0644 root:root`) allowlist read by `netd-sysctl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayHostConfig {
    pub version: u32,
    pub allowed_lan_interfaces: Vec<String>,
    #[serde(default)]
    pub primary_lan_interface: Option<String>,
}

impl Default for GatewayHostConfig {
    fn default() -> Self {
        Self {
            version: 1,
            allowed_lan_interfaces: Vec::new(),
            primary_lan_interface: None,
        }
    }
}

/// Per-run authenticated loopback fetch proxy returned by `surge-netd` to `surge-webd`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InternalFetchCredentials {
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for InternalFetchCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalFetchCredentials")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetdRequest {
    GetStatus {},
    GetDiagnostics {},
    CheckDataPlane {
        spec: Box<LinuxDataPlaneSpec>,
    },
    ApplyDataPlane {
        spec: Box<LinuxDataPlaneSpec>,
    },
    StopDataPlane {
        reason: StopReason,
    },
    SetLocalTun {
        enabled: bool,
    },
    SetExplicitProxy {
        config: ExplicitProxyConfig,
    },
    PreflightGateway {
        candidate: GatewayConfig,
    },
    BeginNetworkTrial {
        candidate: NetworkTrialCandidate,
        ttl_secs: u16,
    },
    ConfirmNetworkTrial {
        trial_id: String,
    },
    RollbackNetworkTrial {
        #[serde(default)]
        trial_id: Option<String>,
    },
    SetFallbackOverride {
        action: FallbackAction,
    },
    SetIpv6Confirmation {
        confirmed_ipv4_only: bool,
    },
    SubscribeEvents {},
    EmergencyRecover {
        disable_gateway: bool,
    },
    ForceDisableGateway {},
}

impl NetdRequest {
    pub fn allowed_for(&self, role: PeerRole) -> bool {
        match role {
            PeerRole::Root => true,
            PeerRole::WebDaemon => !matches!(
                self,
                Self::EmergencyRecover { .. } | Self::ForceDisableGateway {}
            ),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::CheckDataPlane { spec } | Self::ApplyDataPlane { spec } => spec.validate_limits(),
            Self::BeginNetworkTrial { ttl_secs, .. } => {
                ensure!(
                    (MIN_TRIAL_TTL_SECS..=MAX_TRIAL_TTL_SECS).contains(ttl_secs),
                    "Trial TTL must be between {MIN_TRIAL_TTL_SECS} and {MAX_TRIAL_TTL_SECS} seconds"
                );
                Ok(())
            }
            Self::ConfirmNetworkTrial { trial_id } => {
                ensure!(
                    !trial_id.trim().is_empty() && trial_id.len() <= 128,
                    "Invalid trial_id"
                );
                Ok(())
            }
            Self::RollbackNetworkTrial { trial_id } => {
                if let Some(id) = trial_id {
                    ensure!(!id.trim().is_empty() && id.len() <= 128, "Invalid trial_id");
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetdReply {
    Status {
        status: Box<GatewayStatus>,
    },
    Diagnostics {
        diagnostics: Box<SystemDiagnostics>,
    },
    CheckResult {
        valid: bool,
        errors: Vec<String>,
        warnings: Vec<String>,
    },
    DataPlaneApplied {
        status: Box<GatewayStatus>,
        warnings: Vec<String>,
        internal_fetch: Option<InternalFetchCredentials>,
    },
    Preflight {
        report: PreflightReport,
    },
    TrialStarted {
        trial: TrialState,
        status: Box<GatewayStatus>,
    },
    TrialResolved {
        confirmed: bool,
        rolled_back: bool,
        status: Box<GatewayStatus>,
    },
    Subscribed {},
    Ok {
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        status: Option<Box<GatewayStatus>>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetdEvent {
    GatewayStateChanged {
        status: Box<GatewayStatus>,
    },
    TrialTick {
        trial: Option<TrialState>,
    },
    WatchdogAlert {
        snapshot: WatchdogSnapshot,
        phase: GatewayPhase,
        message: String,
    },
    DataPlaneExited {
        state: DataPlaneState,
        reason: String,
    },
}

// --- Synchronous framing (for CLI / blocking netd threads) ---

pub fn read_frame<T: DeserializeOwned>(
    stream: &UnixStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    let mut len_buf = [0u8; 4];
    read_exact_sync(stream, &mut len_buf, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=max_bytes).contains(&len),
        "IPC frame length {len} outside 1..={max_bytes}"
    );
    let mut body = vec![0u8; len];
    read_exact_sync(stream, &mut body, deadline)?;
    serde_json::from_slice(&body).context("Invalid IPC JSON frame")
}

pub fn write_frame<T: Serialize>(
    mut stream: &UnixStream,
    message: &T,
    max_bytes: usize,
    timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(
        (1..=max_bytes).contains(&body.len()),
        "IPC frame length {} outside 1..={max_bytes}",
        body.len()
    );
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    let deadline = Instant::now() + timeout;
    let mut pending = frame.as_slice();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(remaining_sync(deadline)?))?;
        match stream.write(pending) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(written) => pending = &pending[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub fn call_netd(socket_path: &Path, request: &NetdRequest) -> Result<NetdReply> {
    request.validate()?;
    let stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "Could not connect to surge-netd at {}",
            socket_path.display()
        )
    })?;
    write_frame(&stream, request, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT)?;
    read_frame(&stream, MAX_IPC_FRAME_BYTES, IPC_COMMAND_TIMEOUT)
        .context("Could not read surge-netd reply")
}

pub fn call_netd_if_reachable(
    socket_path: &Path,
    request: &NetdRequest,
) -> Result<Option<NetdReply>> {
    request.validate()?;
    let stream = match UnixStream::connect(socket_path) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Could not connect to surge-netd at {}",
                    socket_path.display()
                )
            });
        }
    };
    write_frame(&stream, request, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT)?;
    read_frame(&stream, MAX_IPC_FRAME_BYTES, IPC_COMMAND_TIMEOUT)
        .context("Could not read surge-netd reply")
        .map(Some)
}

fn read_exact_sync(
    mut stream: &UnixStream,
    mut pending: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !pending.is_empty() {
        stream.set_read_timeout(Some(remaining_sync(deadline)?))?;
        match stream.read(pending) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(read) => pending = &mut pending[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn remaining_sync(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

// --- Async framing (for tokio surge-webd / surge-netd event loops) ---

async fn read_frame_with_len<T: DeserializeOwned>(
    stream: &mut tokio::net::UnixStream,
    len_buf: [u8; 4],
    max_bytes: usize,
) -> Result<T> {
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=max_bytes).contains(&len),
        "IPC frame length {len} outside 1..={max_bytes}"
    );
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    serde_json::from_slice(&body).context("Invalid IPC JSON frame")
}

pub async fn read_frame_async<T: DeserializeOwned>(
    stream: &mut tokio::net::UnixStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<T> {
    tokio::time::timeout(timeout, async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        read_frame_with_len(stream, len_buf, max_bytes).await
    })
    .await
    .context("IPC frame read timed out")?
}

/// Reads an IPC frame from a long-lived event stream without timing out while idle
/// waiting for the next 4-byte length header, then enforces `body_timeout` for the
/// payload and JSON decoding once a frame header begins arriving.
pub async fn read_frame_async_idle<T: DeserializeOwned>(
    stream: &mut tokio::net::UnixStream,
    max_bytes: usize,
    body_timeout: Duration,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    tokio::time::timeout(
        body_timeout,
        read_frame_with_len(stream, len_buf, max_bytes),
    )
    .await
    .context("IPC frame body read timed out")?
}

pub async fn write_frame_async<T: Serialize>(
    stream: &mut tokio::net::UnixStream,
    message: &T,
    max_bytes: usize,
    timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(
        (1..=max_bytes).contains(&body.len()),
        "IPC frame length {} outside 1..={max_bytes}",
        body.len()
    );
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    tokio::time::timeout(timeout, async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok::<(), io::Error>(())
    })
    .await
    .context("IPC frame write timed out")??;
    Ok(())
}

pub async fn call_netd_async(socket_path: &Path, request: &NetdRequest) -> Result<NetdReply> {
    request.validate()?;
    let mut stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| {
            format!(
                "Could not connect to surge-netd at {}",
                socket_path.display()
            )
        })?;
    write_frame_async(&mut stream, request, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT).await?;
    read_frame_async(&mut stream, MAX_IPC_FRAME_BYTES, IPC_COMMAND_TIMEOUT)
        .await
        .context("Could not read surge-netd reply")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_mark_encodes_epoch_and_class_mask() {
        let proxy_e1 = ct_mark_for(1, CT_MARK_CLASS_PROXY);
        let direct_e1 = ct_mark_for(1, CT_MARK_CLASS_DIRECT);
        let direct_e42 = ct_mark_for(42, CT_MARK_CLASS_DIRECT);
        assert_eq!(proxy_e1, 0x5350_0011);
        assert_eq!(direct_e1, 0x5350_0012);
        assert_eq!(direct_e1 & CT_MARK_CLASS_MASK, 0x5350_0002);
        assert_eq!(direct_e42 & CT_MARK_CLASS_MASK, 0x5350_0002);
        assert_ne!(proxy_e1 & CT_MARK_CLASS_MASK, 0x5350_0002);
    }

    #[test]
    fn peer_role_and_rbac_enforced() {
        let root_creds = PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let web_creds = PeerCredentials {
            pid: 200,
            uid: 998,
            gid: 998,
        };
        let other_creds = PeerCredentials {
            pid: 300,
            uid: 65534,
            gid: 65534,
        };
        assert_eq!(
            authorize_peer(root_creds, Some(998)).unwrap(),
            PeerRole::Root
        );
        assert_eq!(
            authorize_peer(web_creds, Some(998)).unwrap(),
            PeerRole::WebDaemon
        );
        assert!(authorize_peer(other_creds, Some(998)).is_err());

        assert!(NetdRequest::GetStatus {}.allowed_for(PeerRole::WebDaemon));
        assert!(NetdRequest::EmergencyRecover {
            disable_gateway: true
        }
        .allowed_for(PeerRole::Root));
        assert!(!NetdRequest::EmergencyRecover {
            disable_gateway: true
        }
        .allowed_for(PeerRole::WebDaemon));
        assert!(!(NetdRequest::ForceDisableGateway {}).allowed_for(PeerRole::WebDaemon));
    }

    #[test]
    fn denies_unknown_fields_and_validates_trial_ttl() {
        let bad_req = serde_json::json!({
            "command": "get_status",
            "arbitraryPath": "/usr/bin/sh"
        });
        assert!(serde_json::from_value::<NetdRequest>(bad_req).is_err());

        let bad_cfg = serde_json::json!({
            "enabled": false,
            "unknownField": true
        });
        assert!(serde_json::from_value::<GatewayConfig>(bad_cfg).is_err());

        let valid_get_status = serde_json::json!({ "command": "get_status" });
        assert!(matches!(
            serde_json::from_value::<NetdRequest>(valid_get_status).unwrap(),
            NetdRequest::GetStatus {}
        ));

        let too_short = NetdRequest::BeginNetworkTrial {
            candidate: NetworkTrialCandidate::default(),
            ttl_secs: 4,
        };
        assert!(too_short.validate().is_err());
        let too_long = NetdRequest::BeginNetworkTrial {
            candidate: NetworkTrialCandidate::default(),
            ttl_secs: 301,
        };
        assert!(too_long.validate().is_err());
        let valid = NetdRequest::BeginNetworkTrial {
            candidate: NetworkTrialCandidate::default(),
            ttl_secs: DEFAULT_TRIAL_TTL_SECS,
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn sync_frame_roundtrip_and_peer_credentials() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let creds = read_peer_credentials(&receiver).unwrap();
        assert_eq!(creds.uid, unsafe { libc::geteuid() });
        assert_eq!(authorize_stream(&receiver, None).unwrap(), PeerRole::Root);

        let req = NetdRequest::SetFallbackOverride {
            action: FallbackAction::ActivateDirect {
                fallback_dns: Some("223.5.5.5".into()),
            },
        };
        write_frame(&sender, &req, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT).unwrap();
        let decoded: NetdRequest =
            read_frame(&receiver, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT).unwrap();
        assert!(matches!(
            decoded,
            NetdRequest::SetFallbackOverride {
                action: FallbackAction::ActivateDirect {
                    fallback_dns: Some(ref dns)
                }
            } if dns == "223.5.5.5"
        ));
    }

    #[tokio::test]
    async fn async_frame_roundtrip_and_rejects_oversize() {
        let (mut sender, mut receiver) = tokio::net::UnixStream::pair().unwrap();
        let event = NetdEvent::DataPlaneExited {
            state: DataPlaneState::Error,
            reason: "killed".into(),
        };
        write_frame_async(&mut sender, &event, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT)
            .await
            .unwrap();
        let decoded: NetdEvent =
            read_frame_async(&mut receiver, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT)
                .await
                .unwrap();
        assert!(matches!(
            decoded,
            NetdEvent::DataPlaneExited {
                state: DataPlaneState::Error,
                ..
            }
        ));

        let oversize = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes();
        sender.write_all(&oversize).await.unwrap();
        assert!(read_frame_async::<NetdRequest>(
            &mut receiver,
            MAX_IPC_FRAME_BYTES,
            IPC_FRAME_TIMEOUT
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn read_frame_async_idle_allows_idle_wait_and_enforces_body_timeout_and_eof() {
        let (mut sender, mut receiver) = tokio::net::UnixStream::pair().unwrap();
        let body_timeout = Duration::from_millis(60);

        // Idle wait longer than body_timeout before frame arrives should succeed.
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(140)).await;
            let event = NetdEvent::DataPlaneExited {
                state: DataPlaneState::Stopped,
                reason: "idle-ok".into(),
            };
            write_frame_async(&mut sender, &event, MAX_IPC_FRAME_BYTES, IPC_FRAME_TIMEOUT)
                .await
                .unwrap();
            sender
        });

        let decoded: NetdEvent =
            read_frame_async_idle(&mut receiver, MAX_IPC_FRAME_BYTES, body_timeout)
                .await
                .unwrap();
        assert!(matches!(
            decoded,
            NetdEvent::DataPlaneExited {
                state: DataPlaneState::Stopped,
                ref reason,
            } if reason == "idle-ok"
        ));
        let mut sender = writer.await.unwrap();

        // Receiving a 4-byte length header without the body must time out after body_timeout.
        sender.write_all(&32u32.to_be_bytes()).await.unwrap();
        let err = read_frame_async_idle::<NetdEvent>(&mut receiver, MAX_IPC_FRAME_BYTES, body_timeout)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));

        // Peer close between frames must return UnexpectedEof immediately.
        let (sender_eof, mut receiver_eof) = tokio::net::UnixStream::pair().unwrap();
        drop(sender_eof);
        let err_eof =
            read_frame_async_idle::<NetdEvent>(&mut receiver_eof, MAX_IPC_FRAME_BYTES, body_timeout)
                .await
                .unwrap_err();
        let io_err = err_eof.downcast_ref::<io::Error>().unwrap();
        assert_eq!(io_err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
