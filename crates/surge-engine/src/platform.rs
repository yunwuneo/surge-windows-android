use crate::compiler::CompileTarget;
use anyhow::Result;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use surge_conf::GeneralConfig;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyState {
    pub enabled: bool,
    pub server: String,
    pub bypass: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SystemProxyGuard {
    owned: bool,
    managed_server: String,
    previous: Option<SystemProxyState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_server: Option<String>,
}

impl SystemProxyGuard {
    fn path(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("system-proxy-guard.json")
    }

    fn read(data_dir: &Path) -> Result<Self> {
        let path = Self::path(data_dir);
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(guard) => Ok(guard),
                Err(error) => {
                    let backup = path.with_extension(format!(
                        "json.corrupt.{}",
                        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
                    ));
                    if let Err(backup_error) = std::fs::rename(path, backup) {
                        tracing::warn!(%backup_error, "Could not back up corrupt system proxy state");
                    }
                    tracing::warn!(%error, "Discarding corrupt system proxy state");
                    Ok(Self::default())
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    fn write(&self, data_dir: &Path) -> Result<()> {
        Ok(crate::write_atomic(
            &Self::path(data_dir),
            &serde_json::to_vec(self)?,
        )?)
    }

    fn owns(&self, current: &SystemProxyState) -> bool {
        self.owned
            && current.enabled
            && (current.server == self.managed_server
                || self.pending_server.as_deref() == Some(current.server.as_str()))
    }

    pub(crate) fn is_current_owner(
        data_dir: &Path,
        platform: &dyn PlatformNetworkHooks,
    ) -> Result<bool> {
        let guard = Self::read(data_dir)?;
        Ok(guard.owned && guard.owns(&platform.get_system_proxy()?))
    }

    pub(crate) fn restore(data_dir: &Path, platform: &dyn PlatformNetworkHooks) -> Result<()> {
        let guard = Self::read(data_dir)?;
        if !guard.owned {
            return Ok(());
        }
        if guard.owns(&platform.get_system_proxy()?) {
            platform.restore_system_proxy(&guard.previous.unwrap_or_default())?;
        }
        Self::default().write(data_dir)
    }

    pub(crate) fn enable(
        data_dir: &Path,
        platform: &dyn PlatformNetworkHooks,
        server: &str,
        bypass: &[String],
        only_if_owned: bool,
    ) -> Result<()> {
        let original = Self::read(data_dir)?;
        if only_if_owned && !original.owned {
            return Ok(());
        }
        let current = platform.get_system_proxy()?;
        let mut next = if original.owns(&current) {
            Self {
                managed_server: current.server.clone(),
                ..original.clone()
            }
        } else if only_if_owned {
            return Self::default().write(data_dir);
        } else {
            Self {
                owned: true,
                managed_server: server.to_owned(),
                previous: Some(current.clone()),
                pending_server: None,
            }
        };
        if next.managed_server != server {
            next.pending_server = Some(server.to_owned());
        }
        next.write(data_dir)?;
        if let Err(error) = platform.set_system_proxy(true, server, bypass) {
            platform
                .restore_system_proxy(&current)
                .and_then(|_| original.write(data_dir))
                .map_err(|rollback| anyhow::anyhow!("{error:#}；恢复系统代理失败: {rollback:#}"))?;
            return Err(error);
        }
        if next.pending_server.take().is_some() {
            next.managed_server = server.to_owned();
            if let Err(error) = next.write(data_dir) {
                platform
                    .restore_system_proxy(&current)
                    .and_then(|_| original.write(data_dir))
                    .map_err(|rollback| {
                        anyhow::anyhow!("{error:#}；恢复系统代理失败: {rollback:#}")
                    })?;
                return Err(error);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunDescriptor {
    pub interface_name: String,
    pub ipv4_cidr: String,
    #[serde(default)]
    pub ipv6_cidr: Option<String>,
    pub mtu: u16,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
    #[serde(default)]
    pub http_proxy_port: Option<u16>,
    #[serde(default)]
    pub http_proxy_bypass_domains: Vec<String>,
}

impl Default for TunDescriptor {
    fn default() -> Self {
        Self {
            interface_name: "SurgeTun".to_string(),
            ipv4_cidr: "172.19.0.1/30".to_string(),
            ipv6_cidr: None,
            mtu: 9000,
            included_routes: vec!["0.0.0.0/0".to_string()],
            excluded_routes: Vec::new(),
            http_proxy_port: None,
            http_proxy_bypass_domains: Vec::new(),
        }
    }
}

impl TunDescriptor {
    pub fn from_general(general: &GeneralConfig, target: &CompileTarget, mixed_port: u16) -> Self {
        let (mtu, http_proxy_port) = match target {
            CompileTarget::Desktop => (9000, None),
            CompileTarget::LinuxServer => (1500, None),
            CompileTarget::AndroidLibbox {
                tun_mtu,
                enable_http_proxy,
                ..
            } => (
                (*tun_mtu).clamp(1280, 9000),
                enable_http_proxy.then_some(mixed_port),
            ),
        };
        let routes = |items: &[String]| {
            items
                .iter()
                .filter_map(|item| item.trim().parse::<IpNet>().ok())
                .filter(|net| general.ipv6 || matches!(net, IpNet::V4(_)))
                .map(|net| net.to_string())
                .collect()
        };
        Self {
            ipv6_cidr: general.ipv6.then(|| "fdfe:dcba:9876::1/126".to_owned()),
            mtu,
            included_routes: routes(&general.tun_included_routes),
            excluded_routes: routes(&general.tun_excluded_routes),
            http_proxy_port,
            http_proxy_bypass_domains: general
                .skip_proxy
                .iter()
                .map(|item| item.trim())
                .filter(|item| !item.is_empty() && !item.contains('/'))
                .map(str::to_owned)
                .collect(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPreparation {
    /// Desktop (`WinTun` on Windows): `sing-box` creates and routes the interface directly.
    ManagedByCore,
    /// libbox creates the VPN through its own platform interface.
    ManagedByPlatformInterface,
    /// Mobile (`Android VpnService`): Host OS establishes VPN session and hands `tun_fd` to core.
    ProvidedFd(i32),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaTrustStatus {
    #[default]
    Missing,
    Untrusted,
    Trusted,
    Expired,
    ManualRequired,
}

/// Cross-platform OS network abstraction shared between Windows Desktop and future Android `VpnService`.
pub trait PlatformNetworkHooks: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn is_elevated(&self) -> bool;
    fn get_system_proxy(&self) -> Result<SystemProxyState>;
    fn set_system_proxy(&self, enabled: bool, server: &str, bypass: &[String]) -> Result<()>;
    fn restore_system_proxy(&self, previous: &SystemProxyState) -> Result<()> {
        let bypass: Vec<_> = previous
            .bypass
            .split(';')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        self.set_system_proxy(previous.enabled, &previous.server, &bypass)
    }
    fn check_tun_available(&self) -> Result<()> {
        Ok(())
    }
    fn prepare_tun(&self, descriptor: &TunDescriptor) -> Result<TunPreparation>;
    fn preflight_local_tun(&self, _state_dir: &Path) -> Result<()> {
        anyhow::bail!("Local IPv4 TUN routing is unsupported on this platform")
    }
    fn activate_local_tun(&self, _state_dir: &Path) -> Result<()> {
        anyhow::bail!("Local IPv4 TUN routing is unsupported on this platform")
    }
    fn cleanup_local_tun(&self, _state_dir: &Path) -> Result<()> {
        Ok(())
    }
    fn resolve_package_by_uid(&self, _uid: u32) -> Option<String> {
        None
    }
    fn protect_outbound_socket(&self, _raw_fd: i32) -> Result<()> {
        Ok(())
    }
    fn check_ca_trust(&self, _cert_der: &[u8], _sha256_fingerprint: &str) -> Result<CaTrustStatus> {
        Ok(CaTrustStatus::ManualRequired)
    }
    fn install_ca_trust(&self, _cert_der: &[u8]) -> Result<CaTrustStatus> {
        Ok(CaTrustStatus::ManualRequired)
    }
    fn uninstall_ca_trust(&self, _cert_der: &[u8], _sha256_fingerprint: &str) -> Result<bool> {
        Ok(false)
    }
    fn restrict_private_key_file(&self, path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }
    fn trust_store_location(&self) -> Option<&'static str> {
        None
    }
}

#[cfg(target_os = "linux")]
#[path = "platform/linux.rs"]
mod linux;

/// Reserved Android `VpnService` callback contract for Phase 3 JNI / UniFFI integration.
pub trait AndroidVpnBridge: Send + Sync {
    fn is_vpn_prepared(&self) -> bool;
    fn establish_vpn_fd(&self, _descriptor: &TunDescriptor) -> Result<i32> {
        anyhow::bail!("libbox establishes the VPN through its platform interface")
    }
    fn protect_fd(&self, fd: i32) -> Result<()>;
    fn resolve_package_by_uid(&self, uid: u32) -> Option<String>;
    fn is_ca_cert_installed(&self, _sha256_fingerprint: &str) -> bool {
        false
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AndroidVpnNotReady {
    #[error("Android VpnService bridge has not been registered yet")]
    BridgeMissing,
    #[error("Android VpnService has not been authorized")]
    NotAuthorized,
}

pub struct AndroidPlatformHooks {
    bridge: Option<Arc<dyn AndroidVpnBridge>>,
}

impl AndroidPlatformHooks {
    pub fn new(bridge: Option<Arc<dyn AndroidVpnBridge>>) -> Self {
        Self { bridge }
    }
}

impl PlatformNetworkHooks for AndroidPlatformHooks {
    fn platform_name(&self) -> &'static str {
        "android"
    }

    fn is_elevated(&self) -> bool {
        // Android uses user-consented VpnService instead of root elevation.
        self.bridge
            .as_ref()
            .is_some_and(|bridge| bridge.is_vpn_prepared())
    }

    fn get_system_proxy(&self) -> Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }

    fn set_system_proxy(&self, _enabled: bool, _server: &str, _bypass: &[String]) -> Result<()> {
        // On Android, HTTP proxy is attached via VpnService.Builder.setHttpProxy(ProxyInfo).
        Ok(())
    }

    fn check_tun_available(&self) -> Result<()> {
        let bridge = self
            .bridge
            .as_ref()
            .ok_or(AndroidVpnNotReady::BridgeMissing)?;
        anyhow::ensure!(bridge.is_vpn_prepared(), AndroidVpnNotReady::NotAuthorized);
        Ok(())
    }

    fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
        self.check_tun_available()?;
        Ok(TunPreparation::ManagedByPlatformInterface)
    }

    fn resolve_package_by_uid(&self, uid: u32) -> Option<String> {
        self.bridge.as_ref()?.resolve_package_by_uid(uid)
    }

    fn check_ca_trust(&self, _cert_der: &[u8], sha256_fingerprint: &str) -> Result<CaTrustStatus> {
        if !sha256_fingerprint.is_empty()
            && self
                .bridge
                .as_ref()
                .is_some_and(|bridge| bridge.is_ca_cert_installed(sha256_fingerprint))
        {
            return Ok(CaTrustStatus::Trusted);
        }
        Ok(CaTrustStatus::ManualRequired)
    }

    fn trust_store_location(&self) -> Option<&'static str> {
        Some("Android Settings > Security > User credentials (manual CA installation)")
    }

    fn protect_outbound_socket(&self, raw_fd: i32) -> Result<()> {
        if let Some(ref bridge) = self.bridge {
            bridge.protect_fd(raw_fd)?;
        }
        Ok(())
    }
}

#[cfg(any(windows, test))]
fn wininet_proxy_bypass(bypass: &[String]) -> String {
    let mut items = Vec::new();
    for entry in bypass
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
    {
        match entry {
            "127.0.0.0/8" => items.push("127.*".to_owned()),
            "10.0.0.0/8" => items.push("10.*".to_owned()),
            "192.168.0.0/16" => items.push("192.168.*".to_owned()),
            "172.16.0.0/12" => items.extend((16..=31).map(|part| format!("172.{part}.*"))),
            item if !item.contains('/') => items.push(item.to_owned()),
            _ => {}
        }
    }
    if !items
        .iter()
        .any(|item| item.eq_ignore_ascii_case("<local>"))
    {
        items.push("<local>".to_owned());
    }
    items.join(";")
}

#[cfg(windows)]
pub struct WindowsPlatformHooks;

#[cfg(windows)]
impl WindowsPlatformHooks {
    pub fn new() -> Self {
        Self
    }

    fn notify_wininet_refresh() {
        use windows_sys::Win32::Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        };
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null(),
                0,
            );
        }
    }
}

#[cfg(windows)]
impl PlatformNetworkHooks for WindowsPlatformHooks {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn is_elevated(&self) -> bool {
        use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn get_system_proxy(&self) -> Result<SystemProxyState> {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let settings =
            hkcu.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")?;
        let enable_dword: u32 = settings.get_value("ProxyEnable").unwrap_or(0);
        let server: String = settings.get_value("ProxyServer").unwrap_or_default();
        let bypass: String = settings.get_value("ProxyOverride").unwrap_or_default();

        Ok(SystemProxyState {
            enabled: enable_dword != 0,
            server,
            bypass,
        })
    }

    fn set_system_proxy(&self, enabled: bool, server: &str, bypass: &[String]) -> Result<()> {
        self.restore_system_proxy(&SystemProxyState {
            enabled,
            server: server.to_owned(),
            bypass: wininet_proxy_bypass(bypass),
        })
    }

    fn restore_system_proxy(&self, previous: &SystemProxyState) -> Result<()> {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let settings = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_SET_VALUE,
        )?;

        // Point WinInet at the endpoint before enabling it.
        if !previous.enabled {
            settings.set_value("ProxyEnable", &0u32)?;
        }
        settings.set_value("ProxyServer", &previous.server)?;
        settings.set_value("ProxyOverride", &previous.bypass)?;
        if previous.enabled {
            settings.set_value("ProxyEnable", &1u32)?;
        }
        Self::notify_wininet_refresh();
        Ok(())
    }

    fn check_tun_available(&self) -> Result<()> {
        if !self.is_elevated() {
            anyhow::bail!(
                "开启增强模式 (WinTun) 需要管理员权限，请以管理员身份运行客户端后再开启 TUN。"
            );
        }
        Ok(())
    }

    fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
        self.check_tun_available()?;
        Ok(TunPreparation::ManagedByCore)
    }

    fn check_ca_trust(&self, cert_der: &[u8], _sha256_fingerprint: &str) -> Result<CaTrustStatus> {
        windows_ca::check(cert_der)
    }

    fn install_ca_trust(&self, cert_der: &[u8]) -> Result<CaTrustStatus> {
        windows_ca::install(cert_der)
    }

    fn uninstall_ca_trust(&self, cert_der: &[u8], _sha256_fingerprint: &str) -> Result<bool> {
        windows_ca::uninstall(cert_der)
    }

    fn restrict_private_key_file(&self, path: &Path) -> Result<()> {
        windows_ca::restrict_file(path)
    }

    fn trust_store_location(&self) -> Option<&'static str> {
        Some("CurrentUser\\Root")
    }
}

#[cfg(windows)]
mod windows_ca {
    use super::*;
    use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, ptr, slice};
    use windows_sys::{
        core::w,
        Win32::{
            Foundation::{CloseHandle, LocalFree, CRYPT_E_NOT_FOUND, ERROR_CANCELLED, HANDLE},
            Security::{
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                },
                Cryptography::*,
                GetTokenInformation, SetFileSecurityW, TokenUser, DACL_SECURITY_INFORMATION,
                PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

    struct Store(HCERTSTORE);

    impl Store {
        fn open() -> io::Result<Self> {
            let handle = unsafe { CertOpenSystemStoreW(0, w!("ROOT")) };
            if handle.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(handle))
            }
        }

        fn open_user_registry() -> io::Result<Self> {
            // The logical Root store also sees machine and policy roots.
            let handle = unsafe {
                CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_REGISTRY_W,
                    0,
                    0,
                    CERT_SYSTEM_STORE_CURRENT_USER,
                    w!("ROOT").cast(),
                )
            };
            if handle.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(handle))
            }
        }

        fn find_der(&self, der: &[u8]) -> io::Result<Option<*mut CERT_CONTEXT>> {
            let mut context = ptr::null_mut();
            loop {
                // Enumeration releases the preceding context on both success and exhaustion.
                context = unsafe { CertEnumCertificatesInStore(self.0, context) };
                if context.is_null() {
                    let error = io::Error::last_os_error();
                    return if error.raw_os_error() == Some(CRYPT_E_NOT_FOUND as i32) {
                        Ok(None)
                    } else {
                        Err(error)
                    };
                }
                let bytes = unsafe {
                    if (*context).pbCertEncoded.is_null() {
                        continue;
                    }
                    slice::from_raw_parts(
                        (*context).pbCertEncoded,
                        (*context).cbCertEncoded as usize,
                    )
                };
                if bytes == der {
                    return Ok(Some(context));
                }
            }
        }

        fn delete_der(&self, der: &[u8]) -> io::Result<bool> {
            let Some(context) = self.find_der(der)? else {
                return Ok(false);
            };
            // This call consumes the context even on failure.
            if unsafe { CertDeleteCertificateFromStore(context) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(true)
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            unsafe {
                CertCloseStore(self.0, 0);
            }
        }
    }

    fn valid_der(der: &[u8]) -> Result<bool> {
        let context = unsafe {
            CertCreateCertificateContext(ENCODING, der.as_ptr(), u32::try_from(der.len())?)
        };
        if context.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let valid = unsafe { CertVerifyTimeValidity(ptr::null(), (*context).pCertInfo) == 0 };
        unsafe {
            CertFreeCertificateContext(context);
        }
        Ok(valid)
    }

    pub(super) fn check(der: &[u8]) -> Result<CaTrustStatus> {
        if der.is_empty() {
            return Ok(CaTrustStatus::Missing);
        }
        if !valid_der(der)? {
            return Ok(CaTrustStatus::Expired);
        }
        let store = Store::open()?;
        if let Some(context) = store.find_der(der)? {
            unsafe {
                CertFreeCertificateContext(context);
            }
            Ok(CaTrustStatus::Trusted)
        } else {
            Ok(CaTrustStatus::Untrusted)
        }
    }

    pub(super) fn install(der: &[u8]) -> Result<CaTrustStatus> {
        if der.is_empty() {
            return Ok(CaTrustStatus::Missing);
        }
        if !valid_der(der)? {
            return Ok(CaTrustStatus::Expired);
        }
        let store = Store::open()?;
        let added = unsafe {
            CertAddEncodedCertificateToStore(
                store.0,
                ENCODING,
                der.as_ptr(),
                u32::try_from(der.len())?,
                CERT_STORE_ADD_REPLACE_EXISTING,
                ptr::null_mut(),
            )
        };
        if added == 0 {
            return Err(install_error(io::Error::last_os_error()));
        }
        Ok(CaTrustStatus::Trusted)
    }

    fn install_error(error: io::Error) -> anyhow::Error {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            anyhow::anyhow!("CANCELLED: 已取消系统证书安装")
        } else {
            error.into()
        }
    }

    pub(super) fn uninstall(der: &[u8]) -> Result<bool> {
        if der.is_empty() {
            return Ok(false);
        }
        Store::open_user_registry()
            .and_then(|store| store.delete_der(der))
            .map_err(uninstall_error)
    }

    fn uninstall_error(error: io::Error) -> anyhow::Error {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            anyhow::anyhow!("CANCELLED: 已取消系统证书卸载")
        } else {
            error.into()
        }
    }

    struct LocalAllocation(*mut c_void);

    impl Drop for LocalAllocation {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    struct OwnedToken(HANDLE);

    impl Drop for OwnedToken {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub(super) fn restrict_file(path: &Path) -> Result<()> {
        let ok = |result| {
            if result == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        let mut token = ptr::null_mut();
        ok(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        let token = OwnedToken(token);
        let mut size = 0;
        unsafe {
            GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut size);
        }
        anyhow::ensure!(
            size as usize >= std::mem::size_of::<TOKEN_USER>(),
            "Cannot read the current user SID"
        );
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        ok(unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        })?;
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let mut sid_string = ptr::null_mut();
        ok(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_string) })?;
        let _sid = LocalAllocation(sid_string.cast());
        let len = (0..)
            .take_while(|offset| unsafe { *sid_string.add(*offset) } != 0)
            .count();
        let sid = String::from_utf16(unsafe { slice::from_raw_parts(sid_string, len) })?;
        let descriptor: Vec<_> = format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut security = ptr::null_mut();
        ok(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor.as_ptr(),
                1,
                &mut security,
                ptr::null_mut(),
            )
        })?;
        let security = LocalAllocation(security);
        let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        ok(unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                security.0,
            )
        })?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn deleting_from_a_memory_store_consumes_the_certificate_context() {
            let data = tempfile::tempdir().unwrap();
            let ca = surge_mitm::CaManager::new(data.path().to_owned());
            ca.generate(false).unwrap();
            let der = ca.cert_der().unwrap();
            let handle = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) };
            assert!(!handle.is_null(), "{}", io::Error::last_os_error());
            let store = Store(handle);
            assert_ne!(
                unsafe {
                    CertAddEncodedCertificateToStore(
                        store.0,
                        ENCODING,
                        der.as_ref().as_ptr(),
                        der.len().try_into().unwrap(),
                        CERT_STORE_ADD_NEW,
                        ptr::null_mut(),
                    )
                },
                0
            );
            assert!(store.delete_der(der.as_ref()).unwrap());
            assert!(!store.delete_der(der.as_ref()).unwrap());
            let handle = store.0;
            std::mem::forget(store);
            assert_ne!(
                unsafe { CertCloseStore(handle, CERT_CLOSE_STORE_CHECK_FLAG) },
                0
            );
        }

        #[test]
        fn distinguishes_cancelled_installation_from_other_windows_errors() {
            let cancelled = install_error(io::Error::from_raw_os_error(ERROR_CANCELLED as i32));
            assert!(cancelled.to_string().starts_with("CANCELLED:"));
            let error = install_error(io::Error::from_raw_os_error(5));
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(5)
            );
        }

        #[test]
        fn distinguishes_cancelled_uninstall_from_other_windows_errors() {
            let cancelled = uninstall_error(io::Error::from_raw_os_error(ERROR_CANCELLED as i32));
            assert_eq!(cancelled.to_string(), "CANCELLED: 已取消系统证书卸载");
            let error = uninstall_error(io::Error::from_raw_os_error(5));
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(5)
            );
        }
    }
}

pub fn default_platform_hooks() -> Arc<dyn PlatformNetworkHooks> {
    #[cfg(windows)]
    {
        Arc::new(WindowsPlatformHooks::new())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxPlatformHooks::new())
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        Arc::new(AndroidPlatformHooks::new(None))
    }
}

#[cfg(test)]
mod proxy_bypass_tests {
    use super::*;

    #[test]
    fn expands_private_cidrs_for_wininet() {
        let bypass: Vec<_> = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "172.16.0.0/12",
            "*.corp.example",
            "2001:db8::/32",
        ]
        .map(str::to_owned)
        .into();
        let output = wininet_proxy_bypass(&bypass);
        let items: Vec<_> = output.split(';').collect();
        assert_eq!(&items[..4], ["127.*", "10.*", "192.168.*", "172.16.*"]);
        assert_eq!(items[18..], ["172.31.*", "*.corp.example", "<local>"]);
        assert_eq!(wininet_proxy_bypass(&["<LOCAL>".into()]), "<LOCAL>");
    }
}
