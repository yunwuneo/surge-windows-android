use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyState {
    pub enabled: bool,
    pub server: String,
    pub bypass: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunDescriptor {
    pub interface_name: String,
    pub ipv4_cidr: String,
    pub mtu: u16,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

impl Default for TunDescriptor {
    fn default() -> Self {
        Self {
            interface_name: "SurgeTun".to_string(),
            ipv4_cidr: "172.19.0.1/30".to_string(),
            mtu: 9000,
            included_routes: vec!["0.0.0.0/0".to_string()],
            excluded_routes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPreparation {
    /// Desktop (`WinTun` on Windows): `sing-box` creates and routes the interface directly.
    ManagedByCore,
    /// Mobile (`Android VpnService`): Host OS establishes VPN session and hands `tun_fd` to core.
    ProvidedFd(i32),
}

/// Cross-platform OS network abstraction shared between Windows Desktop and future Android `VpnService`.
pub trait PlatformNetworkHooks: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn is_elevated(&self) -> bool;
    fn get_system_proxy(&self) -> Result<SystemProxyState>;
    fn set_system_proxy(&self, enabled: bool, server: &str, bypass: &[String]) -> Result<()>;
    fn prepare_tun(&self, descriptor: &TunDescriptor) -> Result<TunPreparation>;
    fn protect_outbound_socket(&self, _raw_fd: i32) -> Result<()> {
        Ok(())
    }
}

/// Reserved Android `VpnService` callback contract for Phase 3 JNI / UniFFI integration.
pub trait AndroidVpnBridge: Send + Sync {
    fn establish_vpn_fd(&self, descriptor: &TunDescriptor) -> Result<i32>;
    fn protect_fd(&self, fd: i32) -> Result<()>;
    fn resolve_package_by_uid(&self, uid: u32) -> Option<String>;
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
        self.bridge.is_some()
    }

    fn get_system_proxy(&self) -> Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }

    fn set_system_proxy(&self, _enabled: bool, _server: &str, _bypass: &[String]) -> Result<()> {
        // On Android, HTTP proxy is attached via VpnService.Builder.setHttpProxy(ProxyInfo).
        Ok(())
    }

    fn prepare_tun(&self, descriptor: &TunDescriptor) -> Result<TunPreparation> {
        let Some(ref bridge) = self.bridge else {
            anyhow::bail!("Android VpnService bridge has not been registered yet");
        };
        let fd = bridge.establish_vpn_fd(descriptor)?;
        Ok(TunPreparation::ProvidedFd(fd))
    }

    fn protect_outbound_socket(&self, raw_fd: i32) -> Result<()> {
        if let Some(ref bridge) = self.bridge {
            bridge.protect_fd(raw_fd)?;
        }
        Ok(())
    }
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
        let settings = hkcu
            .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")?;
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
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let settings = hkcu.open_subkey_with_flags(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            KEY_SET_VALUE,
        )?;

        let enable_val: u32 = if enabled { 1 } else { 0 };
        settings.set_value("ProxyEnable", &enable_val)?;

        if enabled {
            settings.set_value("ProxyServer", &server)?;
            let mut override_items: Vec<String> = bypass
                .iter()
                .filter(|item| !item.contains('/'))
                .cloned()
                .collect();
            if !override_items.iter().any(|x| x.eq_ignore_ascii_case("<local>")) {
                override_items.push("<local>".to_string());
            }
            let joined = override_items.join(";");
            settings.set_value("ProxyOverride", &joined)?;
        }

        Self::notify_wininet_refresh();
        Ok(())
    }

    fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
        if !self.is_elevated() {
            anyhow::bail!(
                "开启增强模式 (WinTun) 需要管理员权限，请以管理员身份运行客户端后再开启 TUN。"
            );
        }
        Ok(TunPreparation::ManagedByCore)
    }
}

pub fn default_platform_hooks() -> Arc<dyn PlatformNetworkHooks> {
    #[cfg(windows)]
    {
        Arc::new(WindowsPlatformHooks::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(AndroidPlatformHooks::new(None))
    }
}
