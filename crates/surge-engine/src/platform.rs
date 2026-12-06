use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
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
    fn prepare_tun(&self, descriptor: &TunDescriptor) -> Result<TunPreparation>;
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
            if !override_items
                .iter()
                .any(|x| x.eq_ignore_ascii_case("<local>"))
            {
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
    #[cfg(not(windows))]
    {
        Arc::new(AndroidPlatformHooks::new(None))
    }
}
