use crate::{FfiRuntimeEvent, PlatformCallbackError};
use parking_lot::RwLock;
use std::sync::Arc;
use surge_engine::{AndroidVpnBridge, ExternalKernelBridge};

#[uniffi::export(with_foreign)]
pub trait AndroidVpnCallback: Send + Sync {
    fn is_vpn_prepared(&self) -> bool;
    fn protect_fd(&self, fd: i32) -> Result<(), PlatformCallbackError>;
    fn resolve_package_by_uid(&self, uid: u32) -> Option<String>;
    fn is_ca_cert_installed(&self, sha256_fingerprint: String) -> bool;
}

#[uniffi::export(with_foreign)]
pub trait LibboxBridgeCallback: Send + Sync {
    fn is_available(&self) -> bool;
    fn kernel_version(&self) -> Option<String>;
    fn check_config(&self, config_json: String) -> Result<(), PlatformCallbackError>;
    fn start_box(&self, config_json: String) -> Result<(), PlatformCallbackError>;
    fn stop_box(&self) -> Result<(), PlatformCallbackError>;
    fn is_running(&self) -> bool;
    fn last_exit_error(&self) -> Option<String>;
    fn reset_network(&self) -> Result<(), PlatformCallbackError>;
    fn pause(&self) -> Result<(), PlatformCallbackError>;
    fn wake(&self) -> Result<(), PlatformCallbackError>;
}

#[uniffi::export(with_foreign)]
pub trait RuntimeEventCallback: Send + Sync {
    fn on_event(&self, event: FfiRuntimeEvent);
}

pub(crate) struct CallbackSlot<T: ?Sized>(RwLock<Option<Arc<T>>>);

impl<T: ?Sized> Default for CallbackSlot<T> {
    fn default() -> Self {
        Self(RwLock::new(None))
    }
}

impl<T: ?Sized> CallbackSlot<T> {
    pub(crate) fn replace(&self, callback: Option<Arc<T>>) -> Option<Arc<T>> {
        std::mem::replace(&mut *self.0.write(), callback)
    }

    pub(crate) fn get(&self) -> Option<Arc<T>> {
        self.0.read().clone()
    }
}

// SurgeRuntime calls these sync hooks from spawn_blocking for VPN preparation,
// UID resolution, and CA trust checks. Socket protection is also a blocking hook.
impl AndroidVpnBridge for CallbackSlot<dyn AndroidVpnCallback> {
    fn is_vpn_prepared(&self) -> bool {
        self.get()
            .is_some_and(|callback| callback.is_vpn_prepared())
    }

    fn protect_fd(&self, fd: i32) -> anyhow::Result<()> {
        let callback = self
            .get()
            .ok_or_else(|| PlatformCallbackError::VpnNotPrepared {
                message: "Android VPN bridge is detached".into(),
            })?;
        Ok(callback.protect_fd(fd)?)
    }

    fn resolve_package_by_uid(&self, uid: u32) -> Option<String> {
        self.get()?.resolve_package_by_uid(uid)
    }

    fn is_ca_cert_installed(&self, sha256_fingerprint: &str) -> bool {
        self.get()
            .is_some_and(|callback| callback.is_ca_cert_installed(sha256_fingerprint.into()))
    }
}

impl CallbackSlot<dyn LibboxBridgeCallback> {
    fn libbox(&self) -> Result<Arc<dyn LibboxBridgeCallback>, PlatformCallbackError> {
        self.get()
            .ok_or_else(|| PlatformCallbackError::BoxServiceError {
                message: "Android libbox bridge is detached".into(),
            })
    }
}

// ExternalKernelDriver invokes every bridge method from spawn_blocking, including Drop cleanup.
impl ExternalKernelBridge for CallbackSlot<dyn LibboxBridgeCallback> {
    fn is_available(&self) -> bool {
        self.get().is_some_and(|callback| callback.is_available())
    }

    fn kernel_version(&self) -> Option<String> {
        self.get()?.kernel_version()
    }

    fn check_config(&self, config_json: &str) -> anyhow::Result<()> {
        Ok(self.libbox()?.check_config(config_json.into())?)
    }

    fn start_box(&self, config_json: &str) -> anyhow::Result<()> {
        Ok(self.libbox()?.start_box(config_json.into())?)
    }

    fn stop_box(&self) -> anyhow::Result<()> {
        if let Some(callback) = self.get() {
            callback.stop_box()?;
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.get().is_some_and(|callback| callback.is_running())
    }

    fn last_exit_error(&self) -> Option<String> {
        self.get()?.last_exit_error()
    }

    fn reset_network(&self) -> anyhow::Result<()> {
        Ok(self.libbox()?.reset_network()?)
    }

    fn pause(&self) -> anyhow::Result<()> {
        Ok(self.libbox()?.pause()?)
    }

    fn wake(&self) -> anyhow::Result<()> {
        Ok(self.libbox()?.wake()?)
    }

    fn redact_error(&self, error: anyhow::Error, message: String) -> anyhow::Error {
        let Some(callback_error) = error.downcast_ref::<PlatformCallbackError>() else {
            return anyhow::Error::msg(message);
        };
        let sanitized = match callback_error {
            PlatformCallbackError::VpnNotPrepared { .. } => {
                PlatformCallbackError::VpnNotPrepared { message }
            }
            PlatformCallbackError::ConfigInvalid { .. } => {
                PlatformCallbackError::ConfigInvalid { message }
            }
            PlatformCallbackError::BoxServiceError { .. } => {
                PlatformCallbackError::BoxServiceError { message }
            }
            PlatformCallbackError::Failed { .. } => PlatformCallbackError::Failed { message },
        };
        anyhow::Error::new(sanitized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_error_preserves_platform_callback_variant_without_original_cause() {
        let slot: CallbackSlot<dyn LibboxBridgeCallback> = CallbackSlot::default();
        let original = anyhow::Error::new(PlatformCallbackError::BoxServiceError {
            message: "secret-uuid-value".into(),
        });
        let redacted = slot.redact_error(original, "<redacted>".into());
        assert!(matches!(
            redacted.downcast_ref::<PlatformCallbackError>(),
            Some(PlatformCallbackError::BoxServiceError { message }) if message == "<redacted>"
        ));
        assert!(!format!("{redacted:#}").contains("secret-uuid-value"));

        let config = anyhow::Error::new(PlatformCallbackError::ConfigInvalid {
            message: "secret-key".into(),
        });
        let redacted_config = slot.redact_error(config, "<redacted>".into());
        assert!(matches!(
            redacted_config.downcast_ref::<PlatformCallbackError>(),
            Some(PlatformCallbackError::ConfigInvalid { message }) if message == "<redacted>"
        ));
        assert!(!format!("{redacted_config:#}").contains("secret-key"));
    }
}
