use crate::store::ScriptNotificationRecord;
use chrono::{DateTime, Utc};
use std::net::{IpAddr, Ipv4Addr};

#[cfg(not(feature = "quickjs"))]
mod disabled;
#[cfg(feature = "quickjs")]
mod http_client;
#[cfg(feature = "quickjs")]
mod quickjs;

#[cfg(not(feature = "quickjs"))]
pub use disabled::QuickJsExecutor;
#[cfg(feature = "quickjs")]
pub use quickjs::QuickJsExecutor;

pub trait ScriptNotificationSink: Send + Sync + 'static {
    fn on_script_notification(
        &self,
        script_name: &str,
        notification: &ScriptNotificationRecord,
        timestamp: DateTime<Utc>,
    );

    fn on_script_logs_updated(&self, _revision: u64, _error_count: usize) {}
}

#[derive(Debug, thiserror::Error)]
#[error("Script execution did not complete successfully")]
pub(crate) struct ScriptRunFailure {
    pub log_id: String,
    pub timed_out: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("QuickJS feature is disabled")]
pub(crate) struct QuickJsDisabled;

pub fn is_public_http_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip == Ipv4Addr::BROADCAST
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Global unicast only. Exclude documentation and IPv4 transition ranges.
            a & 0xe000 == 0x2000 && a != 0x2002 && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        }
    }
}
