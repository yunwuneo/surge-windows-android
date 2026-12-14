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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickJsLimits {
    pub default_timeout_secs: u64,
    pub max_timeout_secs: u64,
    pub memory_limit_bytes: usize,
    pub max_stack_bytes: usize,
    pub max_concurrency: usize,
    pub max_http_calls: usize,
    pub blocked_ips: Vec<IpAddr>,
    pub blocked_ports: Vec<u16>,
}

impl Default for QuickJsLimits {
    fn default() -> Self {
        Self {
            default_timeout_secs: 5,
            max_timeout_secs: 30,
            memory_limit_bytes: 32 * 1024 * 1024,
            max_stack_bytes: 1024 * 1024,
            max_concurrency: 8,
            max_http_calls: 8,
            blocked_ips: Vec::new(),
            blocked_ports: Vec::new(),
        }
    }
}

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
            let cloud_metadata =
                ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200);
            !(cloud_metadata
                || ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip == Ipv4Addr::BROADCAST
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Global unicast only. Exclude documentation (2001:db8::/32, 3fff::/20)
            // and IPv4/IETF transition & special ranges.
            a & 0xe000 == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
                && !(a == 0x3fff && b <= 0x0fff)
        }
    }
}

pub fn is_public_http_ip_excluding(ip: IpAddr, extra_blocked_ips: &[IpAddr]) -> bool {
    let canonical = ip.to_canonical();
    is_public_http_ip(canonical)
        && !extra_blocked_ips
            .iter()
            .any(|blocked| blocked.to_canonical() == canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_public_metadata_6to4_and_extra_blocked_ips() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.88.99.1",
            "64:ff9b::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_http_ip(ip), "{blocked} must be blocked");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_http_ip(ip), "{allowed} must be allowed");
        }
        let host_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!is_public_http_ip_excluding(host_ip, &[host_ip]));
        let mapped: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
        assert!(!is_public_http_ip_excluding(mapped, &[host_ip]));
    }
}
