#![cfg(target_os = "linux")]

use crate::ipc::{Ipv6BypassPeer, Ipv6CheckReport, Ipv6Coverage, TakeoverStatus};
use crate::netd::routing::run_ip_raw;
use crate::netd::sysctl::validate_lan_interface_name;
use chrono::Utc;
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Deserialize)]
struct Route6Entry {
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    dev: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Addr6LinkEntry {
    #[serde(default)]
    addr_info: Vec<Addr6Info>,
}

#[derive(Debug, Deserialize)]
struct Addr6Info {
    family: String,
    local: String,
    #[serde(default)]
    prefixlen: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct NeighEntry {
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

pub fn is_global_or_ula_ipv6(addr: Ipv6Addr) -> bool {
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
        return false;
    }
    let seg0 = addr.segments()[0];
    // Exclude link-local fe80::/10
    if (seg0 & 0xffc0) == 0xfe80 {
        return false;
    }
    // Global unicast (2000::/3) or Unique Local Address (fc00::/7) or any non-link-local routable IPv6
    true
}

fn is_active_neigh_state(states: &[String]) -> bool {
    if states.is_empty() {
        return true;
    }
    !states
        .iter()
        .all(|s| matches!(s.as_str(), "FAILED" | "INCOMPLETE" | "NONE"))
}

/// Non-intrusive IPv6 bypass check (zero packet capture, zero extra tools):
/// 1. `ip -6 -j route show`: check LAN IPv6 default route or non-link-local prefix.
/// 2. `ip -6 -j addr show dev <lan>`: check SLAAC/DHCPv6 global or ULA addresses on gateway LAN.
/// 3. MAC-correlated NDP: correlate `ip -4 -j neigh show dev <lan>` managed IPv4 MACs with
///    `ip -6 -j neigh show dev <lan>` global/ULA addresses.
pub fn check_ipv6_coverage(
    gateway_enabled: bool,
    lan_iface: &str,
    managed_clients: &[Ipv4Net],
    confirmed_ipv4_only: bool,
) -> Ipv6CheckReport {
    let checked_at = Some(Utc::now().to_rfc3339());
    if lan_iface.trim().is_empty() || validate_lan_interface_name(lan_iface).is_err() {
        return Ipv6CheckReport {
            coverage: if confirmed_ipv4_only {
                Ipv6Coverage::Ipv4OnlyConfirmed
            } else {
                Ipv6Coverage::Unverified
            },
            takeover_status: if !gateway_enabled {
                TakeoverStatus::Disabled
            } else if confirmed_ipv4_only {
                TakeoverStatus::Ipv4OnlyProtected
            } else {
                TakeoverStatus::PartialTakeover
            },
            has_lan_default_route: false,
            lan_global_addresses: Vec::new(),
            bypass_peers: Vec::new(),
            confirmed_ipv4_only,
            checked_at,
        };
    }

    let has_lan_default_route = detect_lan_ipv6_route(lan_iface);
    let lan_global_addresses = detect_lan_global_ipv6_addrs(lan_iface);
    let bypass_peers = detect_mac_correlated_bypass_peers(lan_iface, managed_clients);

    let (coverage, takeover_status) = classify_coverage(
        gateway_enabled,
        has_lan_default_route,
        !lan_global_addresses.is_empty(),
        !bypass_peers.is_empty(),
        confirmed_ipv4_only,
    );

    Ipv6CheckReport {
        coverage,
        takeover_status,
        has_lan_default_route,
        lan_global_addresses,
        bypass_peers,
        confirmed_ipv4_only,
        checked_at,
    }
}

pub fn classify_coverage(
    gateway_enabled: bool,
    has_lan_default_route: bool,
    has_lan_global_addrs: bool,
    has_bypass_peers: bool,
    confirmed_ipv4_only: bool,
) -> (Ipv6Coverage, TakeoverStatus) {
    let bypass = has_lan_default_route || has_lan_global_addrs || has_bypass_peers;
    let coverage = if bypass {
        Ipv6Coverage::BypassDetected
    } else if confirmed_ipv4_only {
        Ipv6Coverage::Ipv4OnlyConfirmed
    } else {
        Ipv6Coverage::Unverified
    };

    let takeover_status = if !gateway_enabled {
        TakeoverStatus::Disabled
    } else {
        match coverage {
            Ipv6Coverage::BypassDetected | Ipv6Coverage::Unverified => {
                TakeoverStatus::PartialTakeover
            }
            Ipv6Coverage::Ipv4OnlyConfirmed => TakeoverStatus::Ipv4OnlyProtected,
        }
    };
    (coverage, takeover_status)
}

fn detect_lan_ipv6_route(lan_iface: &str) -> bool {
    let Ok(output) = run_ip_raw(&["-6", "-j", "route", "show"]) else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(routes) = serde_json::from_slice::<Vec<Route6Entry>>(&output.stdout) else {
        return false;
    };
    routes.iter().any(|r| {
        if r.dev.as_deref() != Some(lan_iface) {
            return false;
        }
        let Some(dst) = r.dst.as_deref() else {
            return false;
        };
        if dst == "default" {
            return true;
        }
        let ip_part = dst.split('/').next().unwrap_or(dst);
        ip_part
            .parse::<Ipv6Addr>()
            .ok()
            .is_some_and(is_global_or_ula_ipv6)
    })
}

fn detect_lan_global_ipv6_addrs(lan_iface: &str) -> Vec<String> {
    let Ok(output) = run_ip_raw(&["-6", "-j", "addr", "show", "dev", lan_iface]) else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(links) = serde_json::from_slice::<Vec<Addr6LinkEntry>>(&output.stdout) else {
        return Vec::new();
    };
    let mut addrs = Vec::new();
    for link in links {
        for info in link.addr_info {
            if info.family != "inet6" {
                continue;
            }
            if let Ok(v6) = info.local.parse::<Ipv6Addr>() {
                if is_global_or_ula_ipv6(v6) {
                    let formatted = match info.prefixlen {
                        Some(p) => format!("{v6}/{p}"),
                        None => v6.to_string(),
                    };
                    addrs.push(formatted);
                }
            }
        }
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

fn detect_mac_correlated_bypass_peers(
    lan_iface: &str,
    managed_clients: &[Ipv4Net],
) -> Vec<Ipv6BypassPeer> {
    if managed_clients.is_empty() {
        return Vec::new();
    }
    let Ok(v4_out) = run_ip_raw(&["-4", "-j", "neigh", "show", "dev", lan_iface]) else {
        return Vec::new();
    };
    let Ok(v6_out) = run_ip_raw(&["-6", "-j", "neigh", "show", "dev", lan_iface]) else {
        return Vec::new();
    };
    if !v4_out.status.success() || !v6_out.status.success() {
        return Vec::new();
    }
    let v4_neigh: Vec<NeighEntry> = serde_json::from_slice(&v4_out.stdout).unwrap_or_default();
    let v6_neigh: Vec<NeighEntry> = serde_json::from_slice(&v6_out.stdout).unwrap_or_default();

    let mut mac_to_v6: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in v6_neigh {
        if !is_active_neigh_state(&entry.state) {
            continue;
        }
        let (Some(dst), Some(lladdr)) = (entry.dst, entry.lladdr) else {
            continue;
        };
        if let Ok(v6) = dst.parse::<Ipv6Addr>() {
            if is_global_or_ula_ipv6(v6) {
                mac_to_v6
                    .entry(lladdr.to_ascii_lowercase())
                    .or_default()
                    .insert(v6.to_string());
            }
        }
    }

    let mut peers = Vec::new();
    let mut seen_v4 = BTreeSet::new();
    for entry in v4_neigh {
        if !is_active_neigh_state(&entry.state) {
            continue;
        }
        let (Some(dst), Some(lladdr)) = (entry.dst, entry.lladdr) else {
            continue;
        };
        let Ok(v4) = dst.parse::<Ipv4Addr>() else {
            continue;
        };
        if !managed_clients.iter().any(|net| net.contains(&v4)) {
            continue;
        }
        let mac = lladdr.to_ascii_lowercase();
        if let Some(v6s) = mac_to_v6.get(&mac) {
            if !v6s.is_empty() && seen_v4.insert(v4) {
                peers.push(Ipv6BypassPeer {
                    ipv4: v4.to_string(),
                    mac,
                    ipv6_addresses: v6s.iter().cloned().collect(),
                });
            }
        }
    }
    peers.sort_by(|a, b| a.ipv4.cmp(&b.ipv4));
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv6_coverage_and_never_claims_dual_stack_protected() {
        // Bypass overrides manual confirmation.
        assert_eq!(
            classify_coverage(true, true, false, false, true),
            (
                Ipv6Coverage::BypassDetected,
                TakeoverStatus::PartialTakeover
            )
        );
        assert_eq!(
            classify_coverage(true, false, false, true, true),
            (
                Ipv6Coverage::BypassDetected,
                TakeoverStatus::PartialTakeover
            )
        );
        // No IPv6 detected, not confirmed -> unverified + partial_takeover.
        assert_eq!(
            classify_coverage(true, false, false, false, false),
            (Ipv6Coverage::Unverified, TakeoverStatus::PartialTakeover)
        );
        // No IPv6 detected, explicitly confirmed -> ipv4_only_confirmed + ipv4_only_protected.
        assert_eq!(
            classify_coverage(true, false, false, false, true),
            (
                Ipv6Coverage::Ipv4OnlyConfirmed,
                TakeoverStatus::Ipv4OnlyProtected
            )
        );
        // Disabled gateway -> disabled takeover status.
        assert_eq!(
            classify_coverage(false, false, false, false, false),
            (Ipv6Coverage::Unverified, TakeoverStatus::Disabled)
        );
    }

    #[test]
    fn filters_link_local_and_accepts_global_and_ula() {
        assert!(!is_global_or_ula_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_or_ula_ipv6("::1".parse().unwrap()));
        assert!(!is_global_or_ula_ipv6("ff02::1".parse().unwrap()));
        assert!(is_global_or_ula_ipv6("2001:db8:1::3".parse().unwrap()));
        assert!(is_global_or_ula_ipv6("fd00:1234::5".parse().unwrap()));
    }
}
