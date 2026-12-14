#![cfg(target_os = "linux")]

use crate::ipc::Port53CheckReport;
use crate::netd::routing::find_main_default_gateway;
use anyhow::{bail, ensure, Context, Result};
use rand::{rngs::OsRng, TryRngCore};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

const DEFAULT_DNS_PROBE_TIMEOUT: Duration = Duration::from_millis(1_000);
pub const DEFAULT_DNS_PROBE_DOMAIN: &str = surge_engine::DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN;

pub fn effective_watchdog_probe_domain(configured: Option<&str>) -> String {
    configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_DNS_PROBE_DOMAIN)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketListener {
    proto: &'static str,
    ip: IpAddr,
    port: u16,
}

fn parse_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

fn parse_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

fn parse_proc_net_lines(
    content: &str,
    proto: &'static str,
    is_tcp: bool,
    is_v6: bool,
) -> Vec<SocketListener> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let state = cols[3];
        // TCP_LISTEN == "0A"; bound UDP listeners appear as "07" (TCP_CLOSE) or "01" (connected).
        let is_listening = if is_tcp { state == "0A" } else { state == "07" };
        if !is_listening {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let ip = if is_v6 {
            parse_proc_ipv6(ip_hex).map(IpAddr::V6)
        } else {
            parse_proc_ipv4(ip_hex).map(IpAddr::V4)
        };
        if let Some(ip) = ip {
            out.push(SocketListener { proto, ip, port });
        }
    }
    out
}

fn read_all_local_listeners() -> Vec<SocketListener> {
    let mut out = Vec::new();
    for (path, proto, is_tcp, is_v6) in [
        ("/proc/net/tcp", "tcp", true, false),
        ("/proc/net/udp", "udp", false, false),
        ("/proc/net/tcp6", "tcp6", true, true),
        ("/proc/net/udp6", "udp6", false, true),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            out.extend(parse_proc_net_lines(&content, proto, is_tcp, is_v6));
        }
    }
    out
}

fn is_port53_conflict_ip(ip: IpAddr, gateway_ip: Option<Ipv4Addr>) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                false
            } else if v4.is_unspecified() {
                true
            } else {
                gateway_ip == Some(v4)
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                !v4.is_loopback() && (v4.is_unspecified() || gateway_ip == Some(v4))
            } else {
                false
            }
        }
    }
}

fn is_internal_port_conflict_ip(ip: IpAddr, gateway_ip: Option<Ipv4Addr>) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || gateway_ip == Some(v4),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_unspecified() || gateway_ip == Some(v4))
        }
    }
}

/// Inspect `/proc/net/{tcp,udp,tcp6,udp6}` for port 53 conflicts and internal DNS port availability.
/// - `127.0.0.53:53` / `127.0.0.1:53` (`systemd-resolved`) is ALLOWED (`loopback_resolver_detected = true`, `conflict = false`).
/// - `0.0.0.0:53` or `<gateway_ip>:53` is a CONFLICT (`conflict = true`).
/// - `<gateway_ip>:<internal_port>` is checked (ignoring `owned_singbox_dns` if already bound by our own running `sing-box`).
pub fn check_port53_and_internal(
    gateway_ip: Option<Ipv4Addr>,
    dns_internal_port: u16,
    owned_singbox_dns: Option<(Ipv4Addr, u16)>,
) -> Port53CheckReport {
    let listeners = read_all_local_listeners();
    evaluate_listeners(&listeners, gateway_ip, dns_internal_port, owned_singbox_dns)
}

fn evaluate_listeners(
    listeners: &[SocketListener],
    gateway_ip: Option<Ipv4Addr>,
    dns_internal_port: u16,
    owned_singbox_dns: Option<(Ipv4Addr, u16)>,
) -> Port53CheckReport {
    let mut loopback_resolver_detected = false;
    let mut conflicts = BTreeSet::new();
    let mut all_p53 = BTreeSet::new();
    let mut internal_conflicts = BTreeSet::new();

    for l in listeners {
        if l.port == 53 {
            let label = format!("{} {}:{}", l.proto, l.ip, l.port);
            all_p53.insert(label.clone());
            if l.ip.is_loopback() {
                loopback_resolver_detected = true;
            } else if is_port53_conflict_ip(l.ip, gateway_ip) {
                conflicts.insert(label);
            }
        }
        if l.port == dns_internal_port && dns_internal_port > 0 {
            let owned = owned_singbox_dns.is_some_and(|(owned_ip, owned_port)| {
                owned_port == l.port && l.ip == IpAddr::V4(owned_ip)
            });
            if !owned && is_internal_port_conflict_ip(l.ip, gateway_ip) {
                internal_conflicts.insert(format!("{} {}:{}", l.proto, l.ip, l.port));
            }
        }
    }

    let conflict = !conflicts.is_empty();
    let internal_port_free = internal_conflicts.is_empty();
    let mut details = Vec::new();
    if conflict {
        details.push(format!(
            "检测到 53 端口冲突监听：{}（禁止绑定 0.0.0.0:53 或网关 LAN IP :53，请停用或将 dnsmasq/bind9 仅绑定到非网关地址）",
            conflicts.into_iter().collect::<Vec<_>>().join(", ")
        ));
    } else if loopback_resolver_detected {
        details.push(
            "仅检测到本机回环 53 端口监听（如 systemd-resolved 127.0.0.53:53），与旁路网关零冲突"
                .into(),
        );
    } else {
        details.push("未检测到 53 端口冲突".into());
    }
    if !internal_port_free {
        details.push(format!(
            "网关内部 DNS 端口 :{dns_internal_port} 已被占用：{}",
            internal_conflicts
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    Port53CheckReport {
        conflict,
        loopback_resolver_detected,
        listeners: all_p53.into_iter().collect(),
        internal_port_free,
        detail: details.join("；"),
    }
}

/// Build an RFC 1035 DNS A-record query packet (RD=1).
pub fn build_dns_query(domain: &str, txid: u16) -> Result<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    ensure!(!trimmed.is_empty(), "DNS probe domain must not be empty");
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid DNS label '{label}' in '{domain}'"
        );
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

fn validate_dns_response(response: &[u8], expected_txid: u16, require_noerror: bool) -> Result<()> {
    ensure!(response.len() >= 12, "DNS response truncated (< 12 bytes)");
    let txid = u16::from_be_bytes([response[0], response[1]]);
    let flags = u16::from_be_bytes([response[2], response[3]]);
    ensure!(
        txid == expected_txid,
        "DNS response txid mismatch (expected 0x{expected_txid:04x}, got 0x{txid:04x})"
    );
    ensure!(
        flags & 0x8000 != 0,
        "DNS packet does not have QR response bit set"
    );
    let rcode = flags & 0x000f;
    if require_noerror {
        ensure!(rcode == 0, "DNS probe returned non-zero RCODE {rcode}");
    } else {
        ensure!(
            rcode == 0 || rcode == 3,
            "DNS probe failed with server error RCODE {rcode}"
        );
    }
    Ok(())
}

fn random_txid() -> u16 {
    let mut b = [0u8; 2];
    let _ = OsRng.try_fill_bytes(&mut b);
    u16::from_be_bytes(b)
}

pub fn probe_dns_udp(target: SocketAddr, domain: Option<&str>, timeout: Duration) -> Result<()> {
    let explicit = domain.map(str::trim).filter(|s| !s.is_empty());
    let qname = explicit.unwrap_or(DEFAULT_DNS_PROBE_DOMAIN);
    let txid = random_txid();
    let query = build_dns_query(qname, txid)?;

    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).context("bind UDP DNS probe socket")?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.connect(target)
        .with_context(|| format!("connect UDP DNS probe to {target}"))?;
    let sent = sock.send(&query).context("send UDP DNS query")?;
    ensure!(sent == query.len(), "incomplete UDP DNS send");

    let mut resp = [0u8; 512];
    let n = sock
        .recv(&mut resp)
        .with_context(|| format!("receive UDP DNS response from {target}"))?;
    validate_dns_response(&resp[..n], txid, explicit.is_some())
}

pub fn probe_dns_tcp(target: SocketAddr, domain: Option<&str>, timeout: Duration) -> Result<()> {
    let explicit = domain.map(str::trim).filter(|s| !s.is_empty());
    let qname = explicit.unwrap_or(DEFAULT_DNS_PROBE_DOMAIN);
    let txid = random_txid();
    let query = build_dns_query(qname, txid)?;

    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .with_context(|| format!("connect TCP DNS probe to {target}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    stream.write_all(&framed).context("write TCP DNS query")?;
    stream.flush()?;

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .with_context(|| format!("read TCP DNS length from {target}"))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    ensure!(
        (12..=4096).contains(&resp_len),
        "unexpected TCP DNS response length {resp_len}"
    );
    let mut resp = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp)
        .with_context(|| format!("read TCP DNS payload from {target}"))?;
    validate_dns_response(&resp, txid, explicit.is_some())
}

/// Mandatory preflight before entering `DirectFallback` (`fail_open_direct`):
/// 1. Main routing table has a valid IPv4 default gateway (matching `upstream_router_ip` if configured).
/// 2. `fallback_dns_ip:53` answers BOTH real UDP and TCP DNS wire-protocol probes.
pub fn preflight_fallback_path(
    lan_iface: &str,
    upstream_router_ip: Option<&str>,
    fallback_dns_ip: Ipv4Addr,
    probe_domain: Option<&str>,
) -> Result<()> {
    // Single-arm bypass gateway DirectFallback rules forward & SNAT strictly on `lan_iface`,
    // so the main IPv4 default gateway MUST live on `lan_iface` (never fall back to another NIC).
    let main_gw = find_main_default_gateway(Some(lan_iface))?.with_context(|| {
        format!(
            "main IPv4 routing table has no default gateway on LAN interface '{lan_iface}' for direct fallback"
        )
    })?;

    if let Some(expected_raw) = upstream_router_ip.map(str::trim).filter(|s| !s.is_empty()) {
        let expected: Ipv4Addr = expected_raw
            .parse()
            .with_context(|| format!("invalid upstreamRouterIp '{expected_raw}'"))?;
        if main_gw != expected {
            bail!(
                "main default gateway ({main_gw}) does not match configured upstreamRouterIp ({expected})"
            );
        }
    }

    let dns_addr = SocketAddr::from((fallback_dns_ip, 53));
    probe_dns_udp(dns_addr, probe_domain, DEFAULT_DNS_PROBE_TIMEOUT)
        .with_context(|| format!("fallback DNS UDP probe to {dns_addr} failed"))?;
    probe_dns_tcp(dns_addr, probe_domain, DEFAULT_DNS_PROBE_TIMEOUT)
        .with_context(|| format!("fallback DNS TCP probe to {dns_addr} failed"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port53_check_allows_systemd_resolved_and_blocks_wildcard_or_gateway_ip() {
        let gw = Some(Ipv4Addr::new(192, 0, 2, 2));
        let resolved_only = vec![
            SocketListener {
                proto: "tcp",
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
                port: 53,
            },
            SocketListener {
                proto: "udp",
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
                port: 53,
            },
        ];
        let rep = evaluate_listeners(&resolved_only, gw, 1053, None);
        assert!(!rep.conflict);
        assert!(rep.loopback_resolver_detected);
        assert!(rep.internal_port_free);

        let wildcard_conflict = vec![SocketListener {
            proto: "udp",
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 53,
        }];
        let rep2 = evaluate_listeners(&wildcard_conflict, gw, 1053, None);
        assert!(rep2.conflict);

        let lan_conflict = vec![SocketListener {
            proto: "tcp",
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            port: 53,
        }];
        let rep3 = evaluate_listeners(&lan_conflict, gw, 1053, None);
        assert!(rep3.conflict);

        // Internal port occupied by our own sing-box is allowed; occupied by another address is not.
        let own_internal = vec![SocketListener {
            proto: "udp",
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            port: 1053,
        }];
        assert!(
            evaluate_listeners(
                &own_internal,
                gw,
                1053,
                Some((Ipv4Addr::new(192, 0, 2, 2), 1053))
            )
            .internal_port_free
        );
        assert!(!evaluate_listeners(&own_internal, gw, 1053, None).internal_port_free);
    }

    #[test]
    fn dns_wire_query_and_validation_work() {
        let q = build_dns_query("exit.m2.test", 0xBEEF).unwrap();
        assert_eq!(&q[0..2], &[0xBE, 0xEF]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[12..], b"\x04exit\x02m2\x04test\x00\x00\x01\x00\x01");

        let mut ok_resp = q.clone();
        ok_resp[2] = 0x81;
        ok_resp[3] = 0x80; // NOERROR
        assert!(validate_dns_response(&ok_resp, 0xBEEF, true).is_ok());

        let mut servfail = q.clone();
        servfail[2] = 0x81;
        servfail[3] = 0x82; // SERVFAIL
        assert!(validate_dns_response(&servfail, 0xBEEF, true).is_err());
        assert!(validate_dns_response(&servfail, 0xBEEF, false).is_err());
    }
}
