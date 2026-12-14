#![cfg(target_os = "linux")]

use crate::ipc::{
    ct_mark_for, CT_MARK_CLASS_BYPASS, CT_MARK_CLASS_DIRECT, CT_MARK_CLASS_DNS, CT_MARK_CLASS_MASK,
    CT_MARK_CLASS_PROXY, GATEWAY_FWMARK, STALE_DIRECT_DROP_FWMARK,
};
use crate::netd::routing::TUN_IFACE;
use crate::netd::sysctl::validate_lan_interface_name;
use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

const NFT_CANDIDATES: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];
pub const SURGE_GATEWAY_TABLE: &str = "surge_gateway";

const FIXED_BYPASS_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftGatewayMode {
    FailClosed,
    ProxyActive,
    DirectFallback,
}

#[derive(Debug, Clone)]
pub struct NftGatewaySpec {
    pub mode: NftGatewayMode,
    pub epoch: u32,
    pub lan_interface: String,
    pub gateway_ip: Ipv4Addr,
    pub lan_subnet: Option<Ipv4Net>,
    pub managed_clients: Vec<Ipv4Net>,
    pub bypass_destinations: Vec<Ipv4Net>,
    pub explicit_proxy_allowed: Vec<Ipv4Net>,
    pub dns_allowed: Vec<Ipv4Net>,
    pub webui_allowed: Vec<Ipv4Net>,
    pub ssh_ports: Vec<u16>,
    pub dns_internal_port: u16,
    pub fallback_dns_ip: Option<Ipv4Addr>,
    pub webui_port: u16,
    pub enforce_webui_acl: bool,
    pub lan_explicit_ports: Vec<u16>,
}

pub fn locate_nft() -> Result<&'static str> {
    NFT_CANDIDATES
        .into_iter()
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o111 != 0)
        })
        .ok_or_else(|| {
            anyhow!(
                "nftables executable not found in trusted locations ({})",
                NFT_CANDIDATES.join(", ")
            )
        })
}

fn run_nft_args(args: &[&str]) -> Result<std::process::Output> {
    let nft = locate_nft()?;
    Command::new(nft)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .with_context(|| format!("execute {nft} {}", args.join(" ")))
}

fn run_nft_stdin(script: &str) -> Result<()> {
    let nft = locate_nft()?;
    let mut child = Command::new(nft)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {nft} -f -"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("write nftables transaction to stdin")?;
    }
    let output = child.wait_with_output().context("wait for nft -f -")?;
    ensure!(
        output.status.success(),
        "nft -f - failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Parse a list of IPv4 addresses or IPv4 CIDRs strictly, rejecting invalid/injectable values.
pub fn parse_ipv4_cidrs(items: &[String], label: &str) -> Result<Vec<Ipv4Net>> {
    let mut out = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = trimmed
            .parse::<Ipv4Net>()
            .ok()
            .or_else(|| trimmed.parse::<Ipv4Addr>().ok().map(Ipv4Net::from))
            .with_context(|| format!("{label} contains invalid IPv4/CIDR '{trimmed}'"))?
            .trunc();
        if seen.insert(parsed) {
            out.push(parsed);
        }
    }
    Ok(out)
}

/// Detect SSH daemon listening ports while ALWAYS preserving port 22.
pub fn detect_ssh_ports() -> Vec<u16> {
    let mut ports = BTreeSet::from([22u16]);

    // Optional test override (comma-separated ports).
    if let Ok(raw) = std::env::var("SURGE_SSH_PORTS") {
        for part in raw.split(',') {
            if let Ok(port) = part.trim().parse::<u16>() {
                if port > 0 {
                    ports.insert(port);
                }
            }
        }
    }

    let listening = read_proc_tcp_listening_ports_and_inodes();

    // 1. Direct /proc/<pid>/fd socket-inode match for sshd (works when permitted, e.g. root).
    let mut inode_to_port: BTreeMap<u64, u16> = BTreeMap::new();
    for (port, inode) in &listening {
        if *inode != 0 {
            inode_to_port.insert(*inode, *port);
        }
    }
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
                continue;
            };
            let comm = comm.trim();
            if comm != "sshd" && !comm.starts_with("sshd:") {
                continue;
            }
            if let Ok(fds) = fs::read_dir(entry.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = fs::read_link(fd.path()) {
                        if let Some(s) = target.to_str() {
                            if let Some(inode_str) =
                                s.strip_prefix("socket:[").and_then(|v| v.strip_suffix(']'))
                            {
                                if let Ok(inode) = inode_str.parse::<u64>() {
                                    if let Some(&port) = inode_to_port.get(&inode) {
                                        if port > 0 {
                                            ports.insert(port);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback for non-root surge-net: parse /etc/ssh/sshd_config (+ .d/*.conf) Port directives
    //    and include them if actively listening in /proc/net/tcp(6).
    let listening_set: BTreeSet<u16> = listening.into_iter().map(|(p, _)| p).collect();
    for config_path in collect_sshd_config_paths() {
        if let Ok(content) = fs::read_to_string(&config_path) {
            for line in content.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                let mut parts = line.split_whitespace();
                if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                    if key.eq_ignore_ascii_case("Port") {
                        if let Ok(port) = val.parse::<u16>() {
                            if port > 0
                                && (listening_set.is_empty() || listening_set.contains(&port))
                            {
                                ports.insert(port);
                            }
                        }
                    }
                }
            }
        }
    }

    ports.into_iter().collect()
}

fn collect_sshd_config_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    let main = std::path::PathBuf::from("/etc/ssh/sshd_config");
    if main.is_file() {
        paths.push(main);
    }
    if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("conf") && path.is_file() {
                paths.push(path);
            }
        }
    }
    paths
}

fn read_proc_tcp_listening_ports_and_inodes() -> Vec<(u16, u64)> {
    let mut out = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // State 0A = TCP_LISTEN
            if cols[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = cols[1].rsplit_once(':') else {
                continue;
            };
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                let inode = cols[9].parse::<u64>().unwrap_or(0);
                out.push((port, inode));
            }
        }
    }
    out
}

fn format_ipv4_set(name: &str, elements: &[Ipv4Net]) -> String {
    if elements.is_empty() {
        format!("    set {name} {{ type ipv4_addr; flags interval; auto-merge; }}")
    } else {
        let elems = elements
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "    set {name} {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {elems} }}; }}"
        )
    }
}

fn format_port_set(name: &str, ports: &[u16]) -> String {
    let uniq: BTreeSet<u16> = ports.iter().copied().filter(|p| *p > 0).collect();
    if uniq.is_empty() {
        format!("    set {name} {{ type inet_service; }}")
    } else {
        let elems = uniq
            .into_iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!("    set {name} {{ type inet_service; elements = {{ {elems} }}; }}")
    }
}

/// Merges fixed system bypass CIDRs, the LAN direct subnet, and user-configured
/// bypass destinations into the canonical deduplicated set shared by `nftables`
/// (`@bypass_destinations`) and CTNETLINK `FlushFilter.bypass_destinations`.
pub fn effective_bypass_destinations(
    lan_subnet: Option<Ipv4Net>,
    user_bypass: &[Ipv4Net],
) -> Vec<Ipv4Net> {
    let mut bypass = Vec::new();
    let mut bypass_seen = BTreeSet::new();
    for fixed in FIXED_BYPASS_CIDRS {
        if let Ok(net) = fixed.parse::<Ipv4Net>() {
            if bypass_seen.insert(net) {
                bypass.push(net);
            }
        }
    }
    if let Some(subnet) = lan_subnet {
        let subnet = subnet.trunc();
        if bypass_seen.insert(subnet) {
            bypass.push(subnet);
        }
    }
    for net in user_bypass {
        let net = net.trunc();
        if bypass_seen.insert(net) {
            bypass.push(net);
        }
    }
    bypass
}

/// Render the complete atomic single-transaction nftables script for `table ip surge_gateway`.
/// Never calls `flush ruleset`, never touches foreign tables, and keeps ALL base chains `policy accept`.
pub fn render_gateway_ruleset(spec: &NftGatewaySpec) -> Result<String> {
    validate_lan_interface_name(&spec.lan_interface)?;
    ensure!(spec.dns_internal_port > 0, "dns_internal_port must be > 0");
    if spec.mode == NftGatewayMode::DirectFallback {
        ensure!(
            spec.fallback_dns_ip.is_some(),
            "DirectFallback mode requires a validated fallback_dns_ip"
        );
    }

    let bypass = effective_bypass_destinations(spec.lan_subnet, &spec.bypass_destinations);

    let mut ssh_ports = spec.ssh_ports.clone();
    if !ssh_ports.contains(&22) {
        ssh_ports.push(22);
    }

    let lan = &spec.lan_interface;
    let gw_ip = spec.gateway_ip;
    let dns_port = spec.dns_internal_port;
    let t_proxy = ct_mark_for(spec.epoch, CT_MARK_CLASS_PROXY);
    let t_direct = ct_mark_for(spec.epoch, CT_MARK_CLASS_DIRECT);
    let t_bypass = ct_mark_for(0, CT_MARK_CLASS_BYPASS);
    let t_dns = ct_mark_for(spec.epoch, CT_MARK_CLASS_DNS);
    let stale_direct_val = ct_mark_for(0, CT_MARK_CLASS_DIRECT);
    let class_mask = CT_MARK_CLASS_MASK;
    let gw_mark = GATEWAY_FWMARK;
    let stale_drop_mark = STALE_DIRECT_DROP_FWMARK;

    let mut out = String::with_capacity(4096);
    // Atomic single-transaction replacement of table ip surge_gateway (including all sets & chains).
    // `add table` makes first-time install idempotent; `delete table` clears old set elements
    // (which `flush table` alone does NOT clear in nftables!) within the same atomic netlink batch.
    out.push_str(&format!(
        "add table ip {SURGE_GATEWAY_TABLE}\ndelete table ip {SURGE_GATEWAY_TABLE}\ntable ip {SURGE_GATEWAY_TABLE} {{\n"
    ));

    out.push_str(&format_ipv4_set("managed_clients", &spec.managed_clients));
    out.push('\n');
    out.push_str(&format_ipv4_set("bypass_destinations", &bypass));
    out.push('\n');
    out.push_str(&format_ipv4_set(
        "explicit_proxy_allowed",
        &spec.explicit_proxy_allowed,
    ));
    out.push('\n');
    out.push_str(&format_ipv4_set("dns_allowed", &spec.dns_allowed));
    out.push('\n');
    out.push_str(&format_ipv4_set("webui_allowed", &spec.webui_allowed));
    out.push('\n');
    out.push_str(&format_port_set("ssh_ports", &ssh_ports));
    out.push('\n');

    for counter in [
        "marked_proxy",
        "tun_forward",
        "tun_return",
        "direct_forward",
        "direct_return",
        "deny_forward_tcp",
        "deny_forward_udp",
        "deny_forward_other",
        "killed_stale_direct_tcp",
        "killed_stale_direct_udp",
        "deny_dns_input",
        "deny_mgmt_acl",
    ] {
        out.push_str(&format!("    counter {counter} {{}}\n"));
    }

    // 1. prerouting_mangle (priority mangle = -150, before dstnat = -100)
    out.push_str("\n    chain prerouting_mangle {\n");
    out.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
    out.push_str(&format!("        iifname != \"{lan}\" return\n"));
    match spec.mode {
        NftGatewayMode::ProxyActive => {
            // Tag allowed LAN DNS queries to gateway:53 with current epoch DnsLocal ct mark.
            out.push_str(&format!(
                "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 ip saddr @dns_allowed ct state new ct mark set 0x{t_dns:08x}\n"
            ));
        }
        NftGatewayMode::DirectFallback => {
            // Tag allowed LAN DNS queries to gateway:53 with current DirectFallback ct mark
            // so DNAT'd DNS passes forward & postrouting SNAT, and gets instantly killed/flushed on exit.
            out.push_str(&format!(
                "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 ip saddr @dns_allowed ct state new ct mark set 0x{t_direct:08x}\n"
            ));
        }
        NftGatewayMode::FailClosed => {}
    }
    out.push_str(&format!("        ip daddr {gw_ip} return\n"));
    out.push_str("        ip saddr != @managed_clients return\n");
    out.push_str(&format!(
        "        ip daddr @bypass_destinations ct state new ct mark set 0x{t_bypass:08x}\n"
    ));
    out.push_str("        ip daddr @bypass_destinations return\n");

    match spec.mode {
        NftGatewayMode::ProxyActive => {
            // Catch any residual DirectFallback flow immediately; do NOT route it to surgetun0.
            out.push_str(&format!(
                "        ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} meta mark set 0x{stale_drop_mark:x} return\n"
            ));
            // Catch orphan mid-stream TCP ACK (e.g. after CTNETLINK purged a DirectFallback TCP flow)
            // so forward immediately sends TCP RST instead of feeding it into surgetun0.
            out.push_str(&format!(
                "        ct state new meta l4proto tcp tcp flags & (syn | ack) == ack meta mark set 0x{stale_drop_mark:x} return\n"
            ));
            out.push_str(&format!(
                "        ct state new ct mark set 0x{t_proxy:08x}\n"
            ));
            out.push_str(&format!(
                "        ct mark == 0x{t_proxy:08x} meta mark set 0x{gw_mark:x} counter name marked_proxy\n"
            ));
        }
        NftGatewayMode::DirectFallback => {
            out.push_str(&format!(
                "        ct state new ct mark set 0x{t_direct:08x}\n"
            ));
        }
        NftGatewayMode::FailClosed => {
            // Do not mark 0x5356; forward chain handles fail-closed drop & stale-direct RST.
        }
    }
    out.push_str("    }\n");

    // 2. prerouting_dstnat (priority dstnat = -100)
    out.push_str("\n    chain prerouting_dstnat {\n");
    out.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
    match spec.mode {
        NftGatewayMode::ProxyActive => {
            out.push_str(&format!(
                "        iifname \"{lan}\" ip saddr @dns_allowed ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}\n"
            ));
        }
        NftGatewayMode::DirectFallback => {
            let fb_dns = spec.fallback_dns_ip.unwrap();
            out.push_str(&format!(
                "        iifname \"{lan}\" ip saddr @dns_allowed ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 dnat to {fb_dns}:53\n"
            ));
        }
        NftGatewayMode::FailClosed => {}
    }
    out.push_str("    }\n");

    // 3. input (priority filter = 0)
    out.push_str("\n    chain input {\n");
    out.push_str("        type filter hook input priority filter; policy accept;\n");
    out.push_str("        iifname \"lo\" return\n");
    out.push_str(&format!("        iifname != \"{lan}\" return\n"));
    // SSH is NEVER blocked.
    out.push_str("        tcp dport @ssh_ports return\n");
    // WebUI ACL (only when enforced and webui_port > 0).
    if spec.enforce_webui_acl && spec.webui_port > 0 {
        out.push_str(&format!(
            "        tcp dport {} ip saddr != @webui_allowed counter name deny_mgmt_acl drop\n",
            spec.webui_port
        ));
    }
    // Explicit proxy LAN ACL (deduplicated non-zero ports).
    let explicit_ports: BTreeSet<u16> = spec
        .lan_explicit_ports
        .iter()
        .copied()
        .filter(|p| *p > 0)
        .collect();
    if !explicit_ports.is_empty() {
        let port_expr = if explicit_ports.len() == 1 {
            explicit_ports.iter().next().unwrap().to_string()
        } else {
            format!(
                "{{ {} }}",
                explicit_ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        out.push_str(&format!(
            "        meta l4proto {{ tcp, udp }} th dport {port_expr} ip saddr != @explicit_proxy_allowed counter name deny_mgmt_acl drop\n"
        ));
    }
    // Internal DNS port protection:
    // Accept ONLY dstnat-redirected packets with current epoch DNS mark in ProxyActive;
    // drop all direct LAN attempts to :$DNS_INTERNAL_PORT or wrong-epoch flows.
    if spec.mode == NftGatewayMode::ProxyActive {
        out.push_str(&format!(
            "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport {dns_port} ct status dnat ct mark == 0x{t_dns:08x} accept\n"
        ));
    }
    out.push_str(&format!(
        "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport {dns_port} counter name deny_dns_input drop\n"
    ));
    // Block direct gateway :53 input in FailClosed (all LAN clients) or from unauthorized clients.
    match spec.mode {
        NftGatewayMode::FailClosed => {
            out.push_str(&format!(
                "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 ip saddr @managed_clients counter name deny_dns_input drop\n"
            ));
            out.push_str(&format!(
                "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 counter name deny_dns_input drop\n"
            ));
        }
        NftGatewayMode::ProxyActive | NftGatewayMode::DirectFallback => {
            out.push_str(&format!(
                "        ip daddr {gw_ip} meta l4proto {{ tcp, udp }} th dport 53 ip saddr != @dns_allowed counter name deny_dns_input drop\n"
            ));
        }
    }
    out.push_str("    }\n");

    // 4. forward (priority filter = 0)
    out.push_str("\n    chain forward {\n");
    out.push_str("        type filter hook forward priority filter; policy accept;\n");
    // Approved LAN bypass destinations (never block, never affect unmanaged clients or Docker).
    out.push_str(&format!(
        "        iifname \"{lan}\" ip saddr @managed_clients ip daddr @bypass_destinations return\n"
    ));
    out.push_str(&format!(
        "        oifname \"{lan}\" ip daddr @managed_clients ip saddr @bypass_destinations return\n"
    ));

    if spec.mode != NftGatewayMode::DirectFallback {
        // Explicitly terminate ANY residual DirectFallback flow (both in FailClosed and ProxyActive).
        out.push_str(&format!(
            "        iifname \"{lan}\" ip saddr @managed_clients ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} meta l4proto tcp counter name killed_stale_direct_tcp reject with tcp reset\n"
        ));
        out.push_str(&format!(
            "        iifname \"{lan}\" ip saddr @managed_clients ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} counter name killed_stale_direct_udp drop\n"
        ));
        // Also kill any residual DirectFallback DNS-DNAT flow from @dns_allowed (even if outside @managed_clients).
        out.push_str(&format!(
            "        iifname \"{lan}\" ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} meta l4proto tcp counter name killed_stale_direct_tcp reject with tcp reset\n"
        ));
        out.push_str(&format!(
            "        iifname \"{lan}\" ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} counter name killed_stale_direct_udp drop\n"
        ));
        out.push_str(&format!(
            "        oifname \"{lan}\" ct mark & 0x{class_mask:08x} == 0x{stale_direct_val:08x} drop\n"
        ));
        // Reject orphan mid-stream TCP ACK (after CTNETLINK flushed DirectFallback TCP conntrack)
        // with immediate TCP RST so the client tears down its stale direct socket instantly.
        out.push_str(&format!(
            "        iifname \"{lan}\" ip saddr @managed_clients ct state new meta l4proto tcp tcp flags & (syn | ack) == ack counter name killed_stale_direct_tcp reject with tcp reset\n"
        ));
    }

    match spec.mode {
        NftGatewayMode::ProxyActive => {
            out.push_str(&format!(
                "        iifname \"{lan}\" oifname \"{TUN_IFACE}\" ip saddr @managed_clients ct mark == 0x{t_proxy:08x} counter name tun_forward accept\n"
            ));
            out.push_str(&format!(
                "        iifname \"{TUN_IFACE}\" oifname \"{lan}\" ip daddr @managed_clients ct state established,related ct mark == 0x{t_proxy:08x} counter name tun_return accept\n"
            ));
        }
        NftGatewayMode::DirectFallback => {
            let fb_dns = spec.fallback_dns_ip.unwrap();
            out.push_str(&format!(
                "        iifname \"{lan}\" oifname \"{lan}\" ip saddr @managed_clients ct mark == 0x{t_direct:08x} counter name direct_forward accept\n"
            ));
            out.push_str(&format!(
                "        iifname \"{lan}\" oifname \"{lan}\" ip daddr @managed_clients ct state established,related ct mark == 0x{t_direct:08x} counter name direct_return accept\n"
            ));
            // Allow DNAT'd fallback DNS for @dns_allowed (in case a host is in dns_allowed but not managed_clients).
            out.push_str(&format!(
                "        iifname \"{lan}\" oifname \"{lan}\" ip saddr @dns_allowed ip daddr {fb_dns} meta l4proto {{ tcp, udp }} th dport 53 ct mark == 0x{t_direct:08x} counter name direct_forward accept\n"
            ));
            out.push_str(&format!(
                "        iifname \"{lan}\" oifname \"{lan}\" ip saddr {fb_dns} ip daddr @dns_allowed meta l4proto {{ tcp, udp }} th sport 53 ct state established,related ct mark == 0x{t_direct:08x} counter name direct_return accept\n"
            ));
        }
        NftGatewayMode::FailClosed => {}
    }

    // Fail-closed catch-all for managed clients' external traffic ONLY (never affects unmanaged clients or other interfaces).
    out.push_str(&format!(
        "        iifname \"{lan}\" ip saddr @managed_clients meta l4proto tcp counter name deny_forward_tcp drop\n"
    ));
    out.push_str(&format!(
        "        iifname \"{lan}\" ip saddr @managed_clients meta l4proto udp counter name deny_forward_udp drop\n"
    ));
    out.push_str(&format!(
        "        iifname \"{lan}\" ip saddr @managed_clients counter name deny_forward_other drop\n"
    ));
    out.push_str("    }\n");

    // 5. postrouting_srcnat (priority srcnat = 100)
    out.push_str("\n    chain postrouting_srcnat {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    if spec.mode == NftGatewayMode::DirectFallback {
        let fb_dns = spec.fallback_dns_ip.unwrap();
        out.push_str(&format!(
            "        iifname \"{lan}\" oifname \"{lan}\" ip saddr @managed_clients ct mark == 0x{t_direct:08x} snat to {gw_ip}\n"
        ));
        out.push_str(&format!(
            "        iifname \"{lan}\" oifname \"{lan}\" ip saddr @dns_allowed ip daddr {fb_dns} meta l4proto {{ tcp, udp }} th dport 53 ct mark == 0x{t_direct:08x} snat to {gw_ip}\n"
        ));
    }
    out.push_str("    }\n");
    out.push_str("}\n");

    Ok(out)
}

/// Atomically replace `table ip surge_gateway` in a single nftables transaction.
pub fn apply_gateway_ruleset(spec: &NftGatewaySpec) -> Result<()> {
    let script = render_gateway_ruleset(spec)?;
    run_nft_stdin(&script).context("apply table ip surge_gateway")
}

/// Check whether `table ip surge_gateway` currently exists in the kernel.
pub fn surge_gateway_table_exists() -> Result<bool> {
    let output = run_nft_args(&["list", "table", "ip", SURGE_GATEWAY_TABLE])?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
        return Ok(false);
    }
    bail!(
        "nft list table ip {SURGE_GATEWAY_TABLE} failed: {}",
        stderr.trim()
    );
}

/// Delete ONLY `table ip surge_gateway` (never touches any other table on the host).
pub fn delete_surge_gateway_table() -> Result<()> {
    if !surge_gateway_table_exists()? {
        return Ok(());
    }
    let output = run_nft_args(&["delete", "table", "ip", SURGE_GATEWAY_TABLE])?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
        return Ok(());
    }
    bail!(
        "nft delete table ip {SURGE_GATEWAY_TABLE} failed: {}",
        stderr.trim()
    );
}

/// Inspect foreign nftables tables for `hook forward` chains with `policy drop` (e.g. UFW/Docker)
/// without ever modifying them.
pub fn detect_foreign_forward_drop_warnings() -> Vec<String> {
    let Ok(output) = run_nft_args(&["-j", "list", "ruleset"]) else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(doc) = serde_json::from_slice::<Value>(&output.stdout) else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    if let Some(items) = doc["nftables"].as_array() {
        for item in items {
            let Some(chain) = item.get("chain") else {
                continue;
            };
            let table = chain["table"].as_str().unwrap_or("");
            if table == SURGE_GATEWAY_TABLE {
                continue;
            }
            let family = chain["family"].as_str().unwrap_or("");
            let name = chain["name"].as_str().unwrap_or("");
            let hook = chain["hook"].as_str().unwrap_or("");
            let policy = chain["policy"].as_str().unwrap_or("");
            if hook == "forward" && policy.eq_ignore_ascii_case("drop") {
                warnings.push(format!(
                    "检测到宿主机既有防火墙表 {family} {table} 链 {name} 的 forward 默认策略为 drop，可能阻断旁路网关转发；请在宿主防火墙放行 LAN 接口与 {TUN_IFACE} 之间的转发流量（Surge 不会修改第三方防火墙表）。"
                ));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(mode: NftGatewayMode) -> NftGatewaySpec {
        NftGatewaySpec {
            mode,
            epoch: 3,
            lan_interface: "lan0".into(),
            gateway_ip: Ipv4Addr::new(192, 0, 2, 2),
            lan_subnet: Some("192.0.2.0/24".parse().unwrap()),
            managed_clients: vec![
                "192.0.2.3/32".parse().unwrap(),
                "192.0.2.5/32".parse().unwrap(),
            ],
            bypass_destinations: vec!["10.99.0.10/32".parse().unwrap()],
            explicit_proxy_allowed: vec!["192.0.2.3/32".parse().unwrap()],
            dns_allowed: vec![
                "192.0.2.3/32".parse().unwrap(),
                "192.0.2.5/32".parse().unwrap(),
            ],
            webui_allowed: vec!["192.0.2.4/32".parse().unwrap()],
            ssh_ports: vec![22, 2222],
            dns_internal_port: 1053,
            fallback_dns_ip: Some(Ipv4Addr::new(198, 18, 0, 4)),
            webui_port: 8443,
            enforce_webui_acl: true,
            lan_explicit_ports: vec![6152, 6153],
        }
    }

    #[test]
    fn renders_all_modes_with_policy_accept_and_no_flush_ruleset() {
        for mode in [
            NftGatewayMode::FailClosed,
            NftGatewayMode::ProxyActive,
            NftGatewayMode::DirectFallback,
        ] {
            let script = render_gateway_ruleset(&sample_spec(mode)).unwrap();
            assert!(!script.contains("flush ruleset"));
            assert!(
                script.starts_with("add table ip surge_gateway\ndelete table ip surge_gateway\n")
            );
            assert!(!script.contains("policy drop"));
            assert!(script.contains("policy accept;"));
            assert!(script.contains("tcp dport @ssh_ports return"));
            assert!(script.contains("counter killed_stale_direct_tcp {}"));
        }

        let proxy = render_gateway_ruleset(&sample_spec(NftGatewayMode::ProxyActive)).unwrap();
        assert!(proxy.contains("0x53500031"));
        assert!(proxy.contains("redirect to :1053"));
        assert!(proxy.contains("reject with tcp reset"));
        assert!(!proxy.contains("snat to"));

        let fallback =
            render_gateway_ruleset(&sample_spec(NftGatewayMode::DirectFallback)).unwrap();
        assert!(fallback.contains("0x53500032"));
        assert!(fallback.contains("dnat to 198.18.0.4:53"));
        assert!(fallback.contains("snat to 192.0.2.2"));

        let closed = render_gateway_ruleset(&sample_spec(NftGatewayMode::FailClosed)).unwrap();
        assert!(!closed.contains("redirect to :1053"));
        assert!(!closed.contains("dnat to"));
        assert!(!closed.contains("snat to"));
        assert!(closed.contains("reject with tcp reset"));
    }

    #[test]
    fn empty_sets_omit_elements_clause() {
        let mut spec = sample_spec(NftGatewayMode::FailClosed);
        spec.managed_clients.clear();
        spec.webui_allowed.clear();
        spec.explicit_proxy_allowed.clear();
        spec.dns_allowed.clear();
        let script = render_gateway_ruleset(&spec).unwrap();
        assert!(!script.contains("elements = { }"));
        assert!(
            script.contains("set managed_clients { type ipv4_addr; flags interval; auto-merge; }")
        );
    }

    #[test]
    fn effective_bypass_destinations_merges_fixed_cidrs_lan_subnet_and_user_bypasses() {
        let lan: Ipv4Net = "192.168.50.0/24".parse().unwrap();
        let user: Vec<Ipv4Net> = vec!["10.99.0.10/32".parse().unwrap()];
        let merged = effective_bypass_destinations(Some(lan), &user);
        assert!(merged.contains(&lan));
        assert!(merged.contains(&"10.99.0.10/32".parse().unwrap()));
        assert!(merged.contains(&"127.0.0.0/8".parse().unwrap()));
        assert!(merged.contains(&"169.254.0.0/16".parse().unwrap()));
    }
}
