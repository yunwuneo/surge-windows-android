use super::{
    common::{node_error, node_message, nonempty_param},
    is_host_domain, HostTable,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv6Addr};
use surge_conf::{ProxyNode, SurgeConfig, WireGuardPeer};

pub(super) fn compile(
    node: &ProxyNode,
    config: &SurgeConfig,
    hosts: &HostTable,
    domain_resolver: &Value,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    if !super::common::can_use_local_keys(node) {
        return Err(node_error(
            node,
            "远程订阅不能引用本地 [WireGuard] 密钥区块。",
        ));
    }
    let name = nonempty_param(node, "section-name")
        .ok_or_else(|| node_error(node, "缺少 section-name。"))?;
    let section = config
        .wireguard_sections
        .get(&name.to_lowercase())
        .ok_or_else(|| node_error(node, "找不到对应的 [WireGuard] 区块。"))?;
    if section.invalid {
        return Err(node_error(
            node,
            "[WireGuard] 区块存在格式错误，请检查该区块的解析告警。",
        ));
    }
    let private_key = section
        .private_key
        .as_deref()
        .filter(|key| valid_key(key, true))
        .ok_or_else(|| node_error(node, "private-key 必须为 32 字节的非全零标准 Base64 密钥。"))?;
    let ipv6 = config.general.ipv6;
    let mut addresses = Vec::new();
    for (key, raw, want_ipv6) in [
        ("self-ip", section.self_ip.as_deref(), false),
        ("self-ip-v6", section.self_ip_v6.as_deref(), true),
    ] {
        if let Some(raw) = raw {
            let address = cidr(raw)
                .filter(|address| address.addr().is_ipv6() == want_ipv6)
                .ok_or_else(|| node_error(node, &format!("{key} 必须为有效的 IP 或 CIDR。")))?;
            if ipv6 || !want_ipv6 {
                addresses.push(address.to_string());
            } else {
                warnings.push(node_message(node, "全局 IPv6 已禁用，已忽略 self-ip-v6。"));
            }
        }
    }
    if addresses.is_empty() {
        return Err(node_error(node, "需要至少一个可用的本地 IP 地址。"));
    }
    if section.peers.is_empty() {
        return Err(node_error(node, "需要至少一个 peer。"));
    }

    let mut endpoint = json!({
        "type": "wireguard", "tag": node.name, "private_key": private_key, "address": addresses,
    });
    if let Some(mtu) = section.mtu {
        if mtu < 576 {
            return Err(node_error(node, "mtu 必须在 576 到 65535 之间。"));
        }
        endpoint["mtu"] = json!(mtu);
    }
    let mut peers = Vec::new();
    let mut needs_dns = false;
    for peer in &section.peers {
        let mut peer = compile_peer(node, peer)?;
        let host = peer["address"].as_str().unwrap();
        let address = hosts.resolve(node, host, ipv6, warnings);
        needs_dns |= !super::is_ip_literal(address.as_deref().unwrap_or(host));
        if let Some(address) = address {
            peer["address"] = json!(address);
        }
        peers.push(peer);
    }
    endpoint["peers"] = json!(peers);
    let prefer_ipv6 = section.prefer_ipv6 == Some(true);
    if needs_dns {
        endpoint["domain_resolver"] = if prefer_ipv6 && ipv6 {
            json!({ "server": "dns-local", "strategy": "prefer_ipv6" })
        } else {
            domain_resolver.clone()
        };
    }
    if prefer_ipv6 && !ipv6 {
        warnings.push(node_message(node, "全局 IPv6 已禁用，已忽略 prefer-ipv6。"));
    }
    if !section.dns_server.is_empty() {
        warnings.push(node_message(
            node,
            "WireGuard endpoint 不支持 dns-server，已忽略。",
        ));
    }
    Ok(endpoint)
}

fn compile_peer(node: &ProxyNode, peer: &WireGuardPeer) -> Result<Value, String> {
    if !valid_key(&peer.public_key, true) {
        return Err(node_error(
            node,
            "peer 的 public-key 必须为 32 字节的非全零标准 Base64 密钥。",
        ));
    }
    let (address, port) = parse_endpoint(&peer.endpoint).ok_or_else(|| {
        node_error(
            node,
            "peer 的 endpoint 必须为有效的 host:port 或 [IPv6]:port。",
        )
    })?;
    let allowed_ips = peer
        .allowed_ips
        .iter()
        .map(|ip| cidr(ip).map(|ip| ip.to_string()))
        .collect::<Option<Vec<_>>>()
        .filter(|ips| !ips.is_empty())
        .ok_or_else(|| {
            node_error(
                node,
                "peer 的 allowed-ips 必须包含至少一个有效的 IP 或 CIDR。",
            )
        })?;
    let mut outbound = json!({
        "public_key": peer.public_key, "address": address, "port": port, "allowed_ips": allowed_ips,
    });
    if let Some(key) = &peer.preshared_key {
        if !valid_key(key, false) {
            return Err(node_error(
                node,
                "peer 的 preshared-key 必须为 32 字节的标准 Base64 密钥。",
            ));
        }
        outbound["pre_shared_key"] = json!(key);
    }
    if let Some(keepalive) = peer.keepalive {
        if keepalive == 0 {
            return Err(node_error(node, "peer 的 keepalive 必须为正整数。"));
        }
        outbound["persistent_keepalive_interval"] = json!(keepalive);
    }
    if let Some(value) = &peer.client_id {
        let reserved = client_id(value)
            .ok_or_else(|| node_error(node, "peer 的 client-id 必须为三个字节。"))?;
        outbound["reserved"] = json!(reserved);
    }
    Ok(outbound)
}

fn valid_key(key: &str, nonzero: bool) -> bool {
    STANDARD
        .decode(key)
        .is_ok_and(|bytes| bytes.len() == 32 && (!nonzero || bytes.iter().any(|&byte| byte != 0)))
}

fn cidr(value: &str) -> Option<IpNet> {
    let value = value.trim();
    value.parse().ok().or_else(|| {
        let ip = value.parse::<IpAddr>().ok()?;
        IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).ok()
    })
}

fn parse_endpoint(value: &str) -> Option<(&str, u16)> {
    let (host, port) = value.trim().rsplit_once(':')?;
    let host = if let Some(host) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        host.parse::<Ipv6Addr>().ok()?;
        host
    } else if host.parse::<std::net::Ipv4Addr>().is_ok() || is_host_domain(host) {
        host
    } else {
        return None;
    };
    let port = port.parse::<u16>().ok().filter(|&port| port > 0)?;
    Some((host, port))
}

fn client_id(value: &str) -> Option<[u8; 3]> {
    if let Ok(decoded) = STANDARD.decode(value) {
        if let Ok(bytes) = decoded.try_into() {
            return Some(bytes);
        }
    }
    let mut parts = value.split(if value.contains(',') { ',' } else { '/' });
    let mut bytes = [0; 3];
    for byte in &mut bytes {
        *byte = parts.next()?.trim().parse().ok()?;
    }
    parts.next().is_none().then_some(bytes)
}
