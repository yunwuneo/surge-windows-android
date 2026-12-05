use crate::ruleset::ruleset_tag_for_url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use surge_conf::{
    resolve_policy_chain, ProxyGroup, ProxyGroupKind, ProxyNode, ProxyProtocol, RuleKind,
    SurgeConfig, SurgeRule,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutboundMode {
    Rule,
    Global,
    Direct,
}

impl Default for OutboundMode {
    fn default() -> Self {
        Self::Rule
    }
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub outbound_mode: OutboundMode,
    pub tun_enabled: bool,
    pub tun_file_descriptor: Option<i32>,
    pub mixed_port: u16,
    pub socks_port: Option<u16>,
    pub controller_addr: String,
    pub controller_secret: String,
    pub selected_policies: BTreeMap<String, String>,
    pub local_geoip_cn_srs: Option<PathBuf>,
    pub remote_rule_sets: BTreeMap<String, PathBuf>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            outbound_mode: OutboundMode::Rule,
            tun_enabled: false,
            tun_file_descriptor: None,
            mixed_port: 6152,
            socks_port: Some(6153),
            controller_addr: "127.0.0.1:19090".to_string(),
            controller_secret: String::new(),
            selected_policies: BTreeMap::new(),
            local_geoip_cn_srs: None,
            remote_rule_sets: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledSingBoxPlan {
    pub config_json: Value,
    pub mixed_listen: String,
    pub controller_addr: String,
    pub active_outbound_tags: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn parse_listen_port(spec: &str, fallback: u16) -> u16 {
    spec.trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .or_else(|| spec.trim().parse::<u16>().ok())
        .unwrap_or(fallback)
}

fn is_reject_policy(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "REJECT" | "REJECT-TINYGIF" | "REJECT-DROP" | "REJECT-NO-DROP"
    )
}

fn is_ip_literal(host: &str) -> bool {
    host.trim().parse::<IpAddr>().is_ok()
}

fn has_ip_doh(server: &str) -> bool {
    matches!(
        server,
        "223.5.5.5" | "223.6.6.6" | "1.12.12.12" | "120.53.53.53"
    )
}

/// Compile a parsed `SurgeConfig` into a modern `sing-box 1.12+` configuration JSON.
pub fn compile_to_singbox(config: &SurgeConfig, opts: &CompileOptions) -> CompiledSingBoxPlan {
    let mut warnings = Vec::new();
    let mut valid_tags: BTreeSet<String> = BTreeSet::new();
    valid_tags.insert("DIRECT".to_string());
    let domain_resolver = if config.general.ipv6 {
        json!("dns-local")
    } else {
        json!({ "server": "dns-local", "strategy": "ipv4_only" })
    };

    // 1. Compile Outbound Proxy Nodes
    let mut outbounds: Vec<Value> = Vec::new();
    outbounds.push(json!({
        "type": "direct",
        "tag": "DIRECT"
    }));

    for node in &config.proxies {
        match compile_proxy_node(node, &domain_resolver) {
            Ok(Some(val)) => {
                valid_tags.insert(node.name.clone());
                outbounds.push(val);
            }
            Ok(None) => {}
            Err(warn) => warnings.push(warn),
        }
    }

    // 2. Compile Proxy Groups (`selector` & `urltest`)
    // Note: `sing-box 1.12+` removed the `block` outbound and forbids `reject` inside selectors.
    // Groups whose choices are valid outbounds are emitted natively; groups currently resolved to REJECT
    // are short-circuited directly into `action: "reject"` inside `route.rules`.
    let mut group_names_in_singbox: BTreeSet<String> = BTreeSet::new();
    for group in &config.proxy_groups {
        let candidate_tags: Vec<String> = group
            .proxies
            .iter()
            .filter(|p| {
                !is_reject_policy(p)
                    && (valid_tags.contains(*p)
                        || config.proxy_groups.iter().any(|g| &g.name == *p))
            })
            .cloned()
            .collect();

        if !candidate_tags.is_empty() {
            group_names_in_singbox.insert(group.name.clone());
        }
    }

    for group in &config.proxy_groups {
        if !group_names_in_singbox.contains(&group.name) {
            continue;
        }
        let members: Vec<String> = group
            .proxies
            .iter()
            .filter(|p| valid_tags.contains(*p) || group_names_in_singbox.contains(*p))
            .cloned()
            .collect();

        if members.is_empty() {
            continue;
        }

        let group_json = compile_proxy_group(group, &members, &opts.selected_policies, config);
        valid_tags.insert(group.name.clone());
        outbounds.push(group_json);
    }

    // Add a synthetic `GLOBAL` selector so OutboundMode::Global can route cleanly
    let mut global_members = vec!["DIRECT".to_string()];
    for g in &config.proxy_groups {
        if valid_tags.contains(&g.name) && !global_members.contains(&g.name) {
            global_members.push(g.name.clone());
        }
    }
    for n in &config.proxies {
        if valid_tags.contains(&n.name) && !global_members.contains(&n.name) {
            global_members.push(n.name.clone());
        }
    }
    let global_default = opts
        .selected_policies
        .get("GLOBAL")
        .filter(|c| global_members.contains(c))
        .cloned()
        .or_else(|| global_members.iter().find(|m| *m != "DIRECT").cloned())
        .unwrap_or_else(|| "DIRECT".to_string());

    outbounds.push(json!({
        "type": "selector",
        "tag": "GLOBAL",
        "outbounds": global_members,
        "default": global_default,
        "interrupt_exist_connections": false
    }));
    valid_tags.insert("GLOBAL".to_string());

    // 3. DNS servers (`sing-box 1.12+` typed format)
    let mut configured_dns = config
        .general
        .dns_servers
        .iter()
        .map(|server| server.trim());
    let local_dns_ip = configured_dns
        .clone()
        .find(|server| has_ip_doh(server))
        .or_else(|| configured_dns.find(|server| is_ip_literal(server)))
        .unwrap_or("223.5.5.5");
    let local_dns = if has_ip_doh(local_dns_ip) {
        json!({
            "type": "https", "tag": "dns-local", "server": local_dns_ip,
            "server_port": 443, "path": "/dns-query"
        })
    } else {
        json!({
            "type": "udp", "tag": "dns-local", "server": local_dns_ip,
            "server_port": 53
        })
    };

    let primary_detour = config
        .proxy_groups
        .iter()
        .find(|g| {
            valid_tags.contains(&g.name)
                && g.proxies.iter().any(|p| {
                    !p.eq_ignore_ascii_case("DIRECT")
                        && !is_reject_policy(p)
                        && valid_tags.contains(p)
                })
        })
        .map(|g| g.name.as_str());

    let mut remote_dns = json!({
        "type": "https",
        "tag": "dns-remote",
        "server": "1.1.1.1",
        "server_port": 443,
        "domain_resolver": "dns-local"
    });
    // sing-box rejects a DNS detour to an unconfigured direct outbound.
    if let Some(detour) = primary_detour {
        remote_dns["detour"] = json!(detour);
    }

    let dns_servers = vec![local_dns, remote_dns];

    // 4. Inbounds (`mixed` HTTP+SOCKS5 + optional `socks` + optional `tun`)
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": opts.mixed_port,
        "set_system_proxy": false
    })];

    if let Some(socks_port) = opts.socks_port {
        if socks_port != opts.mixed_port && socks_port > 0 {
            inbounds.push(json!({
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port
            }));
        }
    }

    if opts.tun_enabled {
        if let Some(fd) = opts.tun_file_descriptor {
            // Android VpnService path
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "file_descriptor": fd,
                "stack": "gvisor"
            }));
        } else {
            // Windows WinTun path
            let mut addresses = vec!["172.19.0.1/30"];
            if config.general.ipv6 {
                addresses.push("fdfe:dcba:9876::1/126");
            }
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "SurgeTun",
                "address": addresses,
                "mtu": 9000,
                "auto_route": true,
                "strict_route": false,
                "stack": "system"
            }));
        }
    }

    // 5. Route Rules & Final Policy
    let mut route_rules: Vec<Value> = vec![
        json!({
            "action": "sniff"
        }),
        json!({
            "protocol": "dns",
            "action": "hijack-dns"
        }),
        json!({
            "ip_is_private": true,
            "outbound": "DIRECT"
        }),
    ];

    let mut rule_sets: Vec<Value> = Vec::new();
    let mut registered_rule_sets: BTreeSet<String> = BTreeSet::new();
    let mut dns_resolve_inserted = false;
    let mut final_outbound = "DIRECT".to_string();

    match opts.outbound_mode {
        OutboundMode::Direct => {
            final_outbound = "DIRECT".to_string();
        }
        OutboundMode::Global => {
            final_outbound = "GLOBAL".to_string();
        }
        OutboundMode::Rule => {
            for rule in &config.rules {
                if rule.kind == RuleKind::Final {
                    final_outbound = resolve_outbound_or_direct(
                        &rule.policy,
                        config,
                        &opts.selected_policies,
                        &valid_tags,
                    );
                    continue;
                }

                let resolved_chain =
                    resolve_policy_chain(config, &rule.policy, &opts.selected_policies);
                let leaf = resolved_chain
                    .last()
                    .map(|s| s.as_str())
                    .unwrap_or(rule.policy.as_str());
                let should_reject = is_reject_policy(&rule.policy) || is_reject_policy(leaf);

                let target_outbound = if should_reject {
                    None
                } else {
                    Some(resolve_outbound_or_direct(
                        &rule.policy,
                        config,
                        &opts.selected_policies,
                        &valid_tags,
                    ))
                };

                if let Some(compiled_rule) = compile_single_rule(
                    rule,
                    should_reject,
                    target_outbound.as_deref(),
                    opts,
                    &mut registered_rule_sets,
                    &mut rule_sets,
                    &mut warnings,
                ) {
                    let needs_dns_resolve = rule.kind == RuleKind::GeoIp
                        || (matches!(rule.kind, RuleKind::IpCidr | RuleKind::IpCidr6)
                            && !rule.no_resolve);
                    if needs_dns_resolve && !dns_resolve_inserted {
                        // In sing-box 1.12+, IP/GEOIP rules only match domain connections after
                        // an explicit `action: "resolve"` rule runs. Inserting it right before
                        // the first GEOIP / resolving IP-CIDR preserves Surge's domain-first
                        // evaluation with zero DNS pollution for domain rules above.
                        let mut resolve = json!({
                            "action": "resolve",
                            "server": "dns-local"
                        });
                        if !config.general.ipv6 {
                            resolve["strategy"] = json!("ipv4_only");
                        }
                        route_rules.push(resolve);
                        dns_resolve_inserted = true;
                    }
                    route_rules.push(compiled_rule);
                }
            }
        }
    }

    let mut route_obj = Map::new();
    route_obj.insert("auto_detect_interface".to_string(), json!(true));
    route_obj.insert("find_process".to_string(), json!(true));
    route_obj.insert("default_domain_resolver".to_string(), domain_resolver);
    route_obj.insert("rules".to_string(), Value::Array(route_rules));
    if !rule_sets.is_empty() {
        route_obj.insert("rule_set".to_string(), Value::Array(rule_sets));
    }
    route_obj.insert("final".to_string(), json!(final_outbound));

    let log_level = match config.general.loglevel.as_str() {
        "verbose" | "debug" => "debug",
        "warning" | "warn" => "warn",
        "error" => "error",
        _ => "info",
    };

    let config_json = json!({
        "log": {
            "level": log_level,
            "timestamp": true
        },
        "experimental": {
            "clash_api": {
                "external_controller": opts.controller_addr,
                "secret": opts.controller_secret,
                "default_mode": match opts.outbound_mode {
                    OutboundMode::Rule => "rule",
                    OutboundMode::Global => "global",
                    OutboundMode::Direct => "direct",
                }
            }
        },
        "dns": {
            "servers": dns_servers,
            "final": "dns-local"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": Value::Object(route_obj)
    });

    CompiledSingBoxPlan {
        config_json,
        mixed_listen: format!("127.0.0.1:{}", opts.mixed_port),
        controller_addr: opts.controller_addr.clone(),
        active_outbound_tags: valid_tags.into_iter().collect(),
        warnings,
    }
}

fn resolve_outbound_or_direct(
    policy: &str,
    config: &SurgeConfig,
    selected_policies: &BTreeMap<String, String>,
    valid_tags: &BTreeSet<String>,
) -> String {
    if valid_tags.contains(policy) {
        return policy.to_string();
    }
    let chain = resolve_policy_chain(config, policy, selected_policies);
    for item in chain.iter().rev() {
        if valid_tags.contains(item) {
            return item.clone();
        }
    }
    "DIRECT".to_string()
}

fn compile_proxy_node(node: &ProxyNode, domain_resolver: &Value) -> Result<Option<Value>, String> {
    let mut obj = Map::new();
    obj.insert("tag".to_string(), json!(node.name));

    let bool_param = |key: &str, default: bool| -> bool {
        node.params
            .get(key)
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(default)
    };

    match &node.protocol {
        ProxyProtocol::Direct | ProxyProtocol::Reject => return Ok(None),
        ProxyProtocol::Shadowsocks => {
            let cipher = node
                .params
                .get("encrypt-method")
                .cloned()
                .unwrap_or_else(|| "aes-256-gcm".to_string());
            let password = node.params.get("password").cloned().unwrap_or_default();
            obj.insert("type".to_string(), json!("shadowsocks"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("method".to_string(), json!(cipher));
            obj.insert("password".to_string(), json!(password));
            if !bool_param("udp-relay", true) {
                obj.insert("network".to_string(), json!("tcp"));
            }
            if let Some(obfs_raw) = node.params.get("obfs") {
                let obfs_mode = obfs_raw.trim().to_ascii_lowercase();
                if matches!(obfs_mode.as_str(), "http" | "tls") {
                    let mut opts_parts = vec![format!("obfs={obfs_mode}")];
                    if let Some(host) = node
                        .params
                        .get("obfs-host")
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        opts_parts.push(format!("obfs-host={host}"));
                    }
                    if let Some(uri) = node
                        .params
                        .get("obfs-uri")
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        opts_parts.push(format!("obfs-uri={uri}"));
                    }
                    obj.insert("plugin".to_string(), json!("obfs-local"));
                    obj.insert("plugin_opts".to_string(), json!(opts_parts.join(";")));
                }
            }
        }
        ProxyProtocol::Trojan => {
            let password = node.params.get("password").cloned().unwrap_or_default();
            let sni = node
                .params
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            let insecure = bool_param("skip-cert-verify", false);
            obj.insert("type".to_string(), json!("trojan"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("password".to_string(), json!(password));
            obj.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": insecure
                }),
            );
            if bool_param("ws", false) {
                let ws_path = node
                    .params
                    .get("ws-path")
                    .cloned()
                    .unwrap_or_else(|| "/".to_string());
                obj.insert(
                    "transport".to_string(),
                    json!({
                        "type": "ws",
                        "path": ws_path
                    }),
                );
            }
        }
        ProxyProtocol::VMess => {
            let uuid = node.params.get("username").cloned().unwrap_or_default();
            let tls_enabled = bool_param("tls", false);
            let sni = node
                .params
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            let insecure = bool_param("skip-cert-verify", false);
            let alter_id = if bool_param("vmess-aead", true) { 0 } else { 1 };

            obj.insert("type".to_string(), json!("vmess"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("uuid".to_string(), json!(uuid));
            obj.insert("alter_id".to_string(), json!(alter_id));
            obj.insert("security".to_string(), json!("auto"));
            if tls_enabled {
                obj.insert(
                    "tls".to_string(),
                    json!({
                        "enabled": true,
                        "server_name": sni,
                        "insecure": insecure
                    }),
                );
            }
            if bool_param("ws", false) {
                let ws_path = node
                    .params
                    .get("ws-path")
                    .cloned()
                    .unwrap_or_else(|| "/".to_string());
                obj.insert(
                    "transport".to_string(),
                    json!({
                        "type": "ws",
                        "path": ws_path
                    }),
                );
            }
        }
        ProxyProtocol::Hysteria2 => {
            let password = node.params.get("password").cloned().unwrap_or_default();
            let sni = node
                .params
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            let insecure = bool_param("skip-cert-verify", false);

            obj.insert("type".to_string(), json!("hysteria2"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("password".to_string(), json!(password));
            if let Some(dl) = node
                .params
                .get("download-bandwidth")
                .and_then(|v| v.parse::<u64>().ok())
            {
                obj.insert("down_mbps".to_string(), json!(dl));
            }
            obj.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": insecure
                }),
            );
        }
        ProxyProtocol::Tuic => {
            let uuid = node.params.get("uuid").cloned().unwrap_or_default();
            let password = node
                .params
                .get("password")
                .or_else(|| node.params.get("token"))
                .cloned()
                .unwrap_or_default();
            let sni = node
                .params
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            let insecure = bool_param("skip-cert-verify", false);

            obj.insert("type".to_string(), json!("tuic"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("uuid".to_string(), json!(uuid));
            obj.insert("password".to_string(), json!(password));
            obj.insert("congestion_control".to_string(), json!("bbr"));
            obj.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": insecure
                }),
            );
        }
        ProxyProtocol::Http | ProxyProtocol::Https => {
            obj.insert("type".to_string(), json!("http"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            if let Some(u) = node.params.get("username") {
                obj.insert("username".to_string(), json!(u));
            }
            if let Some(p) = node.params.get("password") {
                obj.insert("password".to_string(), json!(p));
            }
            if node.protocol == ProxyProtocol::Https || bool_param("tls", false) {
                let sni = node
                    .params
                    .get("sni")
                    .cloned()
                    .unwrap_or_else(|| node.server.clone());
                obj.insert(
                    "tls".to_string(),
                    json!({
                        "enabled": true,
                        "server_name": sni,
                        "insecure": bool_param("skip-cert-verify", false)
                    }),
                );
            }
        }
        ProxyProtocol::Socks5 | ProxyProtocol::Socks5Tls => {
            obj.insert("type".to_string(), json!("socks"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            if let Some(u) = node.params.get("username") {
                obj.insert("username".to_string(), json!(u));
            }
            if let Some(p) = node.params.get("password") {
                obj.insert("password".to_string(), json!(p));
            }
            if node.protocol == ProxyProtocol::Socks5Tls || bool_param("tls", false) {
                let sni = node
                    .params
                    .get("sni")
                    .cloned()
                    .unwrap_or_else(|| node.server.clone());
                obj.insert(
                    "tls".to_string(),
                    json!({
                        "enabled": true,
                        "server_name": sni,
                        "insecure": bool_param("skip-cert-verify", false)
                    }),
                );
            }
        }
        ProxyProtocol::AnyTls => {
            let password = node.params.get("password").cloned().unwrap_or_default();
            let sni = node
                .params
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            obj.insert("type".to_string(), json!("anytls"));
            obj.insert("server".to_string(), json!(node.server));
            obj.insert("server_port".to_string(), json!(node.port));
            obj.insert("password".to_string(), json!(password));
            obj.insert(
                "tls".to_string(),
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "insecure": bool_param("skip-cert-verify", false)
                }),
            );
        }
        other => {
            return Err(format!(
                "节点 '{}' (协议: {}) 暂未编译进 sing-box 出站列表，已自动忽略。",
                node.name,
                other.label()
            ));
        }
    }

    if !node.server.is_empty() && !is_ip_literal(&node.server) {
        obj.insert("domain_resolver".to_string(), domain_resolver.clone());
    }
    Ok(Some(Value::Object(obj)))
}

fn compile_proxy_group(
    group: &ProxyGroup,
    members: &[String],
    selected_policies: &BTreeMap<String, String>,
    config: &SurgeConfig,
) -> Value {
    match group.kind {
        ProxyGroupKind::UrlTest | ProxyGroupKind::Fallback | ProxyGroupKind::Smart => {
            let url = group
                .test_url
                .clone()
                .unwrap_or_else(|| config.general.proxy_test_url.clone());
            let interval = format!("{}s", group.interval_secs.unwrap_or(300));
            let tolerance = group.tolerance_ms.unwrap_or(50);
            json!({
                "type": "urltest",
                "tag": group.name,
                "outbounds": members,
                "url": url,
                "interval": interval,
                "tolerance": tolerance,
                "interrupt_exist_connections": false
            })
        }
        _ => {
            let default_choice = selected_policies
                .get(&group.name)
                .filter(|choice| members.contains(choice))
                .cloned()
                .or_else(|| members.first().cloned())
                .unwrap_or_else(|| "DIRECT".to_string());
            json!({
                "type": "selector",
                "tag": group.name,
                "outbounds": members,
                "default": default_choice,
                "interrupt_exist_connections": false
            })
        }
    }
}

fn compile_single_rule(
    rule: &SurgeRule,
    should_reject: bool,
    target_outbound: Option<&str>,
    opts: &CompileOptions,
    registered_rule_sets: &mut BTreeSet<String>,
    rule_sets: &mut Vec<Value>,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let mut obj = Map::new();

    match rule.kind {
        RuleKind::Domain => {
            obj.insert(
                "domain".to_string(),
                json!([rule.pattern.to_ascii_lowercase()]),
            );
        }
        RuleKind::DomainSuffix => {
            let suffix = rule.pattern.trim_start_matches('.').to_ascii_lowercase();
            obj.insert("domain_suffix".to_string(), json!([suffix]));
        }
        RuleKind::DomainKeyword => {
            obj.insert(
                "domain_keyword".to_string(),
                json!([rule.pattern.to_ascii_lowercase()]),
            );
        }
        RuleKind::IpCidr | RuleKind::IpCidr6 => {
            obj.insert("ip_cidr".to_string(), json!([rule.pattern]));
        }
        RuleKind::SrcIp => {
            let cidr = if rule.pattern.contains('/') {
                rule.pattern.clone()
            } else {
                format!("{}/32", rule.pattern)
            };
            obj.insert("source_ip_cidr".to_string(), json!([cidr]));
        }
        RuleKind::DestPort => {
            if let Ok(port) = rule.pattern.parse::<u16>() {
                obj.insert("port".to_string(), json!([port]));
            } else {
                return None;
            }
        }
        RuleKind::ProcessName => {
            obj.insert("process_name".to_string(), json!([rule.pattern]));
        }
        RuleKind::ProcessPath => {
            obj.insert("process_path".to_string(), json!([rule.pattern]));
        }
        RuleKind::Protocol => {
            let proto = rule.pattern.to_ascii_lowercase();
            if matches!(proto.as_str(), "tcp" | "udp") {
                obj.insert("network".to_string(), json!([proto]));
            } else {
                obj.insert("protocol".to_string(), json!([proto]));
            }
        }
        RuleKind::RuleSet | RuleKind::DomainSet => {
            let pattern = rule.pattern.trim();
            if rule.kind == RuleKind::RuleSet && pattern.eq_ignore_ascii_case("LAN") {
                obj.insert("ip_is_private".to_string(), json!(true));
            } else if let Some(json_path) =
                opts.remote_rule_sets.get(pattern).filter(|p| p.is_file())
            {
                let tag = ruleset_tag_for_url(pattern);
                if registered_rule_sets.insert(tag.clone()) {
                    rule_sets.push(json!({
                        "type": "local",
                        "tag": tag,
                        "format": "source",
                        "path": json_path.to_string_lossy()
                    }));
                }
                obj.insert("rule_set".to_string(), json!([tag]));
            } else {
                let kind = if rule.kind == RuleKind::DomainSet {
                    "DOMAIN-SET"
                } else {
                    "RULE-SET"
                };
                warnings.push(format!(
                    "L{}: 远程 {kind} ({pattern}) 尚未缓存，启动内核时将自动下载并编译。",
                    rule.line_number
                ));
                return None;
            }
        }
        RuleKind::GeoIp if rule.pattern.eq_ignore_ascii_case("CN") => {
            let Some(srs_path) = opts.local_geoip_cn_srs.as_ref().filter(|p| p.is_file()) else {
                warnings.push(format!(
                    "L{}: 缺少 geoip-cn.srs，已跳过 GEOIP,CN 规则。",
                    rule.line_number
                ));
                return None;
            };
            if registered_rule_sets.insert("geoip-cn".to_string()) {
                rule_sets.push(json!({
                    "type": "local",
                    "tag": "geoip-cn",
                    "format": "binary",
                    "path": srs_path.to_string_lossy()
                }));
            }
            obj.insert("rule_set".to_string(), json!(["geoip-cn"]));
        }
        _ => return None,
    }

    if should_reject {
        obj.insert("action".to_string(), json!("reject"));
    } else if let Some(out) = target_outbound {
        obj.insert("outbound".to_string(), json!(out));
    } else {
        return None;
    }

    Some(Value::Object(obj))
}
