use crate::{
    platform::TunDescriptor, remote_cache::sanitize_url_label, ruleset::ruleset_tag_for_url,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use surge_conf::parser::parse_logical_rule_clauses;
use surge_conf::{
    is_valid_android_package_name, resolve_policy_chain, split_surge_csv, GeneralConfig,
    MitmHostAtom, MitmHostRule, MitmPortSpec, ProxyGroup, ProxyGroupKind, ProxyNode, ProxyProtocol,
    RuleKind, SurgeConfig, SurgeRule,
};
use url::Url;

mod vless;
#[cfg(test)]
mod vless_tests;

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CompileTarget {
    #[default]
    Desktop,
    AndroidLibbox {
        tun_stack: String,
        tun_mtu: u16,
        strict_route: bool,
        enable_http_proxy: bool,
        find_process: bool,
        exclude_packages: Vec<String>,
        include_packages: Vec<String>,
    },
}

impl CompileTarget {
    pub fn android_libbox() -> Self {
        Self::AndroidLibbox {
            tun_stack: "gvisor".to_owned(),
            tun_mtu: 9000,
            strict_route: false,
            enable_http_proxy: false,
            find_process: false,
            exclude_packages: Vec::new(),
            include_packages: Vec::new(),
        }
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if let Self::AndroidLibbox {
            include_packages,
            exclude_packages,
            ..
        } = self
        {
            anyhow::ensure!(
                include_packages.is_empty() || exclude_packages.is_empty(),
                "Android TUN include_packages and exclude_packages are mutually exclusive"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub target: CompileTarget,
    pub outbound_mode: OutboundMode,
    pub tun_enabled: bool,
    pub tun_file_descriptor: Option<i32>,
    pub mixed_port: u16,
    pub socks_port: Option<u16>,
    pub controller_addr: String,
    pub controller_secret: String,
    pub redact_controller_secret_for_preview: bool,
    pub selected_policies: BTreeMap<String, String>,
    pub local_geoip_cn_srs: Option<PathBuf>,
    pub remote_rule_sets: BTreeMap<String, PathBuf>,
    pub mitm: Option<MitmCompileBridge>,
}

#[derive(Clone)]
pub struct MitmCompileBridge {
    pub mitm_listen_port: u16,
    pub mitm_out_user: String,
    pub mitm_out_pass: String,
    pub mitm_reinject_port: u16,
    pub mitm_in_user: String,
    pub mitm_in_pass: String,
    pub redact_secrets_for_preview: bool,
}

impl std::fmt::Debug for MitmCompileBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmCompileBridge")
            .field("mitm_listen_port", &self.mitm_listen_port)
            .field("mitm_reinject_port", &self.mitm_reinject_port)
            .finish_non_exhaustive()
    }
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            target: CompileTarget::default(),
            outbound_mode: OutboundMode::Rule,
            tun_enabled: false,
            tun_file_descriptor: None,
            mixed_port: 6152,
            socks_port: Some(6153),
            controller_addr: "127.0.0.1:19090".to_string(),
            controller_secret: String::new(),
            redact_controller_secret_for_preview: false,
            selected_policies: BTreeMap::new(),
            local_geoip_cn_srs: None,
            remote_rule_sets: BTreeMap::new(),
            mitm: None,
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
    listen_port_value(spec)
        .filter(|port| *port != 0)
        .unwrap_or(fallback)
}

fn listen_port_value(spec: &str) -> Option<u16> {
    spec.trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .or_else(|| spec.trim().parse::<u16>().ok())
}

pub(crate) fn is_reject_policy(name: &str) -> bool {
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
    let mitm = opts.mitm.as_ref().and_then(|bridge| {
        let plan = surge_mitm::CompiledMitmPlan::new(config).ok()?;
        (!plan.matcher().compiled_rules().0.is_empty() || plan.has_http_handlers())
            .then_some((bridge, plan))
    });
    let mut warnings = Vec::new();
    for (key, spec, fallback) in [
        ("http-listen", &config.general.http_listen, 6152),
        ("socks5-listen", &config.general.socks5_listen, 6153),
    ] {
        if listen_port_value(spec) == Some(0) {
            warnings.push(format!(
                "[General] {key} 端口 0 无效，回退至默认端口 {fallback}。"
            ));
        }
    }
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

    let reserved = |name: &str| {
        name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("GLOBAL")
            || (mitm.is_some() && matches!(name, "mitm-in" | "mitm-out"))
            || is_reject_policy(name)
    };
    let group_names: BTreeSet<_> = config
        .proxy_groups
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    let mut compiled_nodes = Vec::new();
    for node in &config.proxies {
        if group_names.contains(node.name.as_str())
            || reserved(&node.name)
            || valid_tags.contains(&node.name)
        {
            continue;
        }
        match compile_proxy_node(node, &domain_resolver, &opts.target, &mut warnings) {
            Ok(Some(val)) => {
                compiled_nodes.push(node);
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
    loop {
        let before = group_names_in_singbox.len();
        for group in &config.proxy_groups {
            if !reserved(&group.name)
                && group.proxies.iter().any(|member| {
                    valid_tags.contains(canonical_policy_tag(member))
                        || group_names_in_singbox.contains(member)
                })
            {
                group_names_in_singbox.insert(group.name.clone());
            }
        }
        if group_names_in_singbox.len() == before {
            break;
        }
    }

    for group in &config.proxy_groups {
        if !group_names_in_singbox.contains(&group.name) {
            continue;
        }
        let mut seen = BTreeSet::new();
        let members: Vec<String> = group
            .proxies
            .iter()
            .map(|member| canonical_policy_tag(member))
            .filter(|member| {
                (valid_tags.contains(*member) || group_names_in_singbox.contains(*member))
                    && seen.insert(*member)
            })
            .map(str::to_string)
            .collect();

        if members.is_empty() {
            continue;
        }

        let group_json = compile_proxy_group(group, &members, &opts.selected_policies, config);
        valid_tags.insert(group.name.clone());
        outbounds.push(group_json);
    }

    apply_node_detours(&compiled_nodes, &mut outbounds, &valid_tags, &mut warnings);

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
        .map(|choice| canonical_policy_tag(choice))
        .filter(|choice| global_members.iter().any(|member| member == choice))
        .map(str::to_string)
        .or_else(|| {
            global_members
                .iter()
                .find(|m| !m.eq_ignore_ascii_case("DIRECT"))
                .cloned()
        })
        .unwrap_or_else(|| "DIRECT".to_string());

    outbounds.push(json!({
        "type": "selector",
        "tag": "GLOBAL",
        "outbounds": global_members,
        "default": &global_default,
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

    let primary_detour = primary_dns_detour(config, opts, &valid_tags, &global_default);
    let encrypted = config
        .general
        .encrypted_dns_servers
        .iter()
        .find_map(|server| encrypted_dns(server));
    if encrypted.is_none() && !config.general.encrypted_dns_servers.is_empty() {
        warnings.push("[General] encrypted-dns-server 没有受支持的服务器地址。".into());
    }
    let mut remote_dns = encrypted.unwrap_or_else(|| {
        json!({
            "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "server_port": 443,
            "domain_resolver": "dns-local"
        })
    });
    if let Some(detour) = primary_detour {
        remote_dns["detour"] = json!(detour);
    }
    let mut dns_servers = vec![local_dns, remote_dns];
    let mut dns_rules = Vec::new();
    let mut static_domains = Vec::new();
    let mut static_suffixes = Vec::new();
    if opts.outbound_mode != OutboundMode::Direct {
        let (hosts, wildcard_hosts) = static_dns_hosts(config, &mut warnings);
        if !hosts.is_empty() {
            static_domains.extend(hosts.keys().cloned());
            dns_rules.push(json!({
                "domain": hosts.keys().collect::<Vec<_>>(), "action": "route", "server": "dns-hosts"
            }));
            dns_servers.push(json!({
                "type": "hosts", "tag": "dns-hosts", "predefined": hosts
            }));
        }
        for (suffix, addresses) in wildcard_hosts {
            let records: Vec<_> = addresses
                .iter()
                .map(|ip| {
                    let record_type = if ip.is_ipv4() { "A" } else { "AAAA" };
                    format!("*{suffix}. 60 IN {record_type} {ip}")
                })
                .collect();
            dns_rules.push(json!({
                "domain_suffix": [&suffix], "action": "predefined", "rcode": "NOERROR",
                "answer": records
            }));
            static_suffixes.push(suffix);
        }
    }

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

    let target_validation = opts.target.validate();
    if let Err(error) = &target_validation {
        warnings.push(error.to_string());
    }
    if opts.tun_enabled && target_validation.is_ok() {
        if matches!(opts.target, CompileTarget::AndroidLibbox { .. }) {
            inbounds.push(compile_android_tun(&config.general, opts));
        } else if let Some(fd) = opts.tun_file_descriptor {
            // Legacy platform-provided TUN.
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "file_descriptor": fd,
                "stack": "gvisor"
            }));
        } else {
            let descriptor =
                TunDescriptor::from_general(&config.general, &opts.target, opts.mixed_port);
            let addresses: Vec<_> = std::iter::once(descriptor.ipv4_cidr)
                .chain(descriptor.ipv6_cidr)
                .collect();
            let mut inbound = json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": descriptor.interface_name,
                "address": addresses,
                "mtu": descriptor.mtu,
                "auto_route": true,
                "strict_route": false,
                "stack": "system"
            });
            if !descriptor.included_routes.is_empty() && descriptor.included_routes != ["0.0.0.0/0"]
            {
                inbound["route_address"] = json!(descriptor.included_routes);
            }
            if !descriptor.excluded_routes.is_empty() {
                inbound["route_exclude_address"] = json!(descriptor.excluded_routes);
            }
            inbounds.push(inbound);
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
    if let Some((bridge, plan)) = &mitm {
        let secret = |value: &String| {
            if bridge.redact_secrets_for_preview {
                "<redacted>".to_owned()
            } else {
                value.clone()
            }
        };
        inbounds.push(json!({
            "type": "socks", "tag": "mitm-in", "listen": "127.0.0.1",
            "listen_port": bridge.mitm_reinject_port,
            "users": [{"username": secret(&bridge.mitm_in_user), "password": secret(&bridge.mitm_in_pass)}],
        }));
        outbounds.push(json!({
            "type": "socks", "tag": "mitm-out", "version": "5", "network": "tcp",
            "server": "127.0.0.1", "server_port": bridge.mitm_listen_port,
            "username": secret(&bridge.mitm_out_user), "password": secret(&bridge.mitm_out_pass),
        }));
        route_rules.extend(compile_mitm_rules(plan));
    }

    if !static_domains.is_empty() {
        let mut exact = json!({
            "domain": &static_domains, "action": "resolve", "server": "dns-hosts"
        });
        if !config.general.ipv6 {
            exact["strategy"] = json!("ipv4_only");
        }
        route_rules.push(exact);
    }
    if !static_suffixes.is_empty() {
        // Wildcard answers come from predefined DNS rules. The hosts transport uses exact keys.
        let mut wildcard = if static_domains.is_empty() {
            json!({ "domain_suffix": &static_suffixes, "action": "resolve" })
        } else {
            json!({
                "type": "logical", "mode": "and", "action": "resolve",
                "rules": [
                    { "domain_suffix": &static_suffixes },
                    { "domain": &static_domains, "invert": true }
                ]
            })
        };
        if !config.general.ipv6 {
            wildcard["strategy"] = json!("ipv4_only");
        }
        route_rules.push(wildcard);
    }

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
            if resolve_policy_chain(config, &global_default, &opts.selected_policies)
                .last()
                .is_some_and(|leaf| is_reject_policy(leaf))
            {
                route_rules.push(json!({"network": ["tcp", "udp"], "action": "reject"}));
            }
        }
        OutboundMode::Rule => {
            for rule in &config.rules {
                if rule.kind == RuleKind::Final {
                    if resolve_policy_chain(config, &rule.policy, &opts.selected_policies)
                        .last()
                        .is_some_and(|leaf| is_reject_policy(leaf))
                    {
                        route_rules.push(json!({"network": ["tcp", "udp"], "action": "reject"}));
                        break;
                    }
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
                    if !dns_resolve_inserted && rule_needs_dns_resolve(rule, 0) {
                        // In sing-box 1.12+, IP/GEOIP rules only match domain connections after
                        // an explicit `action: "resolve"` rule runs. Inserting it right before
                        // the first GEOIP / resolving IP-CIDR preserves Surge's domain-first
                        // evaluation with zero DNS pollution for domain rules above.
                        let mut resolve = json!({ "action": "resolve", "server": "dns-local" });
                        if !config.general.ipv6 {
                            resolve["strategy"] = json!("ipv4_only");
                        }
                        if !static_domains.is_empty() {
                            resolve["domain"] = json!(static_domains);
                        }
                        if !static_suffixes.is_empty() {
                            resolve["domain_suffix"] = json!(static_suffixes);
                        }
                        if !static_domains.is_empty() || !static_suffixes.is_empty() {
                            resolve["invert"] = json!(true);
                        }
                        route_rules.push(resolve);
                        dns_resolve_inserted = true;
                    }
                    route_rules.push(compiled_rule);
                }
            }
        }
    }

    let dns_final = if opts.outbound_mode != OutboundMode::Direct && primary_detour.is_some() {
        for rule in config
            .rules
            .iter()
            .filter(|_| opts.outbound_mode == OutboundMode::Rule)
        {
            let direct = rule.policy.eq_ignore_ascii_case("DIRECT");
            let is_domain = matches!(
                rule.kind,
                RuleKind::Domain
                    | RuleKind::DomainSuffix
                    | RuleKind::DomainKeyword
                    | RuleKind::DomainSet
            );
            let is_cn =
                direct && rule.kind == RuleKind::GeoIp && rule.pattern.eq_ignore_ascii_case("CN");
            if !is_domain && !is_cn {
                continue;
            }
            if let Some(mut matcher) = compile_rule_matcher(
                rule,
                opts,
                &mut registered_rule_sets,
                &mut rule_sets,
                &mut Vec::new(),
                0,
            ) {
                matcher["action"] = json!("route");
                matcher["server"] = json!(if direct { "dns-local" } else { "dns-remote" });
                dns_rules.push(matcher);
            }
        }
        "dns-remote"
    } else {
        "dns-local"
    };

    let mut route_obj = Map::new();
    let (auto_detect_interface, find_process) = match &opts.target {
        CompileTarget::Desktop => (true, true),
        CompileTarget::AndroidLibbox { find_process, .. } => (false, *find_process),
    };
    route_obj.insert(
        "auto_detect_interface".to_string(),
        json!(auto_detect_interface),
    );
    route_obj.insert("find_process".to_string(), json!(find_process));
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
                "secret": if opts.redact_controller_secret_for_preview && !opts.controller_secret.is_empty() {
                    "<redacted>"
                } else {
                    &opts.controller_secret
                },
                "default_mode": match opts.outbound_mode {
                    OutboundMode::Rule => "rule",
                    OutboundMode::Global => "global",
                    OutboundMode::Direct => "direct",
                }
            }
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final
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

fn encrypted_dns(server: &str) -> Option<Value> {
    let url = Url::parse(server.trim()).ok()?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return None;
    }
    let (port, uses_path) = match url.scheme() {
        "https" | "h3" => (443, true),
        "tls" | "quic" => (853, false),
        _ => return None,
    };
    let host = url.host_str()?.trim_matches(['[', ']']);
    let port = url.port().unwrap_or(port);
    if host.is_empty()
        || port == 0
        || (!uses_path && (!matches!(url.path(), "" | "/") || url.query().is_some()))
    {
        return None;
    }
    let mut dns = json!({
        "type": url.scheme(), "tag": "dns-remote",
        "server": host, "server_port": port, "domain_resolver": "dns-local"
    });
    if uses_path {
        let mut path = if matches!(url.path(), "" | "/") {
            "/dns-query".to_owned()
        } else {
            url.path().to_owned()
        };
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        dns["path"] = json!(path);
    }
    Some(dns)
}

fn primary_dns_detour<'a>(
    config: &'a SurgeConfig,
    opts: &CompileOptions,
    valid_tags: &BTreeSet<String>,
    global_default: &'a str,
) -> Option<&'a str> {
    let is_proxy = |policy: &str| {
        valid_tags.contains(policy)
            && policy != "GLOBAL"
            && !policy.eq_ignore_ascii_case("DIRECT")
            && !is_reject_policy(policy)
    };
    let group_has_proxy = |policy: &'a str| {
        let mut pending = vec![policy];
        let mut visited = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !is_proxy(name) || !visited.insert(name) {
                continue;
            }
            if let Some(group) = config.proxy_groups.iter().find(|group| group.name == name) {
                pending.extend(group.proxies.iter().map(String::as_str));
            } else {
                return true;
            }
        }
        false
    };
    let usable_proxy = |policy: &'a str| {
        group_has_proxy(policy)
            && !resolve_policy_chain(config, policy, &opts.selected_policies)
                .last()
                .is_some_and(|leaf| is_reject_policy(leaf))
    };
    if opts.outbound_mode == OutboundMode::Global && usable_proxy(global_default) {
        return Some(global_default);
    }
    let last_final = config
        .rules
        .iter()
        .rev()
        .find(|rule| rule.kind == RuleKind::Final);
    if let Some(rule) = last_final {
        if usable_proxy(&rule.policy) {
            return Some(&rule.policy);
        }
    }
    config
        .proxy_groups
        .iter()
        .find(|group| usable_proxy(&group.name))
        .map(|group| group.name.as_str())
        .or_else(|| {
            config
                .proxies
                .iter()
                .map(|node| node.name.as_str())
                .find(|tag| is_proxy(tag))
        })
}

type DnsHostMap = BTreeMap<String, Vec<IpAddr>>;

fn static_dns_hosts(
    config: &SurgeConfig,
    warnings: &mut Vec<String>,
) -> (DnsHostMap, Vec<(String, Vec<IpAddr>)>) {
    let mut hosts = BTreeMap::new();
    let mut wildcards = BTreeMap::new();
    for host in &config.hosts {
        let name = host.pattern.trim_end_matches('.').to_ascii_lowercase();
        let addresses: Vec<IpAddr> = split_surge_csv(&host.value)
            .iter()
            .filter_map(|address| address.parse().ok())
            .collect();
        let name = name
            .strip_prefix('*')
            .filter(|suffix| suffix.starts_with('.'))
            .map_or((name.as_str(), false), |suffix| (suffix, true));
        if name.0.trim_start_matches('.').is_empty() || name.0.contains('*') || addresses.is_empty()
        {
            warnings.push(format!(
                "L{}: [Host] requires an exact or wildcard hostname and a static IP.",
                host.line_number
            ));
            continue;
        }
        if name.1 {
            wildcards.insert(name.0.to_owned(), addresses);
        } else {
            hosts.insert(name.0.to_owned(), addresses);
        }
    }
    // Surge treats the apex as part of a wildcard host mapping.
    for (suffix, addresses) in &wildcards {
        hosts
            .entry(suffix.trim_start_matches('.').to_owned())
            .or_insert_with(|| addresses.clone());
    }
    let mut wildcards: Vec<_> = wildcards.into_iter().collect();
    wildcards.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
    (hosts, wildcards)
}

fn compile_android_tun(general: &GeneralConfig, opts: &CompileOptions) -> Value {
    let CompileTarget::AndroidLibbox {
        tun_stack,
        strict_route,
        exclude_packages,
        include_packages,
        ..
    } = &opts.target
    else {
        unreachable!("Android TUN requires the libbox target");
    };
    let descriptor = TunDescriptor::from_general(general, &opts.target, opts.mixed_port);
    let addresses: Vec<_> = std::iter::once(descriptor.ipv4_cidr)
        .chain(descriptor.ipv6_cidr)
        .collect();
    let mut tun = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": addresses,
        "mtu": descriptor.mtu,
        "stack": if tun_stack.is_empty() { "gvisor" } else { tun_stack },
        "auto_route": true,
        "strict_route": strict_route,
    });
    if !descriptor.included_routes.is_empty() && descriptor.included_routes != ["0.0.0.0/0"] {
        tun["route_address"] = json!(descriptor.included_routes);
    }
    if !descriptor.excluded_routes.is_empty() {
        tun["route_exclude_address"] = json!(descriptor.excluded_routes);
    }
    if let Some(port) = descriptor.http_proxy_port {
        tun["platform"] = json!({
            "http_proxy": {
                "enabled": true,
                "server": "127.0.0.1",
                "server_port": port,
                "bypass_domain": descriptor.http_proxy_bypass_domains,
            }
        });
    }
    if !include_packages.is_empty() {
        tun["include_package"] = json!(include_packages);
    }
    if !exclude_packages.is_empty() {
        tun["exclude_package"] = json!(exclude_packages);
    }
    tun
}

#[cfg(test)]
mod android_tests {
    use super::*;

    #[test]
    fn libbox_compiles_modern_tun_routes_packages_and_preview() {
        let config = surge_conf::parse_surge_conf(
            "[General]\nipv6 = true\nskip-proxy = localhost, *.local, 10.0.0.0/8, ::1/128\n\
             tun-excluded-routes = 198.51.100.0/24, 2001:db8::/32, invalid\n\
             [Rule]\nPACKAGE-NAME,android,REJECT\nPACKAGE-NAME,com.Exact,DIRECT\n\
             PACKAGE-NAME,com.*,REJECT\nPACKAGE-NAME,com.?,REJECT\nFINAL,DIRECT",
        );
        let mut target = CompileTarget::android_libbox();
        if let CompileTarget::AndroidLibbox {
            tun_mtu,
            tun_stack,
            strict_route,
            enable_http_proxy,
            exclude_packages,
            ..
        } = &mut target
        {
            *tun_mtu = 500;
            tun_stack.clear();
            *strict_route = true;
            *enable_http_proxy = true;
            exclude_packages.push("com.Excluded".into());
        }
        let mut opts = CompileOptions {
            target,
            tun_enabled: true,
            tun_file_descriptor: Some(73),
            mixed_port: 6723,
            controller_secret: "fixture-secret".into(),
            redact_controller_secret_for_preview: true,
            ..Default::default()
        };
        let plan = compile_to_singbox(&config, &opts);
        let root = &plan.config_json;
        let tun = root["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["type"] == "tun")
            .unwrap();
        assert_eq!(
            *tun,
            json!({
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1280,
                "stack": "gvisor",
                "auto_route": true,
                "strict_route": true,
                "route_exclude_address": ["198.51.100.0/24", "2001:db8::/32"],
                "exclude_package": ["com.Excluded"],
                "platform": {
                    "http_proxy": {
                        "enabled": true,
                        "server": "127.0.0.1",
                        "server_port": 6723,
                        "bypass_domain": ["localhost", "*.local"],
                    },
                },
            })
        );
        assert_eq!(root["route"]["auto_detect_interface"], false);
        assert_eq!(root["route"]["find_process"], false);
        assert_eq!(
            &root["route"]["rules"].as_array().unwrap()[3..],
            [
                json!({"package_name": ["android"], "action": "reject"}),
                json!({"package_name": ["com.Exact"], "outbound": "DIRECT"}),
            ]
        );
        assert_eq!(
            plan.warnings
                .iter()
                .filter(|warning| warning.contains("PACKAGE-NAME"))
                .count(),
            2
        );
        assert_eq!(root["experimental"]["clash_api"]["secret"], "<redacted>");
        opts.redact_controller_secret_for_preview = false;
        assert_eq!(
            compile_to_singbox(&config, &opts).config_json["experimental"]["clash_api"]["secret"],
            "fixture-secret",
        );

        let desktop = compile_to_singbox(&config, &CompileOptions::default());
        assert_eq!(desktop.config_json["route"]["auto_detect_interface"], true);
        assert_eq!(desktop.config_json["route"]["find_process"], true);
        assert_eq!(
            desktop.config_json["route"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            desktop
                .warnings
                .iter()
                .filter(|warning| warning.contains("PACKAGE-NAME"))
                .count(),
            4
        );
    }

    #[test]
    fn libbox_filters_disabled_ipv6_and_rejects_conflicting_package_lists() {
        let config = surge_conf::parse_surge_conf(
            "[General]\ntun-included-routes = 198.51.100.0/24, 2001:db8::/32, invalid\n\
             tun-excluded-routes = 2001:db8::/32\n[Rule]\nFINAL,DIRECT",
        );
        let mut opts = CompileOptions {
            target: CompileTarget::AndroidLibbox {
                tun_stack: "system".into(),
                tun_mtu: u16::MAX,
                strict_route: false,
                enable_http_proxy: false,
                find_process: true,
                include_packages: vec!["com.Included".into()],
                exclude_packages: Vec::new(),
            },
            tun_enabled: true,
            socks_port: None,
            ..Default::default()
        };
        let plan = compile_to_singbox(&config, &opts);
        assert_eq!(plan.config_json["route"]["find_process"], true);
        assert_eq!(
            plan.config_json["inbounds"][1],
            json!({
                "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "mtu": 9000,
                "stack": "system", "auto_route": true, "strict_route": false,
                "route_address": ["198.51.100.0/24"], "include_package": ["com.Included"],
            })
        );
        if let CompileTarget::AndroidLibbox {
            exclude_packages, ..
        } = &mut opts.target
        {
            exclude_packages.push("com.Excluded".into());
        }
        let plan = compile_to_singbox(&config, &opts);
        assert!(plan.config_json["inbounds"].get(1).is_none());
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("mutually exclusive")));
    }
}

fn compile_mitm_rules(plan: &surge_mitm::CompiledMitmPlan) -> Vec<Value> {
    let (include, exclude) = plan.matcher().compiled_rules();
    let tcp_connection = plan.mitm().tcp_connection;
    let has_custom_port = include
        .iter()
        .any(|rule| rule.port != MitmPortSpec::Default);
    let includes = mitm_host_expression(include, tcp_connection);
    let mut exclusions = Vec::new();
    if !exclude.is_empty() {
        let Some(mut excluded) = mitm_host_expression(exclude, tcp_connection) else {
            return Vec::new(); // A port-independent wildcard excludes every host.
        };
        excluded["invert"] = json!(true);
        exclusions.push(excluded);
    }
    let mut result = Vec::new();
    for (network, protocol, action) in [
        ("udp", "quic", json!({ "action": "reject" })),
        ("tcp", "tls", json!({ "outbound": "mitm-out" })),
        ("tcp", "http", json!({ "outbound": "mitm-out" })),
    ] {
        if include.is_empty() && (protocol != "http" || !plan.has_http_handlers()) {
            continue;
        }
        let mut traffic = json!({ "network": [network], "protocol": [protocol] });
        if protocol == "tls" && !tcp_connection && !has_custom_port {
            traffic["port"] = json!([443]);
        }
        let mut rules = vec![
            json!({ "inbound": ["mitm-in"], "invert": true }),
            json!({ "domain": ["localhost"], "domain_suffix": [".localhost"], "invert": true }),
            traffic,
        ];
        if protocol != "http" {
            rules.extend(includes.clone());
        }
        rules.extend(exclusions.iter().cloned());
        let mut route = json!({ "type": "logical", "mode": "and", "rules": rules });
        route
            .as_object_mut()
            .unwrap()
            .extend(action.as_object().unwrap().clone());
        result.push(route);
    }
    result
}

fn mitm_host_expression(rules: &[MitmHostRule], tcp_connection: bool) -> Option<Value> {
    let alternatives = rules
        .iter()
        .map(|rule| {
            let mut fields = Map::new();
            let (key, value) = match &rule.atom {
                MitmHostAtom::Any => ("", Value::Null),
                MitmHostAtom::Exact(host) => ("domain", json!([host])),
                MitmHostAtom::SubdomainSuffix(suffix) => {
                    ("domain_suffix", json!([format!(".{suffix}")]))
                }
                MitmHostAtom::WildcardRegex(regex) => ("domain_regex", json!([regex])),
                MitmHostAtom::ExactIp(ip) => (
                    "ip_cidr",
                    json!([format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })]),
                ),
            };
            if !key.is_empty() {
                fields.insert(key.to_string(), value);
            }
            match rule.port {
                MitmPortSpec::Default if !tcp_connection => {
                    fields.insert("port".into(), json!([80, 443]));
                }
                MitmPortSpec::Exact(port) => {
                    fields.insert("port".into(), json!([port]));
                }
                _ => {}
            }
            (!fields.is_empty()).then_some(Value::Object(fields))
        })
        .collect::<Option<Vec<_>>>()?;
    match alternatives.len() {
        0 => None,
        1 => alternatives.into_iter().next(),
        _ => Some(json!({ "type": "logical", "mode": "or", "rules": alternatives })),
    }
}

#[cfg(test)]
mod mitm_tests {
    use super::*;

    fn bridge(redact: bool) -> MitmCompileBridge {
        MitmCompileBridge {
            mitm_listen_port: 31123,
            mitm_reinject_port: 31124,
            mitm_out_user: "out-user".into(),
            mitm_out_pass: "out-credential".into(),
            mitm_in_user: "in-user".into(),
            mitm_in_pass: "in-credential".into(),
            redact_secrets_for_preview: redact,
        }
    }

    #[test]
    fn compiles_mitm_matchers_and_redacts_preview_in_every_outbound_mode() {
        let profile = surge_conf::parse_surge_conf(
            "[MITM]\nenable=false\nhostname=*, -*.apple.com, api.example:8443, prod?.test:0, 1.1.1.1:9443",
        );
        let options = CompileOptions::default();
        let baseline = compile_to_singbox(&profile, &options);
        assert!(!baseline.config_json.to_string().contains("mitm-out"));
        for mode in [
            OutboundMode::Rule,
            OutboundMode::Global,
            OutboundMode::Direct,
        ] {
            let mut options = options.clone();
            options.outbound_mode = mode;
            options.mitm = Some(bridge(true));
            let plan = compile_to_singbox(&profile, &options);
            let root = plan.config_json;
            let rules = root["route"]["rules"].as_array().unwrap();
            assert_eq!(rules[2]["ip_is_private"], true);
            assert_eq!(rules[3]["action"], "reject");
            assert_eq!(rules[3]["rules"][2]["protocol"], json!(["quic"]));
            assert_eq!(rules[4]["outbound"], "mitm-out");
            assert_eq!(rules[4]["rules"][2]["protocol"], json!(["tls"]));
            assert!(rules[4]["rules"][2].get("port").is_none());
            let combinations = &rules[4]["rules"][3]["rules"];
            assert_eq!(combinations[0]["port"], json!([80, 443]));
            assert_eq!(
                combinations[1],
                json!({ "domain": ["api.example"], "port": [8443] })
            );
            assert_eq!(combinations[2]["domain_regex"], json!(["^prod.\\.test$"]));
            assert_eq!(combinations[3]["ip_cidr"], json!(["1.1.1.1/32"]));
            assert_eq!(
                rules[4]["rules"][4],
                json!({
                    "domain_suffix": [".apple.com"], "port": [80, 443], "invert": true,
                })
            );
            assert_eq!(rules[5]["rules"][2]["protocol"], json!(["http"]));
            assert!(rules[3..=5]
                .iter()
                .all(|rule| rule["rules"][0] == json!({ "inbound": ["mitm-in"], "invert": true })));
            let encoded = root.to_string();
            assert_eq!(encoded.matches("<redacted>").count(), 4);
            for secret in ["out-user", "out-credential", "in-user", "in-credential"] {
                assert!(!encoded.contains(secret));
            }
            assert!(!plan
                .active_outbound_tags
                .iter()
                .any(|tag| tag == "mitm-out"));
        }
    }

    #[test]
    fn applies_tls_default_port_and_accepts_unrestricted_tcp_and_plaintext_only() {
        let opts = CompileOptions {
            mitm: Some(bridge(false)),
            ..CompileOptions::default()
        };
        let compile =
            |raw| compile_to_singbox(&surge_conf::parse_surge_conf(raw), &opts).config_json;
        let defaults = compile("[MITM]\nhostname=*.example.com");
        assert_eq!(
            defaults["route"]["rules"][4]["rules"][2]["port"],
            json!([443])
        );
        let all_ports = compile("[MITM]\nhostname=*\ntcp-connection=true");
        assert!(all_ports["route"]["rules"][4]["rules"][2]
            .get("port")
            .is_none());
        assert_eq!(
            all_ports["route"]["rules"][4]["rules"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        let excluded_only = compile("[MITM]\nhostname=-*.example.com");
        assert!(!excluded_only.to_string().contains("mitm-out"));
        let plain = compile("[URL Rewrite]\n^http://example.com - reject");
        assert_eq!(plain["route"]["rules"].as_array().unwrap().len(), 4);
        assert_eq!(
            plain["route"]["rules"][3]["rules"][2]["protocol"],
            json!(["http"])
        );
        assert!(!plain.to_string().contains("<redacted>"));
    }

    #[test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    fn real_kernel_checks_mitm_routes() {
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.json");
        for mode in [
            OutboundMode::Rule,
            OutboundMode::Global,
            OutboundMode::Direct,
        ] {
            for conf in [
                "[MITM]\nhostname=*, -*.apple.com, api.example:8443, 1.1.1.1:9443, ab?.test:0",
                "[MITM]\nhostname=*, -example.com:8443\ntcp-connection=true",
                "[URL Rewrite]\n^http://example.com - reject",
            ] {
                let options = CompileOptions {
                    outbound_mode: mode,
                    mitm: Some(bridge(false)),
                    ..Default::default()
                };
                let plan = compile_to_singbox(&surge_conf::parse_surge_conf(conf), &options);
                std::fs::write(&path, serde_json::to_vec_pretty(&plan.config_json).unwrap())
                    .unwrap();
                let checked = std::process::Command::new(&binary)
                    .arg("check")
                    .arg("-c")
                    .arg(&path)
                    .output()
                    .unwrap();
                assert!(
                    checked.status.success(),
                    "{mode:?} {conf}\n{}",
                    String::from_utf8_lossy(&checked.stderr)
                );
            }
        }
    }
}

fn canonical_policy_tag(policy: &str) -> &str {
    if policy.eq_ignore_ascii_case("DIRECT") {
        "DIRECT"
    } else {
        policy
    }
}

fn resolve_outbound_or_direct(
    policy: &str,
    config: &SurgeConfig,
    selected_policies: &BTreeMap<String, String>,
    valid_tags: &BTreeSet<String>,
) -> String {
    let policy = canonical_policy_tag(policy);
    if valid_tags.contains(policy) {
        return policy.to_string();
    }
    let chain = resolve_policy_chain(config, policy, selected_policies);
    for item in chain.iter().rev().map(|item| canonical_policy_tag(item)) {
        if valid_tags.contains(item) {
            return item.to_string();
        }
    }
    "DIRECT".to_string()
}

fn compile_proxy_node(
    node: &ProxyNode,
    domain_resolver: &Value,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Option<Value>, String> {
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
        ProxyProtocol::Vless => {
            let mut node_warnings = Vec::new();
            let value = vless::compile(node, domain_resolver, target, &mut node_warnings)?;
            warnings.extend(node_warnings);
            return Ok(Some(value));
        }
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
                obj.insert("transport".to_string(), websocket_transport(node));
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
            let security = node
                .params
                .get("encrypt-method")
                .or_else(|| node.params.get("cipher"))
                .or_else(|| node.params.get("security"))
                .map(String::as_str)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let security = match security.as_str() {
                "" => "auto",
                "chacha20-ietf-poly1305" => "chacha20-poly1305",
                "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-ctr" => {
                    &security
                }
                _ => {
                    return Err(format!(
                        "VMess node '{}' uses an unsupported cipher.",
                        node.name
                    ))
                }
            };
            obj.insert("security".to_string(), json!(security));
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
                obj.insert("transport".to_string(), websocket_transport(node));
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
            if let Some(up) = node
                .params
                .get("upload-bandwidth")
                .and_then(|value| value.parse::<u64>().ok())
            {
                obj.insert("up_mbps".to_string(), json!(up));
            }
            if let Some(kind) = node
                .params
                .get("obfs")
                .filter(|kind| kind.eq_ignore_ascii_case("salamander"))
            {
                let password = node
                    .params
                    .get("obfs-password")
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "节点 '{}' 的 Hysteria2 obfs 缺少 obfs-password。",
                            node.name
                        )
                    })?;
                obj.insert(
                    "obfs".to_string(),
                    json!({"type": kind.to_ascii_lowercase(), "password": password}),
                );
            } else if node
                .params
                .get("obfs")
                .is_some_and(|kind| !kind.eq_ignore_ascii_case("none") && !kind.is_empty())
            {
                return Err(format!(
                    "节点 '{}' 使用了不支持的 Hysteria2 obfs 类型。",
                    node.name
                ));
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

fn websocket_transport(node: &ProxyNode) -> Value {
    let mut transport = json!({
        "type": "ws", "path": node.params.get("ws-path").map(String::as_str).unwrap_or("/")
    });
    if let Some(headers) = node.params.get("ws-headers") {
        let headers = headers.trim();
        let headers = headers
            .strip_prefix('{')
            .and_then(|value| value.strip_suffix('}'))
            .or_else(|| {
                headers
                    .strip_prefix('(')
                    .and_then(|value| value.strip_suffix(')'))
            })
            .unwrap_or(headers);
        let headers: BTreeMap<_, _> = headers
            .split('|')
            .filter_map(|header| header.split_once([':', '=']))
            .map(|(key, value)| (key.trim(), value.trim()))
            .filter(|(key, _)| !key.is_empty())
            .collect();
        if !headers.is_empty() {
            transport["headers"] = json!(headers);
        }
    }
    transport
}

fn apply_node_detours(
    nodes: &[&ProxyNode],
    outbounds: &mut [Value],
    tags: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let by_tag: BTreeMap<_, _> = outbounds
        .iter()
        .enumerate()
        .filter_map(|(i, outbound)| Some((outbound["tag"].as_str()?.to_owned(), i)))
        .collect();
    for node in nodes {
        let Some(target) = node
            .params
            .get("underlying-proxy")
            .map(|value| canonical_policy_tag(value.trim()))
        else {
            continue;
        };
        // An empty direct outbound cannot be used as a sing-box detour.
        // The default dialer already gives underlying-proxy=DIRECT direct dialing.
        if target == "DIRECT" {
            continue;
        }
        let Some(&index) = by_tag.get(&node.name) else {
            continue;
        };
        if matches!(
            outbounds[index]["type"].as_str(),
            Some("selector" | "urltest" | "direct")
        ) {
            continue;
        }
        let mut pending = vec![target];
        let mut visited = BTreeSet::new();
        let mut cyclic = false;
        while let Some(tag) = pending.pop() {
            if tag == node.name {
                cyclic = true;
                break;
            }
            if !visited.insert(tag) {
                continue;
            }
            if let Some(&i) = by_tag.get(tag) {
                if let Some(detour) = outbounds[i]["detour"].as_str() {
                    pending.push(detour);
                }
                if let Some(members) = outbounds[i]["outbounds"].as_array() {
                    pending.extend(members.iter().filter_map(Value::as_str));
                }
            }
        }
        if !tags.contains(target) || cyclic {
            if node.protocol == ProxyProtocol::Vless {
                warnings.push(format!(
                    "节点 '{}' 的 underlying-proxy 无效或形成循环，已跳过该参数。",
                    node.name
                ));
            } else {
                warnings.push(format!(
                    "节点 '{}' 的 underlying-proxy '{}' 无效或形成循环，已跳过。",
                    node.name, target
                ));
            }
        } else {
            outbounds[index]["detour"] = json!(target);
        }
    }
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
            let interval = format!("{}s", group.interval_secs.unwrap_or(300).max(10));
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
                .map(|choice| canonical_policy_tag(choice))
                .filter(|choice| members.iter().any(|member| member == choice))
                .map(str::to_string)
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

fn rule_needs_dns_resolve(rule: &SurgeRule, depth: usize) -> bool {
    match rule.kind {
        RuleKind::GeoIp => true,
        RuleKind::IpCidr | RuleKind::IpCidr6 => !rule.no_resolve,
        RuleKind::And | RuleKind::Or | RuleKind::Not if depth < 16 => {
            parse_logical_rule_clauses(rule).is_some_and(|clauses| {
                clauses
                    .iter()
                    .any(|clause| rule_needs_dns_resolve(clause, depth + 1))
            })
        }
        _ => false,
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
    let checkpoint = rule_sets.len();
    let matcher = compile_rule_matcher(rule, opts, registered_rule_sets, rule_sets, warnings, 0);
    let Some(mut matcher) = matcher else {
        for discarded in rule_sets.drain(checkpoint..) {
            if let Some(tag) = discarded["tag"].as_str() {
                registered_rule_sets.remove(tag);
            }
        }
        return None;
    };
    if should_reject {
        matcher["action"] = json!("reject");
    } else if let Some(out) = target_outbound {
        matcher["outbound"] = json!(out);
    }
    Some(matcher)
}

fn compile_rule_matcher(
    rule: &SurgeRule,
    opts: &CompileOptions,
    registered_rule_sets: &mut BTreeSet<String>,
    rule_sets: &mut Vec<Value>,
    warnings: &mut Vec<String>,
    depth: usize,
) -> Option<Value> {
    let unsupported = |warnings: &mut Vec<String>| {
        warnings.push(format!(
            "L{}: 无法编译 {:?} 规则或其子规则，已跳过。",
            rule.line_number, rule.kind
        ));
        None
    };
    let cidr = |pattern: &str, ipv6_only: bool| {
        pattern
            .trim()
            .parse::<IpNet>()
            .ok()
            .or_else(|| pattern.trim().parse::<IpAddr>().ok().map(IpNet::from))
            .filter(|net| !ipv6_only || matches!(net, IpNet::V6(_)))
    };
    let mut obj = Map::new();

    match rule.kind {
        RuleKind::Domain => {
            obj.insert(
                "domain".to_string(),
                json!([rule.pattern.to_ascii_lowercase()]),
            );
        }
        RuleKind::DomainSuffix => {
            let suffix = rule
                .pattern
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if suffix.is_empty() {
                return unsupported(warnings);
            }
            obj.insert("domain_suffix".to_string(), json!([suffix]));
        }
        RuleKind::DomainKeyword => {
            obj.insert(
                "domain_keyword".to_string(),
                json!([rule.pattern.to_ascii_lowercase()]),
            );
        }
        RuleKind::IpCidr | RuleKind::IpCidr6 | RuleKind::SrcIp => {
            let Some(cidr) = cidr(&rule.pattern, rule.kind == RuleKind::IpCidr6) else {
                return unsupported(warnings);
            };
            let field = if rule.kind == RuleKind::SrcIp {
                "source_ip_cidr"
            } else {
                "ip_cidr"
            };
            obj.insert(field.into(), json!([cidr.to_string()]));
        }
        RuleKind::And | RuleKind::Or | RuleKind::Not => {
            if depth >= 16 {
                return unsupported(warnings);
            }
            let Some(clauses) = parse_logical_rule_clauses(rule) else {
                return unsupported(warnings);
            };
            let mut compiled = Vec::with_capacity(clauses.len());
            for clause in clauses {
                let Some(matcher) = compile_rule_matcher(
                    &clause,
                    opts,
                    registered_rule_sets,
                    rule_sets,
                    warnings,
                    depth + 1,
                ) else {
                    return unsupported(warnings);
                };
                compiled.push(matcher);
            }
            return Some(json!({
                "type": "logical", "mode": if rule.kind == RuleKind::Or { "or" } else { "and" },
                "invert": rule.kind == RuleKind::Not, "rules": compiled
            }));
        }
        RuleKind::DestPort => {
            if let Ok(port @ 1..=u16::MAX) = rule.pattern.parse::<u16>() {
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
        RuleKind::PackageName => {
            let package = rule.pattern.trim();
            if opts.target == CompileTarget::Desktop {
                warnings.push(format!(
                    "L{}: PACKAGE-NAME 仅适用于 Android，桌面端已跳过。",
                    rule.line_number
                ));
                return None;
            }
            if !is_valid_android_package_name(package) {
                warnings.push(format!(
                    "L{}: PACKAGE-NAME 仅支持精确 Android 包名，不支持通配符，已跳过。",
                    rule.line_number
                ));
                return None;
            }
            obj.insert("package_name".to_string(), json!([package]));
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
                let label = sanitize_url_label(pattern);
                warnings.push(format!(
                    "L{}: 远程 {kind} ({label}) 尚未缓存，启动内核时将自动下载并编译。",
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
        _ => return unsupported(warnings),
    }
    Some(Value::Object(obj))
}

#[cfg(test)]
mod profile_upgrade_tests {
    use super::*;
    use surge_conf::parse_surge_conf_raw;

    const PROFILE: &str = r#"
[General]
http-listen = 127.0.0.1:0
socks5-listen = 0
test-timeout = 400
ipv6 = true
encrypted-dns-server = http://unsupported.test, https://dns.example:8443/custom
tun-included-routes = 198.18.0.0/15, 2001:db8::/32
tun-excluded-routes = 10.0.0.0/8
[Host]
pinned.example = 192.0.2.7
*.pinned.example = 192.0.2.8
[Proxy]
Hop = socks5, 203.0.113.9, 1080
VM = vmess, 203.0.113.1, 443, username=61bb9eaa-c04c-455f-b829-fd47552b8f53, encrypt-method=" CHACHA20-IETF-POLY1305 ", ws=true, ws-headers="Host:front.example|Cookie:a=1; b=2|User-Agent:agent,agent (platform)", underlying-proxy=Hop
Invalid = vmess, 203.0.113.4, 443, username=61bb9eaa-c04c-455f-b829-fd47552b8f53, cipher=unsupported
TR = trojan, 203.0.113.2, 443, password=fixture, ws=true, ws-headers=Host:tr.example, underlying-proxy=missing
HY = hysteria2, 203.0.113.3, 443, password=fixture, obfs=salamander, obfs-password=obfuscated, upload-bandwidth=50
[Proxy Group]
Earlier = url-test, Hop, interval=2
Preferred = select, VM
[Rule]
DOMAIN-SUFFIX,domestic.example,DIRECT
DOMAIN-SUFFIX,.,DIRECT
AND,((DOMAIN,example.com),(OR,((DEST-PORT,443),(NOT,((SRC-IP,2001:db8::5)))))),Preferred
OR,((DOMAIN,safe.example),(UNSUPPORTED,example)),DIRECT
IP-CIDR6,2001:db8::2,DIRECT
SRC-IP,not-an-address,DIRECT
FINAL,Preferred
"#;

    #[test]
    fn compiles_dns_hosts_dns_split_routes_logical_rules_and_node_options() {
        let mut config = parse_surge_conf_raw(PROFILE);
        let duplicates = parse_surge_conf_raw(concat!("[Proxy]\n", "VM = vmess, 203.0.113.4, 443, username=61bb9eaa-c04c-455f-b829-fd47552b8f53, underlying-proxy=TR"));
        config.proxies.extend(duplicates.proxies);
        assert_eq!(config.general.test_timeout_secs, 60);
        assert_eq!(
            parse_surge_conf_raw("[General]\ntest-timeout=0")
                .general
                .test_timeout_secs,
            1
        );
        assert_eq!(parse_listen_port(&config.general.http_listen, 6152), 6152);
        assert_eq!(parse_listen_port(&config.general.socks5_listen, 6153), 6153);
        let opts = CompileOptions {
            tun_enabled: true,
            ..Default::default()
        };
        let plan = compile_to_singbox(&config, &opts);
        assert!(plan.warnings.iter().any(|w| w.contains("端口 0")));
        assert!(plan.warnings.iter().any(|w| w.contains("子规则")));
        assert!(plan.warnings.iter().any(|w| w.contains("SrcIp")));
        assert!(plan.warnings.iter().any(|w| w.contains("underlying-proxy")));
        let json = &plan.config_json;
        assert_eq!(json["dns"]["servers"][1]["detour"], "Preferred");
        assert_eq!(json["dns"]["servers"][1]["path"], "/custom");
        assert_eq!(json["dns"]["servers"][1]["server_port"], 8443);
        assert_eq!(
            json["dns"]["servers"][2]["predefined"]["pinned.example"],
            json!(["192.0.2.7"])
        );
        assert_eq!(json["dns"]["rules"][0]["server"], "dns-hosts");
        assert_eq!(
            json["dns"]["rules"][1]["domain_suffix"],
            json!([".pinned.example"])
        );
        assert_eq!(json["dns"]["rules"][1]["action"], "predefined");
        assert_eq!(json["dns"]["rules"][2]["server"], "dns-local");
        assert_eq!(json["dns"]["final"], "dns-remote");
        let tun = json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == "tun-in")
            .unwrap();
        assert_eq!(
            tun["route_address"],
            json!(["198.18.0.0/15", "2001:db8::/32"])
        );
        assert_eq!(tun["route_exclude_address"], json!(["10.0.0.0/8"]));
        let nodes = json["outbounds"].as_array().unwrap();
        let node = |tag| nodes.iter().find(|node| node["tag"] == tag).unwrap();
        assert_eq!(node("VM")["transport"]["headers"]["Host"], "front.example");
        assert_eq!(node("VM")["security"], "chacha20-poly1305");
        assert_eq!(node("VM")["transport"]["headers"]["Cookie"], "a=1; b=2");
        assert_eq!(
            node("VM")["transport"]["headers"]["User-Agent"],
            "agent,agent (platform)"
        );
        assert_eq!(nodes.iter().filter(|node| node["tag"] == "VM").count(), 1);
        assert!(!nodes.iter().any(|node| node["tag"] == "Invalid"));
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("unsupported cipher")));
        assert_eq!(node("VM")["detour"], "Hop");
        assert_eq!(node("TR")["transport"]["headers"]["Host"], "tr.example");
        assert!(node("TR").get("detour").is_none());
        assert_eq!(node("HY")["obfs"]["password"], "obfuscated");
        assert_eq!(node("HY")["up_mbps"], 50);
        assert_eq!(node("Earlier")["interval"], "10s");

        let rules = json["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[2]["ip_is_private"], true);
        assert!(rules
            .iter()
            .all(|rule| rule["domain_suffix"] != json!([""])));
        let resolves: Vec<_> = rules
            .iter()
            .filter(|rule| rule["action"] == "resolve")
            .collect();
        assert_eq!(resolves[0]["domain"], json!(["pinned.example"]));
        assert_eq!(resolves[0]["server"], "dns-hosts");
        assert_eq!(
            resolves[1]["rules"][0]["domain_suffix"],
            json!([".pinned.example"])
        );
        assert_eq!(resolves[2]["server"], "dns-local");
        assert_eq!(resolves[2]["invert"], true);
        let logical = rules
            .iter()
            .find(|rule| rule["type"] == "logical" && rule["outbound"] == "Preferred")
            .unwrap();
        let negated = &logical["rules"][1]["rules"][1];
        assert_eq!(negated["invert"], true);
        assert_eq!(negated["rules"][0]["source_ip_cidr"][0], "2001:db8::5/128");
        assert_eq!(rules.last().unwrap()["ip_cidr"][0], "2001:db8::2/128");
        let direct = compile_to_singbox(
            &config,
            &CompileOptions {
                outbound_mode: OutboundMode::Direct,
                ..opts
            },
        );
        assert_eq!(direct.config_json["dns"]["final"], "dns-local");
        assert_eq!(direct.config_json["dns"]["rules"], json!([]));
    }

    #[test]
    fn dns_detour_skips_rejected_groups_for_global_and_fallback() {
        let config = parse_surge_conf_raw(
            "[Proxy]\nNode = socks5, 203.0.113.1, 1080\n[Proxy Group]\nRejecting = select, REJECT, Node\nWorking = select, Node\n[Rule]\nFINAL,Rejecting"
        );
        for outbound_mode in [OutboundMode::Rule, OutboundMode::Global] {
            let opts = CompileOptions {
                outbound_mode,
                selected_policies: BTreeMap::from([("GLOBAL".into(), "Rejecting".into())]),
                ..Default::default()
            };
            let compiled = compile_to_singbox(&config, &opts);
            assert_eq!(
                compiled.config_json["dns"]["servers"][1]["detour"],
                "Working"
            );
        }
    }

    #[test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    fn real_kernel_checks_dns_and_logical_routes() {
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let plan = compile_to_singbox(&parse_surge_conf_raw(PROFILE), &CompileOptions::default());
        let data = tempfile::tempdir().unwrap();
        let config = data.path().join("candidate.json");
        std::fs::write(&config, serde_json::to_vec(&plan.config_json).unwrap()).unwrap();
        let output = std::process::Command::new(binary)
            .arg("check")
            .arg("-c")
            .arg(config)
            .current_dir(data.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
