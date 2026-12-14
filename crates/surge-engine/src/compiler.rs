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
    is_valid_android_package_name, resolve_policy_chain, GeneralConfig, HostEntry, MitmHostAtom,
    MitmHostRule, MitmPortSpec, ProxyGroup, ProxyGroupKind, ProxyNode, ProxyProtocol, RuleKind,
    SurgeConfig, SurgeRule,
};
use url::Url;

mod common;
mod hysteria2;
mod linux;
#[cfg(test)]
mod protocol_tests;
mod shadowtls;
mod ssh;
mod vless;
#[cfg(test)]
mod vless_tests;
mod wireguard;

pub use linux::{
    compile_linux_profile, compile_linux_server, is_valid_dns_probe_domain,
    validate_linux_server_profile, LanListenEndpoint, LinuxCompatibilityIssue,
    LinuxServerCompileOptions, LinuxValidationReport, LoopbackAuthInbound,
    DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN,
};

use common::{
    check_grpc_mode, compile_grpc, compile_tls, compile_ws, is_standard_uuid, node_error,
    node_message, nonempty_param, parse_positive_duration, required_param, strict_bool_param,
    validate_server, validate_sni, TlsOptions, TlsTransport,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CompileTarget {
    #[default]
    Desktop,
    LinuxServer,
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
    compile(config, opts, None, None)
}

fn compile(
    config: &SurgeConfig,
    opts: &CompileOptions,
    mut issues: Option<&mut linux::Diagnostics>,
    linux_opts: Option<&linux::LinuxServerCompileOptions>,
) -> CompiledSingBoxPlan {
    let linux_server = opts.target == CompileTarget::LinuxServer;
    let strict_linux_m1 = linux_server && linux_opts.is_none();
    let allow_mitm = !linux_server || linux_opts.is_some_and(|o| o.allow_mitm);
    let mitm = opts
        .mitm
        .as_ref()
        .filter(|_| allow_mitm)
        .and_then(|bridge| {
            let effective_cfg = linux_opts.map(|lopts| linux::effective_mitm_config(config, lopts));
            let plan =
                surge_mitm::CompiledMitmPlan::new(effective_cfg.as_ref().unwrap_or(config)).ok()?;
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
    let hosts = HostTable::new(
        &config.hosts,
        opts.outbound_mode != OutboundMode::Direct,
        &mut warnings,
    );

    // 1. Compile Outbound Proxy Nodes
    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints = Vec::new();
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
    let mut occupied_tags: BTreeSet<_> = config
        .proxies
        .iter()
        .map(|node| node.name.clone())
        .chain(group_names.iter().map(|name| (*name).to_owned()))
        .collect();
    let mut compiled_nodes = Vec::new();
    for node in &config.proxies {
        if group_names.contains(node.name.as_str())
            || reserved(&node.name)
            || valid_tags.contains(&node.name)
        {
            continue;
        }
        let inline_tag = shadowtls::uses_inline(node).then(|| {
            let base = format!("__shadowtls::{}", node.name);
            let mut candidate = base.clone();
            for suffix in 2.. {
                if !occupied_tags.contains(&candidate) && !reserved(&candidate) {
                    break;
                }
                candidate = format!("{base}:{suffix}");
            }
            candidate
        });
        match compile_proxy_node(
            node,
            config,
            &hosts,
            &domain_resolver,
            &opts.target,
            inline_tag,
        ) {
            Ok(Some(compiled)) => {
                if compiled.outer_detour_tag != node.name {
                    occupied_tags.insert(compiled.outer_detour_tag.clone());
                }
                compiled_nodes.push((node, compiled.outer_detour_tag));
                valid_tags.insert(node.name.clone());
                match compiled.primary {
                    CompiledPrimary::Outbound(value) => outbounds.push(value),
                    CompiledPrimary::Endpoint(value) => endpoints.push(value),
                }
                outbounds.extend(compiled.companion_outbounds);
                if let Some(issues) = issues.as_deref_mut() {
                    let prefix = node_message(node, "");
                    for warning in &compiled.warnings {
                        issues.warn(
                            node.line_number,
                            warning
                                .strip_prefix(&prefix)
                                .unwrap_or("代理参数受共享编译器限制"),
                        );
                    }
                }
                warnings.extend(compiled.warnings);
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

    apply_node_detours(
        &compiled_nodes,
        &mut outbounds,
        &mut endpoints,
        &valid_tags,
        &mut warnings,
    );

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

    let excluded_dns_tags = dns_detour_exclusions(&outbounds, &valid_tags);
    let primary_detour = primary_dns_detour(
        config,
        opts,
        &valid_tags,
        &excluded_dns_tags,
        &global_default,
    );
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
    if let Some(lopts) = linux_opts {
        let probe_domain = lopts
            .dns_probe_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN);
        let normalized = probe_domain.trim_end_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() {
            // Pin watchdog DNS probe domain strictly to `dns-local` at index 0 so upstream
            // proxy node outages can never cause false watchdog degradation or direct leaks.
            dns_rules.push(json!({
                "domain": [normalized],
                "action": "route",
                "server": "dns-local"
            }));
        }
    }
    let mut static_domains = Vec::new();
    let mut static_suffixes = Vec::new();
    let mut host_aliases = Vec::new();
    if opts.outbound_mode != OutboundMode::Direct {
        let (hosts, wildcard_hosts, aliases) = hosts.into_dns_hosts();
        host_aliases = aliases;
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
            let excluded: Vec<_> = host_aliases
                .iter()
                .filter(|name| name.ends_with(&suffix))
                .collect();
            let mut rule = wildcard_host_match(&[&suffix], &excluded);
            rule["action"] = json!("predefined");
            rule["rcode"] = json!("NOERROR");
            rule["answer"] = json!(records);
            dns_rules.push(rule);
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
    let linux_tun_active =
        linux_server && (opts.tun_enabled || linux_opts.is_some_and(|o| o.gateway_tun_enabled));
    if (opts.tun_enabled || linux_tun_active) && target_validation.is_ok() {
        if matches!(opts.target, CompileTarget::AndroidLibbox { .. }) {
            inbounds.push(compile_android_tun(&config.general, opts));
        } else if linux_server {
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "surgetun0",
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "stack": "system",
                "auto_route": false,
                "auto_redirect": false
            }));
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

    if let Some(lopts) = linux_opts {
        linux::append_server_inbounds(lopts, &mut inbounds);
    }

    // 5. Route Rules & Final Policy
    let mut route_rules: Vec<Value> = Vec::new();
    let server_guard = if let Some(lopts) = linux_opts {
        let (prefix_rules, guard) = linux::build_server_prefix_rules_and_guard(
            config,
            opts,
            lopts,
            linux_tun_active,
            mitm.as_ref().map(|(bridge, _)| *bridge),
        );
        route_rules.extend(prefix_rules);
        Some(guard)
    } else {
        None
    };
    route_rules.push(json!({
        "action": "sniff"
    }));
    route_rules.push(json!({
        "protocol": "dns",
        "action": "hijack-dns"
    }));
    if !linux_server {
        route_rules.push(json!({
            "ip_is_private": true,
            "outbound": "DIRECT"
        }));
    }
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
        let mut excluded_inbounds = vec!["mitm-in"];
        if let Some(lopts) = linux_opts {
            if lopts.internal_fetch_listen.is_some() {
                excluded_inbounds.push("internal-fetch-in");
            }
            if lopts.gateway_dns_listen.is_some() {
                excluded_inbounds.push("gateway-dns-in");
            }
        }
        route_rules.extend(compile_mitm_rules(plan, &excluded_inbounds));
    }

    let has_internal_fetch = linux_opts.is_some_and(|o| o.internal_fetch_listen.is_some());
    if !static_domains.is_empty() {
        let mut exact = if has_internal_fetch {
            json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    { "inbound": ["internal-fetch-in"], "invert": true },
                    { "domain": &static_domains }
                ],
                "action": "resolve",
                "server": "dns-hosts"
            })
        } else {
            json!({
                "domain": &static_domains, "action": "resolve", "server": "dns-hosts"
            })
        };
        if !config.general.ipv6 {
            exact["strategy"] = json!("ipv4_only");
        }
        route_rules.push(exact);
    }
    if !static_suffixes.is_empty() {
        // Wildcard answers come from predefined DNS rules. The hosts transport uses exact keys.
        let excluded: Vec<_> = static_domains.iter().chain(&host_aliases).collect();
        let suffixes: Vec<_> = static_suffixes.iter().collect();
        let mut wildcard = wildcard_host_match(&suffixes, &excluded);
        if has_internal_fetch {
            if wildcard["type"] == "logical" && wildcard["mode"] == "and" {
                if let Some(arr) = wildcard["rules"].as_array_mut() {
                    arr.insert(
                        0,
                        json!({ "inbound": ["internal-fetch-in"], "invert": true }),
                    );
                }
            } else {
                wildcard = json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        { "inbound": ["internal-fetch-in"], "invert": true },
                        wildcard
                    ]
                });
            }
        }
        wildcard["action"] = json!("resolve");
        if !config.general.ipv6 {
            wildcard["strategy"] = json!("ipv4_only");
        }
        route_rules.push(wildcard);
    }
    if (!static_domains.is_empty() || !static_suffixes.is_empty()) && server_guard.is_some() {
        route_rules.extend(server_guard.as_ref().unwrap().post_resolve_guard_rules());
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
                let network = if linux_server {
                    json!(["tcp", "udp", "icmp"])
                } else {
                    json!(["tcp", "udp"])
                };
                route_rules.push(json!({"network": network, "action": "reject"}));
            }
        }
        OutboundMode::Rule => {
            for rule in &config.rules {
                if rule.kind == RuleKind::Final {
                    if resolve_policy_chain(config, &rule.policy, &opts.selected_policies)
                        .last()
                        .is_some_and(|leaf| is_reject_policy(leaf))
                    {
                        let network = if linux_server {
                            json!(["tcp", "udp", "icmp"])
                        } else {
                            json!(["tcp", "udp"])
                        };
                        route_rules.push(json!({"network": network, "action": "reject"}));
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
                    strict_linux_m1,
                    &mut registered_rule_sets,
                    &mut rule_sets,
                    &mut warnings,
                ) {
                    if !dns_resolve_inserted && rule_needs_dns_resolve(rule, 0) {
                        // In sing-box 1.12+, IP/GEOIP rules only match domain connections after
                        // an explicit `action: "resolve"` rule runs. Inserting it right before
                        // the first GEOIP / resolving IP-CIDR preserves Surge's domain-first
                        // evaluation with zero DNS pollution for domain rules above.
                        route_rules.push(build_dns_local_resolve_rule(
                            &static_domains,
                            &static_suffixes,
                            &host_aliases,
                            config.general.ipv6,
                            None,
                            has_internal_fetch,
                        ));
                        if let Some(ref guard) = server_guard {
                            route_rules.extend(guard.post_resolve_guard_rules());
                        }
                        dns_resolve_inserted = true;
                    } else if !dns_resolve_inserted
                        && server_guard.is_some()
                        && !should_reject
                        && (target_outbound.as_deref() == Some("DIRECT")
                            || leaf.eq_ignore_ascii_case("DIRECT")
                            || policy_can_auto_direct(
                                config,
                                &rule.policy,
                                &opts.selected_policies,
                                Some(&global_default),
                                Some(&valid_tags),
                            ))
                        && rule_can_match_unresolved_domain(rule)
                    {
                        let mut matcher = compiled_rule.clone();
                        if let Some(obj) = matcher.as_object_mut() {
                            obj.remove("outbound");
                        }
                        if !matcher.as_object().is_none_or(Map::is_empty) {
                            route_rules.push(build_dns_local_resolve_rule(
                                &static_domains,
                                &static_suffixes,
                                &host_aliases,
                                config.general.ipv6,
                                Some(matcher),
                                has_internal_fetch,
                            ));
                            route_rules
                                .extend(server_guard.as_ref().unwrap().post_resolve_guard_rules());
                        }
                    }
                    route_rules.push(compiled_rule);
                } else if let Some(issues) = issues.as_deref_mut() {
                    issues.error(rule.line_number, "规则或子规则无法编译");
                }
            }
        }
    }

    if !dns_resolve_inserted {
        if let Some(ref guard) = server_guard {
            let final_is_direct = final_outbound == "DIRECT"
                || (opts.outbound_mode == OutboundMode::Global
                    && (resolve_policy_chain(config, &global_default, &opts.selected_policies)
                        .last()
                        .is_some_and(|leaf| leaf.eq_ignore_ascii_case("DIRECT"))
                        || policy_can_auto_direct(
                            config,
                            &global_default,
                            &opts.selected_policies,
                            Some(&global_default),
                            Some(&valid_tags),
                        )))
                || (opts.outbound_mode == OutboundMode::Rule
                    && (resolve_policy_chain(config, &final_outbound, &opts.selected_policies)
                        .last()
                        .is_some_and(|leaf| leaf.eq_ignore_ascii_case("DIRECT"))
                        || policy_can_auto_direct(
                            config,
                            &final_outbound,
                            &opts.selected_policies,
                            Some(&global_default),
                            Some(&valid_tags),
                        )));
            if final_is_direct {
                route_rules.push(build_dns_local_resolve_rule(
                    &static_domains,
                    &static_suffixes,
                    &host_aliases,
                    config.general.ipv6,
                    None,
                    has_internal_fetch,
                ));
                route_rules.extend(guard.post_resolve_guard_rules());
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
                strict_linux_m1,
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
        CompileTarget::LinuxServer => (false, false),
        CompileTarget::AndroidLibbox { find_process, .. } => (false, *find_process),
    };
    route_obj.insert(
        "auto_detect_interface".to_string(),
        json!(auto_detect_interface),
    );
    route_obj.insert("find_process".to_string(), json!(find_process));
    if linux_tun_active {
        route_obj.insert("default_mark".to_string(), json!(0x5355));
    }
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

    let mut config_json = json!({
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
    if !endpoints.is_empty() {
        config_json["endpoints"] = json!(endpoints);
    }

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

fn dns_detour_exclusions<'a>(
    outbounds: &'a [Value],
    valid_tags: &BTreeSet<String>,
) -> BTreeSet<&'a str> {
    let mut excluded: BTreeSet<_> = outbounds
        .iter()
        .filter(|outbound| outbound["type"] == "shadowtls")
        .filter_map(|outbound| outbound["tag"].as_str())
        .filter(|tag| valid_tags.contains(*tag))
        .collect();
    while !excluded.is_empty() {
        let previous = excluded.len();
        for outbound in outbounds {
            // Groups can change their active member without recompiling the DNS detour.
            let reaches_shadowtls = outbound["outbounds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|tag| excluded.contains(tag));
            if reaches_shadowtls {
                excluded.insert(outbound["tag"].as_str().unwrap());
            }
        }
        if excluded.len() == previous {
            break;
        }
    }
    excluded
}

fn primary_dns_detour<'a>(
    config: &'a SurgeConfig,
    opts: &CompileOptions,
    valid_tags: &BTreeSet<String>,
    excluded_dns_tags: &BTreeSet<&str>,
    global_default: &'a str,
) -> Option<&'a str> {
    let is_proxy = |policy: &str| {
        valid_tags.contains(policy)
            && !excluded_dns_tags.contains(policy)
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

fn wildcard_host_match(suffixes: &[&String], excluded: &[&String]) -> Value {
    if excluded.is_empty() {
        json!({ "domain_suffix": suffixes })
    } else {
        json!({
            "type": "logical", "mode": "and",
            "rules": [
                { "domain_suffix": suffixes },
                { "domain": excluded, "invert": true }
            ]
        })
    }
}

/// Returns `true` when `tag` resolves directly to `DIRECT` or can automatically fail over to
/// `DIRECT` at runtime via a `url-test` / `fallback` / `smart` proxy group (including nested
/// references and currently active selector choices). Guards against policy cycles via `visited`.
pub(crate) fn policy_can_auto_direct(
    config: &SurgeConfig,
    tag: &str,
    selected_policies: &BTreeMap<String, String>,
    global_default: Option<&str>,
    compiled_tags: Option<&BTreeSet<String>>,
) -> bool {
    let is_compiled = |candidate: &str| {
        compiled_tags
            .is_none_or(|tags| candidate.eq_ignore_ascii_case("DIRECT") || tags.contains(candidate))
    };
    let mut visited = BTreeSet::new();
    let mut pending = vec![canonical_policy_tag(tag).to_owned()];
    while let Some(current) = pending.pop() {
        if current.eq_ignore_ascii_case("DIRECT") {
            return true;
        }
        if is_reject_policy(&current) || !visited.insert(current.clone()) {
            continue;
        }
        if current == "GLOBAL" {
            let choice = selected_policies
                .get("GLOBAL")
                .map(|value| canonical_policy_tag(value))
                .filter(|candidate| is_compiled(candidate))
                .or(global_default)
                .unwrap_or("DIRECT");
            pending.push(choice.to_owned());
            continue;
        }
        let Some(group) = config.proxy_groups.iter().find(|g| g.name == current) else {
            if !is_compiled(&current) {
                return true;
            }
            continue;
        };
        let compiled_members: Vec<&str> = group
            .proxies
            .iter()
            .map(|member| canonical_policy_tag(member))
            .filter(|member| is_compiled(member))
            .collect();
        if compiled_members.is_empty() {
            return true;
        }
        if matches!(
            group.kind,
            ProxyGroupKind::UrlTest | ProxyGroupKind::Fallback | ProxyGroupKind::Smart
        ) {
            for member in compiled_members {
                pending.push(member.to_owned());
            }
        } else {
            let active = selected_policies
                .get(&group.name)
                .map(|choice| canonical_policy_tag(choice))
                .filter(|choice| compiled_members.contains(choice))
                .or_else(|| compiled_members.first().copied())
                .unwrap_or("DIRECT");
            pending.push(active.to_owned());
        }
    }
    false
}

fn rule_can_match_unresolved_domain(rule: &SurgeRule) -> bool {
    !matches!(
        rule.kind,
        RuleKind::IpCidr | RuleKind::IpCidr6 | RuleKind::GeoIp
    ) || !rule.no_resolve
}

fn build_dns_local_resolve_rule(
    static_domains: &[String],
    static_suffixes: &[String],
    host_aliases: &[String],
    ipv6: bool,
    extra_matcher: Option<Value>,
    exclude_internal_fetch: bool,
) -> Value {
    let has_static_hosts = !static_domains.is_empty() || !static_suffixes.is_empty();
    let host_exclusion = if has_static_hosts {
        let alias_exclusions: Vec<_> = host_aliases
            .iter()
            .filter(|name| static_suffixes.iter().any(|suffix| name.ends_with(suffix)))
            .collect();
        let excl = if !static_suffixes.is_empty() && !alias_exclusions.is_empty() {
            let suffixes: Vec<_> = static_suffixes.iter().collect();
            let wildcard = wildcard_host_match(&suffixes, &alias_exclusions);
            if static_domains.is_empty() {
                let mut rule = wildcard;
                rule["invert"] = json!(true);
                rule
            } else {
                json!({
                    "type": "logical",
                    "mode": "or",
                    "invert": true,
                    "rules": [
                        { "domain": static_domains },
                        wildcard
                    ]
                })
            }
        } else {
            let mut rule = json!({});
            if !static_domains.is_empty() {
                rule["domain"] = json!(static_domains);
            }
            if !static_suffixes.is_empty() {
                rule["domain_suffix"] = json!(static_suffixes);
            }
            rule["invert"] = json!(true);
            rule
        };
        Some(excl)
    } else {
        None
    };

    let mut resolve = if exclude_internal_fetch {
        let mut rules = vec![json!({ "inbound": ["internal-fetch-in"], "invert": true })];
        if let Some(excl) = host_exclusion {
            rules.push(excl);
        }
        if let Some(matcher) = extra_matcher {
            rules.push(matcher);
        }
        json!({
            "type": "logical",
            "mode": "and",
            "rules": rules
        })
    } else {
        match (host_exclusion, extra_matcher) {
            (Some(excl), Some(matcher)) => json!({
                "type": "logical",
                "mode": "and",
                "rules": [excl, matcher]
            }),
            (Some(excl), None) => excl,
            (None, Some(matcher)) => matcher,
            (None, None) => json!({}),
        }
    };
    resolve["action"] = json!("resolve");
    resolve["server"] = json!("dns-local");
    if !ipv6 {
        resolve["strategy"] = json!("ipv4_only");
    }
    resolve
}

enum HostValue {
    Static(Vec<IpAddr>),
    Alias(String),
}

#[derive(Default)]
struct HostTable {
    exact: BTreeMap<String, HostValue>,
    wildcards: BTreeMap<String, HostValue>,
}

impl HostTable {
    fn new(entries: &[HostEntry], warn_invalid: bool, warnings: &mut Vec<String>) -> Self {
        let mut table = Self::default();
        for host in entries {
            let raw = host.value.trim();
            let value = raw
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(raw);
            if value
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("server:"))
            {
                continue;
            }
            let pattern = host.pattern.trim_end_matches('.').to_ascii_lowercase();
            let (name, entries) = match pattern.strip_prefix("*.") {
                Some(suffix) => (suffix, &mut table.wildcards),
                None => (pattern.as_str(), &mut table.exact),
            };
            let addresses: Vec<IpAddr> = value
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter_map(|address| address.parse().ok())
                .collect();
            let mapping = if !addresses.is_empty() {
                Some(HostValue::Static(addresses))
            } else if is_host_domain(value) {
                Some(HostValue::Alias(value.to_string()))
            } else {
                None
            };
            if let Some(mapping) = mapping.filter(|_| is_host_domain(name)) {
                entries.insert(name.to_string(), mapping);
            } else if warn_invalid {
                warnings.push(format!(
                    "L{}: [Host] 需要有效的域名或通配符，以及静态 IP 或域名别名。",
                    host.line_number
                ));
            }
        }
        table
    }

    fn lookup(&self, name: &str) -> Option<&HostValue> {
        if let Some(value) = self.exact.get(name) {
            return Some(value);
        }
        // Surge wildcard mappings include the apex. Try the most specific suffix first.
        let mut suffix = name;
        loop {
            if let Some(value) = self.wildcards.get(suffix) {
                return Some(value);
            }
            suffix = suffix.split_once('.')?.1;
        }
    }

    fn resolve(
        &self,
        node: &ProxyNode,
        server: &str,
        ipv6: bool,
        warnings: &mut Vec<String>,
    ) -> Option<String> {
        if is_ip_literal(server) {
            return None;
        }
        let mut current = server;
        let mut seen = BTreeSet::new();
        for depth in 0..=8 {
            let name = current.trim_end_matches('.').to_ascii_lowercase();
            let Some(mapping) = self.lookup(&name) else {
                return (depth != 0).then(|| current.to_string());
            };
            let warning = if !seen.insert(name) {
                "[Host] 别名解析检测到循环，已回退到原始 server。"
            } else {
                match mapping {
                    HostValue::Alias(_) if depth == 8 => {
                        "[Host] 别名解析超过 8 层，已回退到原始 server。"
                    }
                    HostValue::Alias(next) => {
                        current = next;
                        continue;
                    }
                    HostValue::Static(addresses) => {
                        if let Some(ip) = addresses.iter().find(|ip| ipv6 || ip.is_ipv4()) {
                            return Some(ip.to_string());
                        }
                        "[Host] 静态映射仅包含 IPv6 地址，已回退到原始 server。"
                    }
                }
            };
            warnings.push(node_message(node, warning));
            return None;
        }
        unreachable!("depth limit is checked before following an alias")
    }

    fn into_dns_hosts(self) -> (DnsHostMap, Vec<(String, Vec<IpAddr>)>, Vec<String>) {
        let mut exact = DnsHostMap::new();
        let mut aliases = BTreeSet::new();
        for (name, value) in self.exact {
            match value {
                HostValue::Static(addresses) => {
                    exact.insert(name, addresses);
                }
                HostValue::Alias(_) => {
                    aliases.insert(name);
                }
            }
        }
        let mut wildcards: Vec<_> = self
            .wildcards
            .into_iter()
            .filter_map(static_host)
            .map(|(suffix, ips)| {
                if !aliases.contains(&suffix) {
                    exact.entry(suffix.clone()).or_insert_with(|| ips.clone());
                }
                (format!(".{suffix}"), ips)
            })
            .collect();
        wildcards.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        (exact, wildcards, aliases.into_iter().collect())
    }
}

fn static_host((name, value): (String, HostValue)) -> Option<(String, Vec<IpAddr>)> {
    match value {
        HostValue::Static(addresses) => Some((name, addresses)),
        HostValue::Alias(_) => None,
    }
}

fn is_host_domain(value: &str) -> bool {
    let value = value.trim_end_matches('.');
    let last = value.rsplit('.').next().unwrap_or_default();
    !last.bytes().all(|b| b.is_ascii_digit())
        && value.split('.').all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        })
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

fn compile_mitm_rules(
    plan: &surge_mitm::CompiledMitmPlan,
    excluded_inbounds: &[&str],
) -> Vec<Value> {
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
            json!({ "inbound": excluded_inbounds, "invert": true }),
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

enum CompiledPrimary {
    Outbound(Value),
    Endpoint(Value),
}

struct CompiledProxy {
    primary: CompiledPrimary,
    companion_outbounds: Vec<Value>,
    outer_detour_tag: String,
    warnings: Vec<String>,
}

fn compile_proxy_node(
    node: &ProxyNode,
    config: &SurgeConfig,
    hosts: &HostTable,
    domain_resolver: &Value,
    target: &CompileTarget,
    inline_tag: Option<String>,
) -> Result<Option<CompiledProxy>, String> {
    let mut warnings = Vec::new();
    let mut companion_outbounds = Vec::new();
    if inline_tag.is_some() {
        shadowtls::validate_inner(node)?;
    }
    let primary = match &node.protocol {
        ProxyProtocol::Direct | ProxyProtocol::Reject => return Ok(None),
        ProxyProtocol::WireGuard => CompiledPrimary::Endpoint(wireguard::compile(
            node,
            config,
            hosts,
            domain_resolver,
            &mut warnings,
        )?),
        ProxyProtocol::Unsupported(_) => {
            return Err(node_error(node, "当前编译器不支持该协议。"));
        }
        ProxyProtocol::External => {
            return Err(node_error(node, "当前编译器尚未启用该协议。"));
        }
        protocol => {
            let mut outbound = match protocol {
                ProxyProtocol::Vless => vless::compile(node, target, &mut warnings)?,
                ProxyProtocol::Hysteria2 => hysteria2::compile(node, &mut warnings)?,
                ProxyProtocol::ShadowTls => shadowtls::compile(node, &mut warnings)?,
                ProxyProtocol::Ssh => ssh::compile(node, config, &mut warnings)?,
                _ => compile_standard_node(node, target, &mut warnings)?,
            };
            let mut server_replaced = inline_tag.is_some();
            let outer = if let Some(tag) = &inline_tag {
                companion_outbounds.push(shadowtls::compile_inline(
                    node,
                    &mut outbound,
                    tag,
                    &mut warnings,
                )?);
                companion_outbounds.last_mut().unwrap()
            } else {
                &mut outbound
            };
            if let Some(server) = outer["server"].as_str() {
                // TLS was compiled with the original server name.
                if let Some(resolved) =
                    hosts.resolve(node, server, config.general.ipv6, &mut warnings)
                {
                    server_replaced = true;
                    outer["server"] = json!(resolved);
                }
                if outer["server"]
                    .as_str()
                    .is_some_and(|server| !is_ip_literal(server))
                {
                    outer["domain_resolver"] = domain_resolver.clone();
                }
            }
            if server_replaced
                && matches!(node.protocol, ProxyProtocol::VMess | ProxyProtocol::Vless)
                && outbound.get("tls").is_none()
                && !is_ip_literal(node.server.trim())
            {
                preserve_transport_host(&mut outbound, node.server.trim());
            }
            CompiledPrimary::Outbound(outbound)
        }
    };
    Ok(Some(CompiledProxy {
        primary,
        companion_outbounds,
        outer_detour_tag: inline_tag.unwrap_or_else(|| node.name.clone()),
        warnings,
    }))
}

fn preserve_transport_host(outbound: &mut Value, server: &str) {
    let Some(transport) = outbound.get_mut("transport") else {
        return;
    };
    match transport["type"].as_str() {
        Some("ws") => {
            let explicit_host = transport["headers"]
                .as_object()
                .is_some_and(|headers| headers.keys().any(|key| key.eq_ignore_ascii_case("host")));
            if !explicit_host {
                transport["headers"]["Host"] = json!(server);
            }
        }
        Some("httpupgrade") if transport.get("host").is_none() => {
            transport["host"] = json!(server);
        }
        _ => {}
    }
}

fn compile_standard_node(
    node: &ProxyNode,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let server = validate_server(node, true)?;
    let mut outbound = json!({
        "tag": node.name,
        "server": server,
        "server_port": node.port,
    });
    match node.protocol {
        ProxyProtocol::Shadowsocks => compile_shadowsocks(node, &mut outbound)?,
        ProxyProtocol::Trojan | ProxyProtocol::VMess => {
            compile_trojan_or_vmess(node, server, &mut outbound, target, warnings)?;
        }
        ProxyProtocol::Tuic => compile_tuic(node, server, &mut outbound, warnings)?,
        ProxyProtocol::Http | ProxyProtocol::Https => {
            outbound["type"] = json!("http");
            add_proxy_credentials(node, &mut outbound);
            let tls_enabled =
                node.protocol == ProxyProtocol::Https || strict_bool_param(node, "tls", false)?;
            if let Some(tls) = compile_tls(
                node,
                validate_sni(node, server)?,
                TlsOptions {
                    enabled: tls_enabled,
                    ..Default::default()
                },
                warnings,
            )? {
                outbound["tls"] = tls;
            }
        }
        ProxyProtocol::Socks5 | ProxyProtocol::Socks5Tls => {
            if node.protocol == ProxyProtocol::Socks5Tls || strict_bool_param(node, "tls", false)? {
                return Err(node_error(node, "当前 sing-box 的 SOCKS5 出站不支持 TLS。"));
            }
            outbound["type"] = json!("socks");
            outbound["version"] = json!("5");
            add_proxy_credentials(node, &mut outbound);
        }
        ProxyProtocol::AnyTls => compile_anytls(node, server, &mut outbound, warnings)?,
        _ => unreachable!("protocol compiled separately"),
    }
    if matches!(
        node.protocol,
        ProxyProtocol::Shadowsocks
            | ProxyProtocol::Trojan
            | ProxyProtocol::VMess
            | ProxyProtocol::Tuic
            | ProxyProtocol::Socks5
    ) && !strict_bool_param(node, "udp-relay", true)?
    {
        outbound["network"] = json!("tcp");
    }
    Ok(outbound)
}

fn add_proxy_credentials(node: &ProxyNode, outbound: &mut Value) {
    for key in ["username", "password"] {
        if let Some(value) = node.params.get(key) {
            outbound[key] = json!(value);
        }
    }
}

fn compile_shadowsocks(node: &ProxyNode, outbound: &mut Value) -> Result<(), String> {
    outbound["type"] = json!("shadowsocks");
    outbound["method"] = json!(required_param(node, "encrypt-method")?.trim());
    outbound["password"] = json!(required_param(node, "password")?);
    if let Some(mode) = nonempty_param(node, "obfs") {
        let mode = mode.to_ascii_lowercase();
        match mode.as_str() {
            "none" => {}
            "http" | "tls" => {
                let mut opts = vec![format!("obfs={mode}")];
                for key in ["obfs-host", "obfs-uri"] {
                    if let Some(value) = nonempty_param(node, key) {
                        opts.push(format!("{key}={value}"));
                    }
                }
                outbound["plugin"] = json!("obfs-local");
                outbound["plugin_opts"] = json!(opts.join(";"));
            }
            _ => return Err(node_error(node, "obfs 指定了不支持的混淆类型。")),
        }
    }
    Ok(())
}

fn validate_outbound_uuid(node: &ProxyNode, value: &str) -> Result<String, String> {
    if !is_standard_uuid(value) || value == "00000000-0000-0000-0000-000000000000" {
        return Err(node_error(node, "uuid 必须为带连字符的标准非全零 UUID。"));
    }
    Ok(value.to_ascii_lowercase())
}

fn compile_trojan_or_vmess(
    node: &ProxyNode,
    server: &str,
    outbound: &mut Value,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let trojan = node.protocol == ProxyProtocol::Trojan;
    let tls_enabled = trojan || strict_bool_param(node, "tls", false)?;
    if trojan {
        outbound["type"] = json!("trojan");
        outbound["password"] = json!(required_param(node, "password")?);
    } else {
        let uuid = node
            .params
            .get("username")
            .or_else(|| node.params.get("uuid"))
            .ok_or_else(|| node_error(node, "缺少 username 或 uuid。"))?;
        outbound["type"] = json!("vmess");
        outbound["uuid"] = json!(validate_outbound_uuid(node, uuid)?);
        outbound["alter_id"] = json!(u8::from(!strict_bool_param(node, "vmess-aead", true)?));
        let cipher = node
            .params
            .get("encrypt-method")
            .or_else(|| node.params.get("cipher"))
            .or_else(|| node.params.get("security"))
            .map_or("", |value| value.trim())
            .to_ascii_lowercase();
        let security = match cipher.as_str() {
            "" => "auto",
            "chacha20-ietf-poly1305" => "chacha20-poly1305",
            "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-ctr" => {
                &cipher
            }
            _ => return Err(node_error(node, "unsupported cipher (encrypt-method)。")),
        };
        outbound["security"] = json!(security);
    }

    let ws = strict_bool_param(node, "ws", false)?;
    let http_upgrade = strict_bool_param(node, "ws-http-upgrade", false)?;
    let grpc = strict_bool_param(node, "grpc", false)?;
    if http_upgrade && !ws {
        return Err(node_error(node, "ws-http-upgrade 需要启用 ws。"));
    }
    if ws && grpc {
        return Err(node_error(node, "ws 和 grpc 互斥。"));
    }
    check_grpc_mode(node, grpc, warnings)?;
    let sni = validate_sni(node, server)?;
    if let Some(tls) = compile_tls(
        node,
        sni,
        TlsOptions {
            enabled: tls_enabled,
            grpc,
            ..Default::default()
        },
        warnings,
    )? {
        outbound["tls"] = tls;
    }
    if ws {
        outbound["transport"] = compile_ws(node, http_upgrade)?;
    } else if grpc {
        outbound["transport"] = compile_grpc(node, sni, target, tls_enabled, trojan, warnings)?;
    }
    Ok(())
}

fn compile_tuic(
    node: &ProxyNode,
    server: &str,
    outbound: &mut Value,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let uuid = node
        .params
        .get("uuid")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            node_error(
                node,
                "TUIC v5 需要 uuid，当前编译器不支持仅使用 token 的 TUIC v4。",
            )
        })?;
    outbound["type"] = json!("tuic");
    outbound["uuid"] = json!(validate_outbound_uuid(node, uuid)?);
    if let Some(password) = node
        .params
        .get("password")
        .or_else(|| node.params.get("token"))
    {
        outbound["password"] = json!(password);
    }
    let congestion = node
        .params
        .get("congestion-controller")
        .map_or("bbr", |value| value.trim())
        .to_ascii_lowercase();
    let congestion = match congestion.as_str() {
        "bbr" | "cubic" => congestion.as_str(),
        "new-reno" | "new_reno" => "new_reno",
        _ => return Err(node_error(node, "congestion-controller 无效。")),
    };
    outbound["congestion_control"] = json!(congestion);
    if let Some(mode) = node.params.get("udp-relay-mode") {
        let mode = mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "native" | "quic") {
            return Err(node_error(node, "udp-relay-mode 无效。"));
        }
        outbound["udp_relay_mode"] = json!(mode);
    }
    if node.params.contains_key("reduce-rtt") {
        outbound["zero_rtt_handshake"] = json!(strict_bool_param(node, "reduce-rtt", false)?);
    }
    if let Some(heartbeat) = node.params.get("heartbeat") {
        outbound["heartbeat"] = json!(parse_positive_duration(node, "heartbeat", heartbeat)?.0);
    }
    let sni = validate_sni(node, server)?;
    if let Some(tls) = compile_tls(
        node,
        sni,
        TlsOptions {
            transport: TlsTransport::Quic,
            ..Default::default()
        },
        warnings,
    )? {
        outbound["tls"] = tls;
    }
    Ok(())
}

fn compile_anytls(
    node: &ProxyNode,
    server: &str,
    outbound: &mut Value,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    outbound["type"] = json!("anytls");
    outbound["password"] = json!(required_param(node, "password")?);
    for (key, field) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
    ] {
        if let Some(value) = node.params.get(key) {
            outbound[field] = json!(parse_positive_duration(node, key, value)?.0);
        }
    }
    if let Some(value) = node.params.get("min-idle-session") {
        let value = value.trim();
        let minimum = value
            .parse::<u16>()
            .ok()
            .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| node_error(node, "min-idle-session 必须为 0 到 65535 的整数。"))?;
        outbound["min_idle_session"] = json!(minimum);
    }
    let sni = validate_sni(node, server)?;
    if let Some(tls) = compile_tls(node, sni, TlsOptions::default(), warnings)? {
        outbound["tls"] = tls;
    }
    if !strict_bool_param(node, "udp-relay", true)? {
        warnings.push(node_message(
            node,
            "当前 sing-box 的 AnyTLS 出站已忽略 udp-relay=false。",
        ));
    }
    Ok(())
}

fn apply_node_detours(
    nodes: &[(&ProxyNode, String)],
    outbounds: &mut [Value],
    endpoints: &mut [Value],
    tags: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let mut by_tag: BTreeMap<_, _> = outbounds
        .iter_mut()
        .chain(endpoints)
        .filter_map(|item| Some((item["tag"].as_str()?.to_owned(), item)))
        .collect();
    for (node, outer_tag) in nodes {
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
        let mut pending = vec![target];
        let mut visited = BTreeSet::new();
        let mut cyclic = false;
        while let Some(tag) = pending.pop() {
            if tag == outer_tag {
                cyclic = true;
                break;
            }
            if !visited.insert(tag) {
                continue;
            }
            if let Some(item) = by_tag.get(tag) {
                if let Some(detour) = item["detour"].as_str() {
                    pending.push(detour);
                }
                if let Some(members) = item["outbounds"].as_array() {
                    pending.extend(members.iter().filter_map(Value::as_str));
                }
            }
        }
        if !tags.contains(target) || cyclic {
            warnings.push(node_message(
                node,
                "underlying-proxy 无效或形成循环，已跳过该参数。",
            ));
        } else {
            by_tag.get_mut(outer_tag).unwrap()["detour"] = json!(target);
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
    strict_linux_m1: bool,
    registered_rule_sets: &mut BTreeSet<String>,
    rule_sets: &mut Vec<Value>,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let checkpoint = rule_sets.len();
    let matcher = compile_rule_matcher(
        rule,
        opts,
        strict_linux_m1,
        registered_rule_sets,
        rule_sets,
        warnings,
        0,
    );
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
    strict_linux_m1: bool,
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
                    strict_linux_m1,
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
            if strict_linux_m1 {
                return unsupported(warnings);
            }
            if opts.target == CompileTarget::LinuxServer {
                warnings.push(format!(
                    "L{}: Linux Server 转发流量无法识别远端进程，已跳过 PROCESS-NAME 规则。",
                    rule.line_number
                ));
                return None;
            }
            obj.insert("process_name".to_string(), json!([rule.pattern]));
        }
        RuleKind::ProcessPath => {
            if strict_linux_m1 {
                return unsupported(warnings);
            }
            if opts.target == CompileTarget::LinuxServer {
                warnings.push(format!(
                    "L{}: Linux Server 转发流量无法识别远端进程，已跳过 PROCESS-PATH 规则。",
                    rule.line_number
                ));
                return None;
            }
            obj.insert("process_path".to_string(), json!([rule.pattern]));
        }
        RuleKind::PackageName => {
            let package = rule.pattern.trim();
            if strict_linux_m1 {
                return unsupported(warnings);
            }
            if opts.target == CompileTarget::LinuxServer {
                warnings.push(format!(
                    "L{}: PACKAGE-NAME 仅适用于 Android，Linux Server 已跳过。",
                    rule.line_number
                ));
                return None;
            }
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
            } else if strict_linux_m1 {
                return unsupported(warnings);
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
            if strict_linux_m1 {
                return unsupported(warnings);
            }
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
