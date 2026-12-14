use super::{
    canonical_policy_tag, compile, encrypted_dns, is_host_domain, is_reject_policy, shadowtls,
    CompileOptions, CompileTarget, CompiledSingBoxPlan, MitmCompileBridge, OutboundMode,
};
use anyhow::{ensure, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use surge_conf::parser::parse_logical_rule_clauses;
use surge_conf::{
    parse_surge_conf_raw, resolve_policy_chain, split_surge_csv, wireguard_section_name,
    DiagnosticSeverity, MapLocalDataType, ProxyGroupKind, ProxyNode, ProxyProtocol, RuleKind,
    ScriptKind, SurgeConfig, SurgeRule,
};
use url::Url;

pub const DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN: &str = "watchdog.surge.invalid";

const NON_PUBLIC_INTERNAL_FETCH_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

const CLIENT_BLOCKED_DEST_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "::/128",
    "::1/128",
    "::ffff:0.0.0.0/104",
    "::ffff:127.0.0.0/104",
    "169.254.0.0/16",
    "::ffff:169.254.0.0/112",
    "100.100.100.200/32",
    "::ffff:100.100.100.200/128",
    "fe80::/10",
];

/// Validates a custom watchdog DNS probe domain (standard dot-separated DNS labels, <= 253 bytes).
pub fn is_valid_dns_probe_domain(domain: &str) -> bool {
    let normalized = domain.trim().trim_end_matches('.');
    !normalized.is_empty()
        && normalized.len() <= 253
        && normalized.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LanListenEndpoint {
    pub listen: String,
    pub port: u16,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoopbackAuthInbound {
    pub listen: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for LoopbackAuthInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackAuthInbound")
            .field("listen", &self.listen)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxServerCompileOptions {
    /// Enable `surgetun0` for LAN bypass gateway forwarding (independent of local TUN).
    pub gateway_tun_enabled: bool,
    /// Optional internal DNS inbound (`gateway-dns-in`, e.g. `<lan_ip>:1053`).
    pub gateway_dns_listen: Option<LanListenEndpoint>,
    /// Optional LAN explicit HTTP+SOCKS5 proxy (`lan-mixed-in`).
    pub lan_mixed_listen: Option<LanListenEndpoint>,
    /// Optional LAN explicit SOCKS5 proxy (`lan-socks-in`).
    pub lan_socks_listen: Option<LanListenEndpoint>,
    /// Optional authenticated loopback proxy (`internal-fetch-in`, e.g. `127.0.0.1:6154`).
    pub internal_fetch_listen: Option<LoopbackAuthInbound>,
    /// Additional host/management service ports (e.g. `webui_port`) blocked when client
    /// traffic targets loopback/unspecified/host CIDRs (`mgmt_target_cidrs`), without blocking
    /// public destinations.
    pub blocked_internal_ports: Vec<u16>,
    /// Additional host/internal CIDRs blocked from `internal-fetch-in` and scoped client
    /// management-port access.
    pub blocked_internal_cidrs: Vec<String>,
    /// Trusted root directory inside which all `remote_rule_sets` and `local_geoip_cn_srs` paths must reside.
    pub trusted_ruleset_dir: Option<PathBuf>,
    /// Allow `[MITM]` / rewrite / inline `[Map Local]` / QuickJS `[Script]` bridge when `CompileOptions::mitm` is provided.
    pub allow_mitm: bool,
    /// Redact `internal_fetch_listen` credentials in compiled JSON preview.
    pub redact_secrets_for_preview: bool,
    /// Mandatory port-independent MITM exclusions (e.g. `-localhost:0`, `-192.168.1.2:0`, `-panel.local:0`).
    #[serde(default)]
    pub mandatory_mitm_exclusions: Vec<String>,
    /// Watchdog DNS probe domain forced to `dns-local` at the very front of `dns.rules`.
    #[serde(default)]
    pub dns_probe_domain: Option<String>,
}

impl Default for LinuxServerCompileOptions {
    fn default() -> Self {
        Self {
            gateway_tun_enabled: false,
            gateway_dns_listen: None,
            lan_mixed_listen: None,
            lan_socks_listen: None,
            internal_fetch_listen: None,
            blocked_internal_ports: Vec::new(),
            blocked_internal_cidrs: Vec::new(),
            trusted_ruleset_dir: None,
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: Vec::new(),
            dns_probe_domain: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinuxCompatibilityIssue {
    pub line_number: usize,
    pub section: String,
    pub source: String,
    pub severity: String,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinuxValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub compatibility_issues: Vec<LinuxCompatibilityIssue>,
}

#[derive(Default)]
pub(super) struct Diagnostics {
    errors: BTreeSet<(usize, &'static str)>,
    warnings: BTreeSet<(usize, String)>,
}

impl Diagnostics {
    pub(super) fn error(&mut self, line: usize, reason: &'static str) {
        self.errors.insert((line, reason));
    }

    pub(super) fn warn(&mut self, line: usize, reason: impl Into<String>) {
        self.warnings.insert((line, reason.into()));
    }
}

/// Compile a self-contained Linux server profile using the service's loopback listeners.
/// A failed import returns line diagnostics without including profile values or secrets.
pub fn compile_linux_profile(
    text: &str,
    tun_enabled: bool,
    controller_secret: &str,
) -> Result<CompiledSingBoxPlan> {
    ensure!(
        !controller_secret.trim().is_empty(),
        "Linux 控制接口需要密钥"
    );
    ensure!(
        !text.trim_start_matches('\u{feff}').trim().is_empty(),
        "L1: 配置为空"
    );

    // Resolution fills empty groups with DIRECT. Inspect the actual declarations instead.
    let config = parse_surge_conf_raw(text);
    let mut issues = Diagnostics::default();
    validate_source(text, &config, tun_enabled, &mut issues);
    for diagnostic in &config.diagnostics {
        issues.error(diagnostic.line_number, "配置条目无效或含有不受支持的内容");
    }
    for rule in &config.rules {
        validate_rule(rule, 0, &mut issues);
    }
    if !config.rules.iter().any(|rule| rule.kind == RuleKind::Final) {
        issues.error(
            config.rules.last().map_or(1, |rule| rule.line_number),
            "需要显式 FINAL 策略",
        );
    }

    let opts = CompileOptions {
        target: CompileTarget::LinuxServer,
        tun_enabled,
        controller_secret: controller_secret.to_owned(),
        ..CompileOptions::default()
    };
    let mut plan = compile(&config, &opts, Some(&mut issues), None);
    validate_policies(&config, &plan, &mut issues);
    ensure!(
        issues.errors.is_empty(),
        "Linux 配置无法编译\n{}",
        issues
            .errors
            .into_iter()
            .map(|(line, reason)| format!("L{line}: {reason}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    plan.warnings = issues
        .warnings
        .into_iter()
        .map(|(line, reason)| format!("L{line}: {reason}"))
        .collect();
    Ok(plan)
}

fn validate_source(text: &str, config: &SurgeConfig, tun_enabled: bool, issues: &mut Diagnostics) {
    let mut section = String::new();
    let mut policy_names = BTreeSet::new();
    let mut dns_server_line = None;
    for (index, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line_number = index + 1;
        let line = raw.trim();
        if line.starts_with("#!MANAGED-CONFIG") {
            issues.error(line_number, "Linux M1 不支持托管订阅");
        }
        if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        let (line, quotes_balanced, parens_balanced) = line_content(line);
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'))
        {
            section = header.trim().to_ascii_lowercase();
            match section.as_str() {
                "general" | "proxy" | "proxy group" | "rule" | "host" | "keystore" => {}
                "mitm" => issues.error(line_number, "Linux M1 不支持 MITM"),
                "script" => issues.error(line_number, "Linux M1 不支持脚本"),
                "url rewrite" | "header rewrite" | "map local" => {
                    issues.error(line_number, "Linux M1 不支持重写和 Map Local")
                }
                _ if wireguard_section_name(&section).is_some() => {}
                _ => issues.error(line_number, "未知或不受支持的配置段"),
            }
            continue;
        }
        if section.is_empty() || line.starts_with('[') {
            issues.error(line_number, "配置段或段标题无效");
            continue;
        }

        match section.as_str() {
            "general" => validate_general(
                line,
                line_number,
                config,
                tun_enabled,
                &mut dns_server_line,
                issues,
            ),
            "proxy" | "proxy group" => {
                let Some((name, body)) = line.split_once('=') else {
                    issues.error(line_number, "策略定义缺少等号");
                    continue;
                };
                let name = name.trim();
                if !quotes_balanced || name.is_empty() || body.trim().is_empty() {
                    issues.error(line_number, "策略定义无效");
                } else if name.eq_ignore_ascii_case("DIRECT")
                    || name.eq_ignore_ascii_case("GLOBAL")
                    || is_reject_policy(name)
                    || !policy_names.insert(name)
                {
                    issues.error(line_number, "策略名称重复或使用了保留名称");
                }
                if section == "proxy group" {
                    validate_group_fields(body, line_number, issues);
                }
            }
            "rule" if !quotes_balanced || !parens_balanced => {
                issues.error(line_number, "规则的括号或引号不匹配")
            }
            "host" if !line.contains('=') => issues.error(line_number, "Host 条目缺少等号"),
            _ => {}
        }
    }

    if let Some(line_number) = dns_server_line {
        if !config
            .general
            .dns_servers
            .iter()
            .any(|server| server.trim().parse::<IpAddr>().is_ok())
        {
            issues.error(line_number, "dns-server 需要至少一个静态 IP 地址");
        }
    }

    for host in &config.hosts {
        let name = host.pattern.strip_prefix("*.").unwrap_or(&host.pattern);
        let value = host.value.trim_matches('"');
        let mut addresses = value
            .split(|ch: char| ch == ',' || ch.is_whitespace())
            .filter(|value| !value.is_empty())
            .peekable();
        if !is_host_domain(name)
            || addresses.peek().is_none()
            || !addresses.all(|value| value.parse::<IpAddr>().is_ok())
        {
            issues.error(
                host.line_number,
                "Linux M1 的 Host 仅支持域名到静态 IP 的映射",
            );
        }
    }
}

fn line_content(line: &str) -> (&str, bool, bool) {
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut parens_balanced = true;
    let bytes = line.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' && quoted {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted {
            if index > 0
                && bytes[index - 1].is_ascii_whitespace()
                && (matches!(byte, b'#' | b';') || bytes[index..].starts_with(b"//"))
            {
                return (
                    line[..index].trim_end(),
                    true,
                    parens_balanced && depth == 0,
                );
            }
            if byte == b'(' {
                depth += 1;
            } else if byte == b')' {
                parens_balanced &= depth > 0;
                depth = depth.saturating_sub(1);
            }
        }
    }
    (line, !quoted, parens_balanced && depth == 0)
}

fn validate_general(
    line: &str,
    line_number: usize,
    config: &SurgeConfig,
    tun_enabled: bool,
    dns_server_line: &mut Option<usize>,
    issues: &mut Diagnostics,
) {
    let Some((key, value)) = line.split_once('=') else {
        issues.error(line_number, "General 条目缺少等号");
        return;
    };
    let value = value.trim();
    let general = &config.general;
    match key.trim().to_ascii_lowercase().as_str() {
        "http-listen" if value != "127.0.0.1:6152" => {
            issues.warn(line_number, "HTTP 混合入口固定为 127.0.0.1:6152")
        }
        "socks5-listen" if value != "127.0.0.1:6153" => {
            issues.warn(line_number, "SOCKS5 入口固定为 127.0.0.1:6153")
        }
        "ipv6"
            if !matches!(
                value.to_ascii_lowercase().as_str(),
                "true" | "false" | "0" | "1"
            ) =>
        {
            issues.error(line_number, "ipv6 需要布尔值")
        }
        "ipv6" if tun_enabled && general.ipv6 => {
            issues.error(line_number, "Linux M1 本机 TUN 仅支持 IPv4")
        }
        "tun-included-routes" if general.tun_included_routes != ["0.0.0.0/0"] => {
            tun_route_diagnostic(line_number, tun_enabled, issues)
        }
        "tun-excluded-routes" if !general.tun_excluded_routes.is_empty() => {
            tun_route_diagnostic(line_number, tun_enabled, issues)
        }
        "dns-server" => {
            *dns_server_line = Some(line_number);
            let values = list_values(value);
            if values.iter().any(|server| {
                !server.eq_ignore_ascii_case("system") && server.parse::<IpAddr>().is_err()
            }) {
                issues.error(line_number, "dns-server 仅支持 IP 地址或 system");
            }
            if values
                .iter()
                .any(|server| server.eq_ignore_ascii_case("system"))
            {
                issues.warn(
                    line_number,
                    "Linux M1 无法读取桌面的 system DNS，使用配置中的静态 DNS",
                );
            }
        }
        "encrypted-dns-server" | "doh-server"
            if general
                .encrypted_dns_servers
                .iter()
                .any(|value| encrypted_dns(value).is_none()) =>
        {
            issues.error(line_number, "加密 DNS 服务器地址无效或不受支持")
        }
        "proxy-test-url" if !is_http_url(&general.proxy_test_url) => {
            issues.error(line_number, "代理测试地址需要 HTTP(S) URL")
        }
        "loglevel"
            if !matches!(
                general.loglevel.as_str(),
                "info" | "verbose" | "debug" | "warn" | "warning" | "error"
            ) =>
        {
            issues.error(line_number, "不支持该日志级别")
        }
        "skip-proxy" => issues.warn(line_number, "Linux M1 忽略系统代理的 skip-proxy 列表"),
        "internet-test-url" | "test-timeout" => {
            issues.warn(line_number, "Linux M1 忽略桌面连通性测试设置")
        }
        "http-listen"
        | "socks5-listen"
        | "ipv6"
        | "tun-included-routes"
        | "tun-excluded-routes"
        | "encrypted-dns-server"
        | "doh-server"
        | "proxy-test-url"
        | "loglevel" => {}
        _ => issues.error(line_number, "Linux M1 不支持此 General 设置"),
    }
}

fn tun_route_diagnostic(line: usize, tun_enabled: bool, issues: &mut Diagnostics) {
    if tun_enabled {
        issues.error(line, "Linux M1 不支持自定义 TUN 路由");
    } else {
        issues.warn(
            line,
            "Linux M1 已忽略自定义 TUN 路由，此配置仅可用于显式代理",
        );
    }
}

fn is_http_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

fn list_values(value: &str) -> Vec<String> {
    let value = value.trim();
    let value = value
        .strip_prefix("%APPEND%")
        .or_else(|| value.strip_prefix("%INSERT%"))
        .unwrap_or(value)
        .trim();
    split_surge_csv(value)
        .into_iter()
        .map(|item| item.trim().trim_matches('"').to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

fn validate_group_fields(body: &str, line: usize, issues: &mut Diagnostics) {
    let fields = split_surge_csv(body);
    let Some((kind, members)) = fields.split_first() else {
        return;
    };
    let kind = kind.to_ascii_lowercase();
    if !matches!(kind.as_str(), "select" | "url-test") {
        issues.error(line, "Linux M1 的策略组仅支持 select 和 url-test");
    }
    for field in members {
        if let Some((key, value)) = field.split_once('=') {
            let value = value.trim().trim_matches('"');
            match key.trim().to_ascii_lowercase().as_str() {
                "url" if kind == "url-test" && is_http_url(value) => {}
                "interval" if kind == "url-test" && value.parse::<u64>().is_ok_and(|v| v >= 10) => {
                }
                "tolerance" if kind == "url-test" && value.parse::<u64>().is_ok() => {}
                "hidden" | "no-alert"
                    if matches!(
                        value.to_ascii_lowercase().as_str(),
                        "true" | "false" | "0" | "1"
                    ) =>
                {
                    issues.warn(line, "Linux M1 忽略策略组的桌面显示选项");
                }
                "policy-path" | "include-other-group" => {
                    issues.error(line, "Linux M1 不支持 policy-path、订阅或嵌套组展开")
                }
                "include-all-proxies"
                    if matches!(value.to_ascii_lowercase().as_str(), "false" | "0") => {}
                _ => issues.error(line, "策略组参数无效或不受支持"),
            }
        }
    }
}

fn validate_rule(rule: &SurgeRule, depth: usize, issues: &mut Diagnostics) {
    let line = rule.line_number;
    if rule.options.iter().any(|value| {
        !value.is_empty()
            && !(matches!(
                rule.kind,
                RuleKind::IpCidr | RuleKind::IpCidr6 | RuleKind::SrcIp
            ) && value.eq_ignore_ascii_case("no-resolve"))
    }) {
        issues.error(line, "规则含不受支持的选项");
    }
    match rule.kind {
        RuleKind::ProcessName | RuleKind::ProcessPath => {
            issues.error(line, "Linux M1 不支持进程识别规则");
        }
        RuleKind::PackageName => issues.error(line, "PACKAGE-NAME 仅适用于 Android"),
        RuleKind::RuleSet if rule.pattern.eq_ignore_ascii_case("LAN") => {}
        RuleKind::RuleSet | RuleKind::DomainSet => {
            issues.error(line, "Linux M1 不支持外部 RULE-SET / DOMAIN-SET");
        }
        RuleKind::GeoIp => issues.error(line, "Linux M1 不支持 GEOIP 数据文件"),
        RuleKind::Unknown => issues.error(line, "未知或不受支持的规则类型"),
        RuleKind::And | RuleKind::Or | RuleKind::Not if depth < 16 => {
            if let Some(children) = parse_logical_rule_clauses(rule) {
                for child in &children {
                    validate_rule(child, depth + 1, issues);
                }
            }
        }
        RuleKind::Domain if !is_host_domain(&rule.pattern) => issues.error(line, "规则域名无效"),
        RuleKind::DomainSuffix if !is_host_domain(rule.pattern.trim_start_matches('.')) => {
            issues.error(line, "规则域名无效");
        }
        RuleKind::Protocol
            if !matches!(
                rule.pattern.to_ascii_lowercase().as_str(),
                "tcp"
                    | "udp"
                    | "http"
                    | "tls"
                    | "quic"
                    | "dns"
                    | "stun"
                    | "bittorrent"
                    | "dtls"
                    | "ssh"
                    | "rdp"
                    | "ntp"
                    | "dhcp"
                    | "socks"
            ) =>
        {
            issues.error(line, "不支持该 PROTOCOL 匹配值");
        }
        _ if rule.pattern.is_empty() => issues.error(line, "规则缺少匹配值"),
        _ => {}
    }
}

fn validate_policies(config: &SurgeConfig, plan: &CompiledSingBoxPlan, issues: &mut Diagnostics) {
    let emitted: BTreeMap<_, _> = ["outbounds", "endpoints"]
        .into_iter()
        .flat_map(|key| plan.config_json[key].as_array().into_iter().flatten())
        .filter_map(|object| Some((object["tag"].as_str()?, object)))
        .collect();
    let mut dependencies = BTreeMap::new();
    for node in &config.proxies {
        let name = node.name.as_str();
        let line = node.line_number;
        validate_node_params(node, issues);
        let Some(primary) = emitted.get(name) else {
            issues.error(line, "代理配置无效或协议不受支持，出口未编译");
            continue;
        };
        if node.params.keys().any(|key| {
            matches!(
                key.as_str(),
                "private-key-path"
                    | "private_key_path"
                    | "certificate-path"
                    | "ca-path"
                    | "plugin-path"
                    | "server-cert-fingerprint-sha256"
            )
        }) {
            issues.error(line, "Linux M1 不支持代理文件路径或证书指纹参数");
            continue;
        }
        let mut required = Vec::new();
        if let Some(detour) = node.params.get("underlying-proxy") {
            let detour = canonical_policy_tag(detour.trim());
            if detour != "DIRECT" {
                let outer = if shadowtls::uses_inline(node) {
                    primary["detour"].as_str().and_then(|tag| emitted.get(tag))
                } else {
                    Some(primary)
                };
                if !outer.is_some_and(|outbound| outbound["detour"] == detour) {
                    issues.error(line, "underlying-proxy 引用未编译的出口或形成循环");
                    continue;
                }
                required.push(detour);
            }
        }
        dependencies.insert(name, (line, required));
    }
    for group in &config.proxy_groups {
        let name = group.name.as_str();
        let line = group.line_number;
        if !matches!(group.kind, ProxyGroupKind::Select | ProxyGroupKind::UrlTest)
            || group.policy_path.is_some()
        {
            continue;
        }
        if group.proxies.iter().any(|member| is_reject_policy(member)) {
            issues.error(line, "策略组不能选择 REJECT，规则可以直接使用 REJECT");
            continue;
        }
        if group.proxies.is_empty() || !emitted.contains_key(name) {
            issues.error(line, "策略组没有可编译的成员出口");
            continue;
        }
        let required = group
            .proxies
            .iter()
            .map(|member| canonical_policy_tag(member))
            .collect();
        dependencies.insert(name, (line, required));
    }

    // A policy is usable only after all declared dependencies are usable. This also
    // rejects a selector cycle with an otherwise reachable DIRECT member.
    let mut remaining = BTreeMap::new();
    let mut dependents = BTreeMap::<_, Vec<_>>::new();
    let mut ready = vec!["DIRECT"];
    for (&name, (_, required)) in &dependencies {
        if required.is_empty() {
            ready.push(name);
        } else {
            remaining.insert(name, required.len());
            for &tag in required {
                dependents.entry(tag).or_default().push(name);
            }
        }
    }
    let mut usable = BTreeSet::new();
    while let Some(name) = ready.pop() {
        usable.insert(name);
        for &dependent in dependents.remove(name).iter().flatten() {
            let count = remaining.get_mut(dependent).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.push(dependent);
            }
        }
    }
    for (name, (line, _)) in dependencies {
        if !usable.contains(name) {
            issues.error(line, "策略依赖不存在、未编译的出口或形成循环");
        }
    }
    usable.insert("GLOBAL");

    let mut seen_final = false;
    for rule in &config.rules {
        let line = rule.line_number;
        if seen_final {
            issues.error(line, "FINAL 必须是最后一条规则");
        }
        seen_final |= rule.kind == RuleKind::Final;
        if !is_reject_policy(&rule.policy) && !usable.contains(canonical_policy_tag(&rule.policy)) {
            let reason = if rule.kind == RuleKind::Final {
                "FINAL 引用未知、未编译或无法完整解析的策略出口"
            } else {
                "规则引用未知、未编译或无法完整解析的策略出口"
            };
            issues.error(line, reason);
        }
    }
}

fn validate_node_params(node: &ProxyNode, issues: &mut Diagnostics) {
    let protocol_params: &[&str] = match node.protocol {
        ProxyProtocol::Shadowsocks => &[
            "encrypt-method",
            "password",
            "obfs",
            "obfs-host",
            "obfs-uri",
        ],
        ProxyProtocol::Trojan => &["password"],
        ProxyProtocol::VMess => &[
            "username",
            "uuid",
            "vmess-aead",
            "encrypt-method",
            "cipher",
            "security",
        ],
        ProxyProtocol::Vless => &[
            "username",
            "flow",
            "reality-public-key",
            "reality-short-id",
            "encryption",
        ],
        ProxyProtocol::Hysteria2 => &[
            "password",
            "port-hopping",
            "port-hopping-interval",
            "download-bandwidth",
            "upload-bandwidth",
            "obfs",
            "obfs-password",
            "salamander-password",
        ],
        ProxyProtocol::Tuic => &[
            "uuid",
            "password",
            "token",
            "congestion-controller",
            "udp-relay-mode",
            "reduce-rtt",
            "heartbeat",
        ],
        ProxyProtocol::WireGuard => &["section-name"],
        ProxyProtocol::ShadowTls => &["version", "password"],
        ProxyProtocol::Ssh => &[
            "username",
            "password",
            "private-key",
            "private-key-passphrase",
            "passphrase",
            "server-fingerprint",
            "client-version",
        ],
        ProxyProtocol::Http
        | ProxyProtocol::Https
        | ProxyProtocol::Socks5
        | ProxyProtocol::Socks5Tls => &["username", "password"],
        ProxyProtocol::AnyTls => &[
            "password",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
        ],
        _ => &[],
    };
    let tls = matches!(
        node.protocol,
        ProxyProtocol::Trojan
            | ProxyProtocol::VMess
            | ProxyProtocol::Vless
            | ProxyProtocol::Hysteria2
            | ProxyProtocol::Tuic
            | ProxyProtocol::ShadowTls
            | ProxyProtocol::Http
            | ProxyProtocol::Https
            | ProxyProtocol::Socks5Tls
            | ProxyProtocol::AnyTls
    );
    let udp_relay = matches!(
        node.protocol,
        ProxyProtocol::Shadowsocks
            | ProxyProtocol::Trojan
            | ProxyProtocol::VMess
            | ProxyProtocol::Vless
            | ProxyProtocol::Hysteria2
            | ProxyProtocol::Tuic
            | ProxyProtocol::ShadowTls
            | ProxyProtocol::Ssh
            | ProxyProtocol::Socks5
            | ProxyProtocol::AnyTls
    );
    let transport = matches!(
        node.protocol,
        ProxyProtocol::Trojan | ProxyProtocol::VMess | ProxyProtocol::Vless
    );
    for key in node.params.keys() {
        let key = key.as_str();
        let supported = key == "underlying-proxy"
            || (udp_relay && key == "udp-relay")
            || protocol_params.contains(&key)
            || (tls
                && matches!(
                    key,
                    "tls" | "sni" | "skip-cert-verify" | "client-fingerprint" | "alpn"
                ))
            || (transport
                && matches!(
                    key,
                    "ws" | "ws-path"
                        | "ws-headers"
                        | "ws-http-upgrade"
                        | "grpc"
                        | "grpc-mode"
                        | "grpc-service-name"
                        | "grpc-authority"
                ))
            || ((transport || node.protocol == ProxyProtocol::Shadowsocks)
                && matches!(
                    key,
                    "shadow-tls-password" | "shadow-tls-sni" | "shadow-tls-version"
                ));
        if !supported {
            issues.error(node.line_number, "代理含有当前协议不支持的参数");
        }
    }
}

/// Compile a Linux Server (M2/M3+) configuration supporting gateway TUN/DNS, LAN explicit proxies,
/// authenticated internal-fetch SSRF guard, MITM/scripts, remote rule-sets, and strict policy
/// closure checks (refusing silent fallback to DIRECT).
pub fn compile_linux_server(
    config: &SurgeConfig,
    opts: &CompileOptions,
    linux_opts: &LinuxServerCompileOptions,
) -> Result<CompiledSingBoxPlan> {
    validate_server_options(opts, linux_opts)?;

    let mut effective_opts = opts.clone();
    effective_opts.target = CompileTarget::LinuxServer;
    let mut plan = compile(config, &effective_opts, None, Some(linux_opts));
    let report = collect_server_validation(config, &effective_opts, linux_opts, &plan);
    ensure!(
        report.valid,
        "Linux Server 配置无法编译\n{}",
        report.errors.join("\n")
    );

    let mut merged_warnings = BTreeSet::new();
    for warning in plan.warnings.into_iter().chain(report.warnings) {
        merged_warnings.insert(warning);
    }
    plan.warnings = merged_warnings.into_iter().collect();
    Ok(plan)
}

/// Dry-run validation for Linux Server profiles returning structured errors, warnings, and
/// compatibility matrix diagnostics without failing early.
pub fn validate_linux_server_profile(
    config: &SurgeConfig,
    opts: &CompileOptions,
    linux_opts: &LinuxServerCompileOptions,
) -> LinuxValidationReport {
    let mut effective_opts = opts.clone();
    effective_opts.target = CompileTarget::LinuxServer;
    if effective_opts.controller_secret.trim().is_empty() {
        effective_opts.controller_secret = "dry-run-validation-placeholder".to_owned();
    }
    let mut pre_errors = Vec::new();
    if let Err(err) = validate_server_options(&effective_opts, linux_opts) {
        pre_errors.push(format!("{err:#}"));
    }
    let plan = compile(config, &effective_opts, None, Some(linux_opts));
    let mut report = collect_server_validation(config, &effective_opts, linux_opts, &plan);
    if !pre_errors.is_empty() {
        report.errors.splice(0..0, pre_errors);
        report.valid = false;
    }
    let mut merged_warnings = BTreeSet::new();
    for warning in plan.warnings.into_iter().chain(report.warnings) {
        merged_warnings.insert(warning);
    }
    report.warnings = merged_warnings.into_iter().collect();
    report
}

fn validate_server_options(
    opts: &CompileOptions,
    linux_opts: &LinuxServerCompileOptions,
) -> Result<()> {
    ensure!(
        !opts.controller_secret.trim().is_empty(),
        "Linux 控制接口需要非空密钥"
    );
    let controller: SocketAddr = opts
        .controller_addr
        .parse()
        .context("Linux 控制接口地址无效")?;
    ensure!(
        controller.ip().is_loopback() && controller.port() != 0,
        "Linux 控制接口必须绑定本机回环地址与非零端口"
    );
    ensure!(opts.mixed_port != 0, "本机 mixed 端口不能为 0");

    let mut listeners: BTreeSet<(IpAddr, u16)> = BTreeSet::new();
    let mut reserve = |label: &str, ip: IpAddr, port: u16| -> Result<()> {
        ensure!(port != 0, "{label} 端口不能为 0");
        ensure!(
            listeners.insert((ip.to_canonical(), port)),
            "监听地址冲突: {label} ({ip}:{port})"
        );
        Ok(())
    };
    reserve("clash_api", controller.ip(), controller.port())?;
    reserve("mixed-in", IpAddr::from([127, 0, 0, 1]), opts.mixed_port)?;
    if let Some(socks_port) = opts.socks_port.filter(|p| *p != opts.mixed_port) {
        reserve("socks-in", IpAddr::from([127, 0, 0, 1]), socks_port)?;
    }

    for (label, endpoint) in [
        ("gateway-dns-in", &linux_opts.gateway_dns_listen),
        ("lan-mixed-in", &linux_opts.lan_mixed_listen),
        ("lan-socks-in", &linux_opts.lan_socks_listen),
    ] {
        if let Some(ep) = endpoint {
            let ip: IpAddr = ep
                .listen
                .trim()
                .parse()
                .with_context(|| format!("{label} 监听 IP 无效"))?;
            ensure!(
                !ip.is_unspecified(),
                "{label} 禁止绑定未指定地址 (0.0.0.0 / ::)"
            );
            reserve(label, ip, ep.port)?;
        }
    }

    if let Some(fetch) = &linux_opts.internal_fetch_listen {
        let ip: IpAddr = fetch
            .listen
            .trim()
            .parse()
            .context("internal-fetch-in 监听 IP 无效")?;
        ensure!(ip.is_loopback(), "internal-fetch-in 必须绑定本机回环地址");
        ensure!(
            !fetch.username.is_empty() && !fetch.password.is_empty(),
            "internal-fetch-in 需要非空认证凭据"
        );
        reserve("internal-fetch-in", ip, fetch.port)?;
    }

    if let Some(mitm) = &opts.mitm {
        if linux_opts.allow_mitm {
            reserve(
                "mitm-in",
                IpAddr::from([127, 0, 0, 1]),
                mitm.mitm_reinject_port,
            )?;
        }
    }

    for cidr in &linux_opts.blocked_internal_cidrs {
        let parsed = cidr
            .trim()
            .parse::<IpNet>()
            .ok()
            .or_else(|| cidr.trim().parse::<IpAddr>().ok().map(IpNet::from));
        ensure!(parsed.is_some(), "blocked_internal_cidrs 包含无效 CIDR");
    }

    if let Some(domain) = linux_opts
        .dns_probe_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ensure!(
            is_valid_dns_probe_domain(domain),
            "dns_probe_domain 格式无效"
        );
    }

    if let Some(trusted_dir) = &linux_opts.trusted_ruleset_dir {
        let canonical_root =
            fs::canonicalize(trusted_dir).context("trusted_ruleset_dir 不可访问或不存在")?;
        for path in opts.remote_rule_sets.values() {
            validate_trusted_file(&canonical_root, path, "远程规则集文件")?;
        }
        if let Some(geoip) = &opts.local_geoip_cn_srs {
            validate_trusted_file(&canonical_root, geoip, "geoip-cn.srs")?;
        }
    }

    Ok(())
}

fn validate_trusted_file(canonical_root: &Path, path: &Path, label: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("{label} 不存在或无法读取"))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "{label} 必须是受信任目录中的普通文件"
    );
    let canonical = fs::canonicalize(path).with_context(|| format!("{label} 规范路径解析失败"))?;
    ensure!(
        canonical.starts_with(canonical_root),
        "{label} 超出受信任私有规则集目录"
    );
    Ok(())
}

pub(super) fn append_server_inbounds(
    linux_opts: &LinuxServerCompileOptions,
    inbounds: &mut Vec<Value>,
) {
    if let Some(dns) = &linux_opts.gateway_dns_listen {
        inbounds.push(json!({
            "type": "direct",
            "tag": "gateway-dns-in",
            "listen": dns.listen.trim(),
            "listen_port": dns.port
        }));
    }
    if let Some(lan_mixed) = &linux_opts.lan_mixed_listen {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "lan-mixed-in",
            "listen": lan_mixed.listen.trim(),
            "listen_port": lan_mixed.port,
            "set_system_proxy": false
        }));
    }
    if let Some(lan_socks) = &linux_opts.lan_socks_listen {
        inbounds.push(json!({
            "type": "socks",
            "tag": "lan-socks-in",
            "listen": lan_socks.listen.trim(),
            "listen_port": lan_socks.port
        }));
    }
    if let Some(fetch) = &linux_opts.internal_fetch_listen {
        let secret = |value: &str| {
            if linux_opts.redact_secrets_for_preview {
                "<redacted>".to_owned()
            } else {
                value.to_owned()
            }
        };
        inbounds.push(json!({
            "type": "mixed",
            "tag": "internal-fetch-in",
            "listen": fetch.listen.trim(),
            "listen_port": fetch.port,
            "set_system_proxy": false,
            "users": [{
                "username": secret(&fetch.username),
                "password": secret(&fetch.password)
            }]
        }));
    }
}

pub(super) struct ServerGuardContext {
    lan_and_tun_inbounds: Vec<&'static str>,
    all_client_inbounds: Vec<&'static str>,
    mgmt_target_cidrs: Vec<String>,
    mgmt_ports: Vec<u16>,
}

impl ServerGuardContext {
    /// Emits post-DNS-resolution anti-SSRF / anti-lateral-movement rejection rules
    /// covering `CLIENT_BLOCKED_DEST_CIDRS` for LAN/TUN/MITM inbounds and
    /// `mgmt_target_cidrs + mgmt_ports` for all client inbounds.
    pub(super) fn post_resolve_guard_rules(&self) -> Vec<Value> {
        let mut rules = Vec::new();
        if !self.lan_and_tun_inbounds.is_empty() {
            rules.push(json!({
                "inbound": self.lan_and_tun_inbounds,
                "ip_cidr": CLIENT_BLOCKED_DEST_CIDRS,
                "action": "reject"
            }));
        }
        if !self.mgmt_ports.is_empty() {
            rules.push(json!({
                "inbound": self.all_client_inbounds,
                "ip_cidr": self.mgmt_target_cidrs,
                "port": self.mgmt_ports,
                "action": "reject"
            }));
        }
        rules
    }
}

/// Builds a cloned `SurgeConfig` with non-overridable management-plane MITM exclusions (`:0`)
/// appended so neither `MitmHostnameMatcher` nor `compile_mitm_rules` can decrypt management hosts.
pub(super) fn effective_mitm_config(
    config: &SurgeConfig,
    linux_opts: &LinuxServerCompileOptions,
) -> SurgeConfig {
    let mut effective = config.clone();
    let mut mandatory = BTreeSet::new();
    mandatory.insert("-localhost:0".to_owned());
    mandatory.insert("-*.localhost:0".to_owned());
    mandatory.insert("-127.0.0.1:0".to_owned());
    mandatory.insert("-[::1]:0".to_owned());
    mandatory.insert("-0.0.0.0:0".to_owned());
    mandatory.insert("-[::]:0".to_owned());

    let mut push_ip = |ip: IpAddr| {
        let canon = ip.to_canonical();
        if canon.is_unspecified() {
            return;
        }
        match canon {
            IpAddr::V4(v4) => {
                mandatory.insert(format!("-{v4}:0"));
            }
            IpAddr::V6(v6) => {
                mandatory.insert(format!("-[{v6}]:0"));
            }
        }
    };

    for cidr in &linux_opts.blocked_internal_cidrs {
        let trimmed = cidr.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            push_ip(ip);
        } else if let Ok(net) = trimmed.parse::<IpNet>() {
            if (net.addr().is_ipv4() && net.prefix_len() == 32)
                || (net.addr().is_ipv6() && net.prefix_len() == 128)
            {
                push_ip(net.addr());
            }
        }
    }
    for ep in [
        &linux_opts.gateway_dns_listen,
        &linux_opts.lan_mixed_listen,
        &linux_opts.lan_socks_listen,
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(ip) = ep.listen.trim().parse::<IpAddr>() {
            push_ip(ip);
        }
    }
    for raw in &linux_opts.mandatory_mitm_exclusions {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
        if body.is_empty() || body == "*" {
            continue;
        }
        if body.contains(':') && !body.starts_with('[') && body.parse::<IpAddr>().is_ok() {
            mandatory.insert(format!("-[{body}]:0"));
        } else if body.ends_with(":0") {
            mandatory.insert(format!("-{body}"));
        } else if body.starts_with('[') && body.ends_with(']') {
            mandatory.insert(format!("-{body}:0"));
        } else {
            mandatory.insert(format!("-{body}:0"));
        }
    }

    for entry in mandatory {
        if !effective.mitm.hostnames.contains(&entry) {
            effective.mitm.hostnames.push(entry);
        }
    }
    effective
}

pub(super) fn build_server_prefix_rules_and_guard(
    config: &SurgeConfig,
    opts: &CompileOptions,
    linux_opts: &LinuxServerCompileOptions,
    tun_active: bool,
    mitm: Option<&MitmCompileBridge>,
) -> (Vec<Value>, ServerGuardContext) {
    let mut rules = Vec::new();

    // 1. Gateway DNS inbound: strictly sniff -> hijack-dns -> reject all non-DNS packets.
    if linux_opts.gateway_dns_listen.is_some() {
        rules.push(json!({
            "inbound": ["gateway-dns-in"],
            "action": "sniff"
        }));
        rules.push(json!({
            "inbound": ["gateway-dns-in"],
            "protocol": "dns",
            "action": "hijack-dns"
        }));
        rules.push(json!({
            "inbound": ["gateway-dns-in"],
            "action": "reject"
        }));
    }

    let controller_port = opts
        .controller_addr
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.port())
        .unwrap_or(19090);

    let mut internal_service_ports = BTreeSet::new();
    internal_service_ports.insert(controller_port);
    if let Some(bridge) = mitm {
        internal_service_ports.insert(bridge.mitm_listen_port);
        internal_service_ports.insert(bridge.mitm_reinject_port);
    }
    if let Some(fetch) = &linux_opts.internal_fetch_listen {
        internal_service_ports.insert(fetch.port);
    }
    if let Some(dns) = &linux_opts.gateway_dns_listen {
        internal_service_ports.insert(dns.port);
    }

    let mut extra_blocked_cidrs = BTreeSet::new();
    for cidr in &linux_opts.blocked_internal_cidrs {
        if let Some(parsed) = cidr
            .trim()
            .parse::<IpNet>()
            .ok()
            .or_else(|| cidr.trim().parse::<IpAddr>().ok().map(IpNet::from))
        {
            extra_blocked_cidrs.insert(parsed.to_string());
        }
    }
    for ep in [
        &linux_opts.gateway_dns_listen,
        &linux_opts.lan_mixed_listen,
        &linux_opts.lan_socks_listen,
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(ip) = ep.listen.trim().parse::<IpAddr>() {
            extra_blocked_cidrs.insert(IpNet::from(ip).to_string());
        }
    }

    // 2. Internal fetch inbound SSRF guard: block localhost, strictly internal daemon ports,
    //    force DNS resolve, then reject all non-public/metadata/host CIDRs before normal routing runs.
    //    Client-facing service ports (`webui_port`, `explicit_proxy` ports) are NOT globally
    //    blocked here because loopback, private, and all host interface IPs are already rejected
    //    on every port via `ip_is_private` + `fetch_blocked_cidrs`.
    if linux_opts.internal_fetch_listen.is_some() {
        rules.push(json!({
            "inbound": ["internal-fetch-in"],
            "domain": ["localhost"],
            "domain_suffix": [".localhost"],
            "action": "reject"
        }));

        if !internal_service_ports.is_empty() {
            rules.push(json!({
                "inbound": ["internal-fetch-in"],
                "port": internal_service_ports.iter().copied().collect::<Vec<_>>(),
                "action": "reject"
            }));
        }

        let mut resolve = json!({
            "inbound": ["internal-fetch-in"],
            "action": "resolve",
            "server": "dns-local"
        });
        if !config.general.ipv6 {
            resolve["strategy"] = json!("ipv4_only");
        }
        rules.push(resolve);

        rules.push(json!({
            "inbound": ["internal-fetch-in"],
            "ip_is_private": true,
            "action": "reject"
        }));

        let mut fetch_blocked_cidrs: Vec<String> = NON_PUBLIC_INTERNAL_FETCH_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_owned())
            .collect();
        for extra in &extra_blocked_cidrs {
            if !fetch_blocked_cidrs.contains(extra) {
                fetch_blocked_cidrs.push(extra.clone());
            }
            if let Ok(IpNet::V4(v4)) = extra.parse::<IpNet>() {
                if let Ok(mapped) =
                    ipnet::Ipv6Net::new(v4.network().to_ipv6_mapped(), 96 + v4.prefix_len())
                {
                    let mapped_str = mapped.to_string();
                    if !fetch_blocked_cidrs.contains(&mapped_str) {
                        fetch_blocked_cidrs.push(mapped_str);
                    }
                }
            }
        }
        rules.push(json!({
            "inbound": ["internal-fetch-in"],
            "ip_cidr": fetch_blocked_cidrs,
            "action": "reject"
        }));
    }

    // 3. Client inbound anti-lateral-movement & internal port protection (including `mitm-in`).
    let mut lan_and_tun_inbounds: Vec<&'static str> = Vec::new();
    if tun_active {
        lan_and_tun_inbounds.push("tun-in");
    }
    if linux_opts.lan_mixed_listen.is_some() {
        lan_and_tun_inbounds.push("lan-mixed-in");
    }
    if linux_opts.lan_socks_listen.is_some() {
        lan_and_tun_inbounds.push("lan-socks-in");
    }
    if mitm.is_some() {
        lan_and_tun_inbounds.push("mitm-in");
    }

    if !lan_and_tun_inbounds.is_empty() {
        rules.push(json!({
            "inbound": lan_and_tun_inbounds,
            "domain": ["localhost"],
            "domain_suffix": [".localhost"],
            "action": "reject"
        }));
        rules.push(json!({
            "inbound": lan_and_tun_inbounds,
            "ip_cidr": CLIENT_BLOCKED_DEST_CIDRS,
            "action": "reject"
        }));
    }

    let mut all_client_inbounds: Vec<&'static str> = vec!["mixed-in"];
    if opts
        .socks_port
        .is_some_and(|port| port != opts.mixed_port && port > 0)
    {
        all_client_inbounds.push("socks-in");
    }
    all_client_inbounds.extend_from_slice(&lan_and_tun_inbounds);

    if !internal_service_ports.is_empty() {
        rules.push(json!({
            "inbound": all_client_inbounds,
            "port": internal_service_ports.into_iter().collect::<Vec<_>>(),
            "action": "reject"
        }));
    }

    let mut mgmt_target_cidrs: Vec<String> = vec![
        "0.0.0.0/8".into(),
        "127.0.0.0/8".into(),
        "::/128".into(),
        "::1/128".into(),
        "::ffff:0.0.0.0/104".into(),
        "::ffff:127.0.0.0/104".into(),
    ];
    for extra in &extra_blocked_cidrs {
        if !mgmt_target_cidrs.contains(extra) {
            mgmt_target_cidrs.push(extra.clone());
        }
        if let Ok(IpNet::V4(v4)) = extra.parse::<IpNet>() {
            if let Ok(mapped) =
                ipnet::Ipv6Net::new(v4.network().to_ipv6_mapped(), 96 + v4.prefix_len())
            {
                let mapped_str = mapped.to_string();
                if !mgmt_target_cidrs.contains(&mapped_str) {
                    mgmt_target_cidrs.push(mapped_str);
                }
            }
        }
    }
    let mut mgmt_port_set: BTreeSet<u16> = linux_opts
        .blocked_internal_ports
        .iter()
        .copied()
        .filter(|&port| port != 0)
        .collect();
    if opts.mixed_port != 0 {
        mgmt_port_set.insert(opts.mixed_port);
    }
    if let Some(socks_port) = opts.socks_port.filter(|&port| port != 0) {
        mgmt_port_set.insert(socks_port);
    }
    if let Some(ep) = &linux_opts.lan_mixed_listen {
        if ep.port != 0 {
            mgmt_port_set.insert(ep.port);
        }
    }
    if let Some(ep) = &linux_opts.lan_socks_listen {
        if ep.port != 0 {
            mgmt_port_set.insert(ep.port);
        }
    }
    let mgmt_ports: Vec<u16> = mgmt_port_set.into_iter().collect();

    if !mgmt_ports.is_empty() {
        rules.push(json!({
            "inbound": all_client_inbounds,
            "domain": ["localhost"],
            "domain_suffix": [".localhost"],
            "port": mgmt_ports,
            "action": "reject"
        }));
        rules.push(json!({
            "inbound": all_client_inbounds,
            "ip_cidr": mgmt_target_cidrs,
            "port": mgmt_ports,
            "action": "reject"
        }));
    }

    let guard = ServerGuardContext {
        lan_and_tun_inbounds,
        all_client_inbounds,
        mgmt_target_cidrs,
        mgmt_ports,
    };
    (rules, guard)
}

fn collect_server_validation(
    config: &SurgeConfig,
    opts: &CompileOptions,
    linux_opts: &LinuxServerCompileOptions,
    plan: &CompiledSingBoxPlan,
) -> LinuxValidationReport {
    let mut errors = BTreeSet::<(usize, String)>::new();
    let mut warnings = BTreeSet::<(usize, String)>::new();
    let mut compat = Vec::new();

    // Parse diagnostics
    for diagnostic in &config.diagnostics {
        match diagnostic.severity {
            DiagnosticSeverity::Error => {
                errors.insert((diagnostic.line_number, diagnostic.message.clone()));
            }
            DiagnosticSeverity::Warning => {
                warnings.insert((diagnostic.line_number, diagnostic.message.clone()));
            }
            DiagnosticSeverity::Info => {}
        }
    }

    if (opts.tun_enabled || linux_opts.gateway_tun_enabled) && config.general.ipv6 {
        warnings.insert((
            1,
            "Linux TUN 与旁路网关当前仅接管 IPv4，客户端 IPv6 流量需单独排查或停用".to_owned(),
        ));
    }

    let emitted: BTreeMap<_, _> = ["outbounds", "endpoints"]
        .into_iter()
        .flat_map(|key| plan.config_json[key].as_array().into_iter().flatten())
        .filter_map(|object| Some((object["tag"].as_str()?, object)))
        .collect();

    // Red Line 2: refuse local filesystem key/cert/plugin paths in proxy nodes;
    // collect skipped unsupported protocols as explicit compatibility issues.
    let mut node_detours: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let mut forbidden_nodes: BTreeSet<&str> = BTreeSet::new();
    for node in &config.proxies {
        if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Reject) {
            continue;
        }
        if node.params.keys().any(|key| {
            matches!(
                key.as_str(),
                "private-key-path"
                    | "private_key_path"
                    | "certificate-path"
                    | "ca-path"
                    | "plugin-path"
            )
        }) {
            forbidden_nodes.insert(node.name.as_str());
            errors.insert((
                node.line_number,
                "Linux Server 禁止代理节点引用宿主机本地文件路径参数".to_owned(),
            ));
            compat.push(LinuxCompatibilityIssue {
                line_number: node.line_number,
                section: "Proxy".into(),
                source: node.source.clone(),
                severity: "error".into(),
                kind: "unsupported".into(),
                message: "禁止代理节点引用宿主机本地文件路径参数".into(),
            });
            continue;
        }

        let Some(primary) = emitted.get(node.name.as_str()) else {
            let reason = format!(
                "代理节点（协议 {}）当前未编译，已跳过",
                node.protocol.label()
            );
            warnings.insert((node.line_number, reason.clone()));
            compat.push(LinuxCompatibilityIssue {
                line_number: node.line_number,
                section: "Proxy".into(),
                source: node.source.clone(),
                severity: "warning".into(),
                kind: "skipped".into(),
                message: reason,
            });
            continue;
        };

        let mut detour_target = None;
        if let Some(detour) = node.params.get("underlying-proxy") {
            let detour = canonical_policy_tag(detour.trim());
            if detour != "DIRECT" {
                let outer = if shadowtls::uses_inline(node) {
                    primary["detour"].as_str().and_then(|tag| emitted.get(tag))
                } else {
                    Some(primary)
                };
                if !outer.is_some_and(|outbound| outbound["detour"] == detour) {
                    errors.insert((
                        node.line_number,
                        "underlying-proxy 引用未编译的出口或形成循环".to_owned(),
                    ));
                    continue;
                }
                detour_target = Some(detour);
            }
        }
        node_detours.insert(node.name.as_str(), detour_target);
    }

    // Record degraded group kinds (`load-balance`, `subnet` -> `selector`)
    for group in &config.proxy_groups {
        if matches!(
            group.kind,
            ProxyGroupKind::LoadBalance | ProxyGroupKind::Subnet
        ) {
            let reason = format!("策略组类型 {:?} 当前降级为 selector 行为", group.kind);
            warnings.insert((group.line_number, reason.clone()));
            compat.push(LinuxCompatibilityIssue {
                line_number: group.line_number,
                section: "Proxy Group".into(),
                source: group.source.clone(),
                severity: "warning".into(),
                kind: "degraded".into(),
                message: reason,
            });
        }
    }

    // Red Line 1: Dependency closure & anti-silent-DIRECT-fallback validation.
    // Compute which nodes and groups have at least one valid non-cyclic non-DIRECT exit.
    let mut usable_non_direct: BTreeSet<&str> = BTreeSet::new();
    let mut usable_any: BTreeSet<&str> = BTreeSet::from(["DIRECT"]);
    let group_map: BTreeMap<&str, &surge_conf::ProxyGroup> = config
        .proxy_groups
        .iter()
        .map(|g| (g.name.as_str(), g))
        .collect();

    loop {
        let before_nd = usable_non_direct.len();
        let before_any = usable_any.len();

        for (&name, detour) in &node_detours {
            if forbidden_nodes.contains(name) {
                continue;
            }
            let detour_ok = detour.is_none_or(|tag| usable_any.contains(tag));
            if detour_ok {
                usable_non_direct.insert(name);
                usable_any.insert(name);
            }
        }

        for group in &config.proxy_groups {
            let name = group.name.as_str();
            let resolves_reject = resolve_policy_chain(config, name, &opts.selected_policies)
                .last()
                .is_some_and(|leaf| is_reject_policy(leaf));
            let has_usable_non_direct = group
                .proxies
                .iter()
                .map(|m| canonical_policy_tag(m))
                .any(|m| usable_non_direct.contains(m));
            let declared_non_direct = group.proxies.iter().any(|m| {
                let tag = canonical_policy_tag(m);
                tag != "DIRECT" && !is_reject_policy(tag)
            });
            let declared_direct = group
                .proxies
                .iter()
                .any(|m| canonical_policy_tag(m) == "DIRECT");

            if has_usable_non_direct {
                usable_non_direct.insert(name);
                usable_any.insert(name);
            } else if resolves_reject {
                usable_any.insert(name);
            } else if !declared_non_direct && declared_direct && emitted.contains_key(name) {
                // Group was intentionally configured with DIRECT only (e.g. `Home = select, DIRECT`).
                usable_any.insert(name);
            }
        }

        if usable_non_direct.len() == before_nd && usable_any.len() == before_any {
            break;
        }
    }
    usable_any.insert("GLOBAL");

    // Check referenced groups and rules for missing/unusable/degraded-to-DIRECT policies.
    let mut seen_final = false;
    let mut reported_unusable_groups = BTreeSet::new();
    for rule in &config.rules {
        let line = rule.line_number;
        if seen_final {
            errors.insert((line, "FINAL 必须是最后一条规则".to_owned()));
        }
        seen_final |= rule.kind == RuleKind::Final;

        collect_rule_compat(rule, opts, &mut compat);

        let policy_tag = canonical_policy_tag(&rule.policy);
        if !is_reject_policy(policy_tag) && !usable_any.contains(policy_tag) {
            if let Some(group) = group_map.get(policy_tag) {
                if reported_unusable_groups.insert(group.name.as_str()) {
                    let declared_non_direct = group.proxies.iter().any(|m| {
                        let tag = canonical_policy_tag(m);
                        tag != "DIRECT" && !is_reject_policy(tag)
                    });
                    let msg = if declared_non_direct {
                        "策略组所有非直连出口均不可用，已阻断应用以防无提示回退 DIRECT"
                    } else {
                        "策略组缺少可用出口或形成循环"
                    };
                    errors.insert((group.line_number, msg.to_owned()));
                }
            }
            let reason = if rule.kind == RuleKind::Final {
                "FINAL 引用未知、未编译或无可用非直连出口的策略（禁止无提示回退 DIRECT）"
            } else {
                "规则引用未知、未编译或无可用非直连出口的策略"
            };
            errors.insert((line, reason.to_owned()));
        }
    }

    if opts.outbound_mode == OutboundMode::Rule && !seen_final {
        errors.insert((
            config.rules.last().map_or(1, |rule| rule.line_number),
            "需要显式 FINAL 策略".to_owned(),
        ));
    }

    // Compatibility checks for Map Local (`file` skipped) and Scripts (non-HTTP parsed-only).
    for entry in &config.map_locals {
        if entry.data_type == MapLocalDataType::File {
            let msg = "Map Local 的 file 类型不支持宿主机本地文件，已跳过".to_owned();
            warnings.insert((entry.line_number, msg.clone()));
            compat.push(LinuxCompatibilityIssue {
                line_number: entry.line_number,
                section: "Map Local".into(),
                source: entry.source.clone(),
                severity: "warning".into(),
                kind: "skipped".into(),
                message: msg,
            });
        }
    }

    for script in &config.scripts {
        let kind = script.effective_kind();
        if !matches!(kind, ScriptKind::HttpRequest | ScriptKind::HttpResponse) {
            let msg = format!(
                "脚本类型 {} 仅解析，Linux Server 不执行该类型脚本",
                script.script_type
            );
            warnings.insert((script.line_number, msg.clone()));
            compat.push(LinuxCompatibilityIssue {
                line_number: script.line_number,
                section: "Script".into(),
                source: script.source.clone(),
                severity: "warning".into(),
                kind: "parsed-only".into(),
                message: msg,
            });
        }
    }

    let formatted_errors: Vec<String> = errors
        .into_iter()
        .map(|(line, reason)| format!("L{line}: {reason}"))
        .collect();
    let formatted_warnings: Vec<String> = warnings
        .into_iter()
        .map(|(line, reason)| format!("L{line}: {reason}"))
        .collect();

    LinuxValidationReport {
        valid: formatted_errors.is_empty(),
        errors: formatted_errors,
        warnings: formatted_warnings,
        compatibility_issues: compat,
    }
}

fn collect_rule_compat(
    rule: &SurgeRule,
    opts: &CompileOptions,
    compat: &mut Vec<LinuxCompatibilityIssue>,
) {
    let push = |compat: &mut Vec<LinuxCompatibilityIssue>, kind: &str, msg: String| {
        compat.push(LinuxCompatibilityIssue {
            line_number: rule.line_number,
            section: "Rule".into(),
            source: rule.source.clone(),
            severity: "warning".into(),
            kind: kind.into(),
            message: msg,
        });
    };
    match rule.kind {
        RuleKind::ProcessName | RuleKind::ProcessPath => {
            push(
                compat,
                "skipped",
                "Linux Server 转发流量无法识别远端进程，已跳过进程规则".into(),
            );
        }
        RuleKind::PackageName => {
            push(
                compat,
                "skipped",
                "PACKAGE-NAME 仅适用于 Android，Linux Server 已跳过".into(),
            );
        }
        RuleKind::GeoIp if !rule.pattern.eq_ignore_ascii_case("CN") => {
            push(
                compat,
                "skipped",
                "当前仅支持 GEOIP,CN，其他地区代码已跳过".into(),
            );
        }
        RuleKind::GeoIp
            if opts
                .local_geoip_cn_srs
                .as_ref()
                .is_none_or(|p| !p.is_file()) =>
        {
            push(
                compat,
                "skipped",
                "缺少 geoip-cn.srs，已跳过 GEOIP,CN 规则".into(),
            );
        }
        RuleKind::RuleSet | RuleKind::DomainSet => {
            let pattern = rule.pattern.trim();
            if !(rule.kind == RuleKind::RuleSet && pattern.eq_ignore_ascii_case("LAN"))
                && !opts
                    .remote_rule_sets
                    .get(pattern)
                    .is_some_and(|p| p.is_file())
            {
                push(
                    compat,
                    "skipped",
                    "远程规则集尚未缓存，将在同步缓存后生效".into(),
                );
            }
        }
        RuleKind::Unknown => {
            push(
                compat,
                "unsupported",
                "未知或不受支持的规则类型，已跳过".into(),
            );
        }
        _ => {}
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;

    fn sample_profile() -> SurgeConfig {
        parse_surge_conf_raw(
            r#"
#!MANAGED-CONFIG https://example.com/sub.conf interval=43200
[General]
dns-server = 223.5.5.5
ipv6 = false
[Proxy]
Relay = socks5, 198.51.100.10, 1080
Legacy = snell, 198.51.100.20, 443, psk=secret
[Proxy Group]
Proxy = select, Relay, Legacy, DIRECT
Balanced = load-balance, Relay, DIRECT
AdBlock = select, REJECT, DIRECT
[MITM]
enable = true
hostname = *.example.com
[Map Local]
^https://example.com/local data-type=file data=/etc/passwd
[Script]
daily = type=cron, cronexp="0 0 * * *", script-path=https://example.com/cron.js
[Rule]
PROCESS-NAME,curl,DIRECT
PACKAGE-NAME,com.example.app,DIRECT
DOMAIN,ads.example.com,AdBlock
GEOIP,CN,DIRECT
FINAL,Proxy
"#,
        )
    }

    #[test]
    fn compiles_gateway_dns_lan_explicit_internal_fetch_and_mitm() {
        let dir = tempfile::tempdir().unwrap();
        let srs = dir.path().join("geoip-cn.srs");
        fs::write(&srs, b"srs-fixture").unwrap();
        let cfg = sample_profile();
        let opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            tun_enabled: false,
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
            local_geoip_cn_srs: Some(srs),
            mitm: Some(MitmCompileBridge {
                mitm_listen_port: 31123,
                mitm_out_user: "out-u".into(),
                mitm_out_pass: "out-p".into(),
                mitm_reinject_port: 31124,
                mitm_in_user: "in-u".into(),
                mitm_in_pass: "in-p".into(),
                redact_secrets_for_preview: false,
            }),
            ..Default::default()
        };
        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: true,
            gateway_dns_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 1053,
            }),
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6152,
            }),
            lan_socks_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6153,
            }),
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: 6154,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![8443],
            blocked_internal_cidrs: vec!["192.168.1.2/32".into()],
            trusted_ruleset_dir: Some(dir.path().to_path_buf()),
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: vec!["-panel.local:0".into()],
            dns_probe_domain: Some(DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN.into()),
        };
        let plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();
        let root = &plan.config_json;

        // gateway_tun_enabled must emit surgetun0 + default_mark 0x5355 even when tun_enabled == false
        assert_eq!(root["route"]["default_mark"], 0x5355);
        let inbounds = root["inbounds"].as_array().unwrap();
        assert!(inbounds
            .iter()
            .any(|i| i["tag"] == "tun-in" && i["interface_name"] == "surgetun0"));
        assert!(inbounds.iter().any(|i| i["tag"] == "gateway-dns-in"
            && i["listen"] == "192.168.1.2"
            && i["listen_port"] == 1053));
        assert!(inbounds
            .iter()
            .any(|i| i["tag"] == "lan-mixed-in" && i["listen"] == "192.168.1.2"));
        assert!(inbounds
            .iter()
            .any(|i| i["tag"] == "lan-socks-in" && i["listen"] == "192.168.1.2"));
        assert!(inbounds.iter().any(|i| i["tag"] == "internal-fetch-in"
            && i["listen"] == "127.0.0.1"
            && i["listen_port"] == 6154));
        assert!(inbounds
            .iter()
            .any(|i| i["tag"] == "mitm-in" && i["listen_port"] == 31124));

        let rules = root["route"]["rules"].as_array().unwrap();
        // gateway-dns-in: sniff -> hijack-dns -> reject
        assert_eq!(
            rules[0],
            json!({"inbound": ["gateway-dns-in"], "action": "sniff"})
        );
        assert_eq!(
            rules[1],
            json!({"inbound": ["gateway-dns-in"], "protocol": "dns", "action": "hijack-dns"})
        );
        assert_eq!(
            rules[2],
            json!({"inbound": ["gateway-dns-in"], "action": "reject"})
        );

        // internal-fetch-in: resolve + non-public/metadata/internal-port reject
        assert!(rules
            .iter()
            .any(|r| r["inbound"] == json!(["internal-fetch-in"]) && r["action"] == "resolve"));
        assert!(rules.iter().any(|r| {
            r["inbound"] == json!(["internal-fetch-in"])
                && r["action"] == "reject"
                && r["ip_cidr"].as_array().is_some_and(|a| {
                    a.contains(&json!("169.254.0.0/16")) && a.contains(&json!("192.88.99.0/24"))
                })
        }));

        // Client inbound loopback/metadata/19090/MITM port protection
        assert!(rules.iter().any(|r| {
            r["action"] == "reject"
                && r["ip_cidr"].as_array().is_some_and(|a| {
                    a.contains(&json!("127.0.0.0/8"))
                        && a.contains(&json!("::1/128"))
                        && a.contains(&json!("169.254.0.0/16"))
                })
        }));
        assert!(rules.iter().any(|r| {
            r["action"] == "reject"
                && r["port"].as_array().is_some_and(|a| {
                    a.contains(&json!(19090))
                        && a.contains(&json!(31123))
                        && a.contains(&json!(31124))
                })
        }));

        // MITM rules exclude both mitm-in and internal-fetch-in
        assert!(rules.iter().any(|r| {
            r["outbound"] == "mitm-out"
                && r["rules"][0]["inbound"]
                    == json!(["mitm-in", "internal-fetch-in", "gateway-dns-in"])
        }));

        // GEOIP,CN compiled
        assert!(root["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rs| rs["tag"] == "geoip-cn"));

        // Compat diagnostics captured in warnings
        let joined = plan.warnings.join("\n");
        assert!(joined.contains("snell"));
        assert!(joined.contains("LoadBalance"));
        assert!(joined.contains("Map Local"));
        assert!(joined.contains("cron"));
    }

    #[test]
    fn refuses_silent_direct_fallback_local_paths_non_loopback_controller_and_untrusted_rulesets() {
        let base_opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            controller_secret: "secret-token".into(),
            ..Default::default()
        };
        let linux_opts = LinuxServerCompileOptions::default();

        // Red Line 1: Group whose only non-DIRECT member failed to compile must NOT silently fall back to DIRECT
        let broken_group = parse_surge_conf_raw(
            "[Proxy]\nOnlySnell = snell, 198.51.100.1, 443, psk=abc\n\
             [Proxy Group]\nProxy = select, OnlySnell, DIRECT\n\
             [Rule]\nFINAL,Proxy\n",
        );
        let err = compile_linux_server(&broken_group, &base_opts, &linux_opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("无提示回退 DIRECT"), "{err}");

        // Red Line 2: Local key path parameter is rejected
        let local_key = parse_surge_conf_raw(
            "[Proxy]\nNode = ssh, 198.51.100.1, 22, username=root, private-key-path=/etc/shadow\n\
             [Rule]\nFINAL,Node\n",
        );
        let err = compile_linux_server(&local_key, &base_opts, &linux_opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("宿主机本地文件路径"), "{err}");

        // Red Line 3: Non-loopback clash_api is rejected
        let valid = parse_surge_conf_raw("[Rule]\nFINAL,DIRECT\n");
        let mut bad_ctrl = base_opts.clone();
        bad_ctrl.controller_addr = "0.0.0.0:19090".into();
        assert!(compile_linux_server(&valid, &bad_ctrl, &linux_opts).is_err());

        // Red Line 4: Ruleset outside trusted_ruleset_dir is rejected
        let trusted = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_rs = outside.path().join("evil.json");
        fs::write(&outside_rs, r#"{"version":3,"rules":[]}"#).unwrap();
        let mut untrusted_opts = base_opts.clone();
        untrusted_opts
            .remote_rule_sets
            .insert("https://example.com/a.list".into(), outside_rs);
        let scoped = LinuxServerCompileOptions {
            trusted_ruleset_dir: Some(trusted.path().to_path_buf()),
            ..Default::default()
        };
        let err = compile_linux_server(&valid, &untrusted_opts, &scoped)
            .unwrap_err()
            .to_string();
        assert!(err.contains("受信任私有规则集目录"), "{err}");
    }

    #[test]
    fn enforces_post_resolve_ssrf_guards_mitm_exclusions_and_local_watchdog_dns() {
        let cfg = parse_surge_conf_raw(
            r#"
[General]
dns-server = 223.5.5.5
ipv6 = false

[Host]
evil.example.com = 127.0.0.1
*.evil-wild.example = 192.168.1.2

[Proxy]
Relay = socks5, 198.51.100.10, 1080

[Proxy Group]
Proxy = select, Relay

[MITM]
enable = true
hostname = *

[Rule]
DOMAIN-SUFFIX,proxied.example,Proxy
DOMAIN-SUFFIX,direct-site.example,DIRECT
FINAL,DIRECT
"#,
        );
        let opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            tun_enabled: false,
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            mitm: Some(MitmCompileBridge {
                mitm_listen_port: 31123,
                mitm_out_user: "out-u".into(),
                mitm_out_pass: "out-p".into(),
                mitm_reinject_port: 31124,
                mitm_in_user: "in-u".into(),
                mitm_in_pass: "in-p".into(),
                redact_secrets_for_preview: false,
            }),
            ..Default::default()
        };
        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: true,
            gateway_dns_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 1053,
            }),
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6152,
            }),
            lan_socks_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6153,
            }),
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: 6154,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![8443],
            blocked_internal_cidrs: vec!["192.168.1.2/32".into()],
            trusted_ruleset_dir: None,
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: vec![
                "-localhost:0".into(),
                "-127.0.0.1:0".into(),
                "-panel.local:0".into(),
            ],
            dns_probe_domain: None,
        };
        let plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();

        // P0-2: dns.rules[0] MUST bind default watchdog probe domain to dns-local.
        let dns_rules = plan.config_json["dns"]["rules"].as_array().unwrap();
        assert_eq!(
            dns_rules[0]["domain"],
            json!([DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN])
        );
        assert_eq!(dns_rules[0]["server"], "dns-local");

        let rules = plan.config_json["route"]["rules"].as_array().unwrap();

        // P0-1a: [Host] exact & wildcard resolve rules MUST exclude `internal-fetch-in` via logical AND + invert.
        let host_resolves: Vec<&Value> = rules
            .iter()
            .filter(|r| {
                r["action"] == "resolve"
                    && r["type"] == "logical"
                    && r["rules"].as_array().is_some_and(|sub| {
                        sub.iter().any(|s| {
                            s.get("domain")
                                .is_some_and(|d| d.to_string().contains("evil.example.com"))
                                || s.get("domain_suffix")
                                    .is_some_and(|d| d.to_string().contains(".evil-wild.example"))
                        })
                    })
                    && r.get("server").and_then(Value::as_str) != Some("dns-local")
            })
            .collect();
        assert_eq!(
            host_resolves.len(),
            2,
            "expected exact and wildcard [Host] resolve rules: {rules:?}"
        );
        for hr in &host_resolves {
            assert_eq!(hr["type"], "logical");
            assert_eq!(hr["mode"], "and");
            let sub = hr["rules"].as_array().unwrap();
            assert!(
                sub.iter()
                    .any(|s| s["inbound"] == json!(["internal-fetch-in"]) && s["invert"] == true),
                "[Host] resolve rule must exclude internal-fetch-in: {hr}"
            );
        }

        // P0-1b: `mitm-in` MUST be included in client CIDR & management-port reject guards.
        assert!(
            rules.iter().any(|r| {
                r["action"] == "reject"
                    && r["inbound"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "mitm-in"))
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "127.0.0.0/8"))
            }),
            "mitm-in must be covered by client loopback/metadata reject guard"
        );

        // P0-1c: `proxied.example` -> `Proxy` MUST appear BEFORE any broad dns-local resolve,
        // so proxy rules do not leak DNS locally, while `direct-site.example` -> `DIRECT` and
        // `FINAL,DIRECT` MUST be preceded by `dns-local` resolve + post-resolve reject guards.
        let proxy_rule_idx = rules
            .iter()
            .position(|r| {
                r["domain_suffix"] == json!(["proxied.example"]) && r["outbound"] == "Proxy"
            })
            .expect("proxied.example rule");
        let direct_rule_idx = rules
            .iter()
            .position(|r| {
                r["domain_suffix"] == json!(["direct-site.example"]) && r["outbound"] == "DIRECT"
            })
            .expect("direct-site.example rule");
        let direct_resolve_idx = rules
            .iter()
            .position(|r| {
                r["action"] == "resolve"
                    && r["server"] == "dns-local"
                    && r.to_string().contains("direct-site.example")
            })
            .expect("targeted dns-local resolve before DIRECT rule");
        assert!(proxy_rule_idx < direct_resolve_idx);
        assert!(direct_resolve_idx < direct_rule_idx);
        // Post-resolve reject guard must sit strictly between direct_resolve_idx and direct_rule_idx.
        assert!(
            rules[(direct_resolve_idx + 1)..direct_rule_idx]
                .iter()
                .any(|r| {
                    r["action"] == "reject"
                        && r["ip_cidr"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "169.254.0.0/16"))
                }),
            "missing post-resolve SSRF reject guard before DIRECT rule"
        );
        // Before FINAL,DIRECT there must also be a final dns-local resolve + post-resolve guard.
        let final_resolve_idx = rules
            .iter()
            .rposition(|r| {
                r["action"] == "resolve"
                    && r["server"] == "dns-local"
                    && !r.to_string().contains("direct-site.example")
            })
            .expect("final dns-local resolve before FINAL,DIRECT");
        assert!(final_resolve_idx > direct_rule_idx);
        assert!(
            rules[(final_resolve_idx + 1)..].iter().any(|r| {
                r["action"] == "reject"
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "127.0.0.0/8"))
            }),
            "missing post-resolve reject guard before FINAL,DIRECT"
        );

        // P1-4: Mandatory `:0` management exclusions must be active in both MitmHostnameMatcher
        // and the compiled sing-box `mitm-out` route rules even when profile sets `hostname = *`!
        let eff_mitm = effective_mitm_config(&cfg, &linux_opts);
        let matcher = surge_conf::MitmHostnameMatcher::new(
            &eff_mitm.mitm.hostnames,
            eff_mitm.mitm.tcp_connection,
        );
        assert!(!matcher.matches("localhost", 8443));
        assert!(!matcher.matches("127.0.0.1", 8443));
        assert!(!matcher.matches("panel.local", 8443));
        assert!(!matcher.matches("panel.local", 443));
        assert!(matcher.matches("api.example.com", 443));
        assert!(
            rules.iter().any(|r| {
                r["outbound"] == "mitm-out"
                    && r["type"] == "logical"
                    && r.to_string().contains("panel.local")
                    && r.to_string().contains("localhost")
            }),
            "compiled mitm-out rule must enforce mandatory management exclusions: {rules:?}"
        );
    }

    #[test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    fn compiled_linux_server_passes_sing_box_check() {
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let dir = tempfile::tempdir().unwrap();
        let ruleset = dir.path().join("custom.json");
        fs::write(
            &ruleset,
            r#"{"version":3,"rules":[{"domain_suffix":["example.org"]}]}"#,
        )
        .unwrap();
        let cfg = parse_surge_conf_raw(
            r#"
[General]
dns-server = 223.5.5.5
ipv6 = false
[Host]
exact.local.test = 198.51.100.20
*.wild.local.test = 198.51.100.21
[Proxy]
Relay = socks5, 198.51.100.10, 1080
[Proxy Group]
Proxy = select, Relay, DIRECT
[MITM]
enable = true
hostname = *
[Rule]
RULE-SET,https://example.com/custom.list,Proxy
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,direct-ok.example,DIRECT
FINAL,DIRECT
"#,
        );
        let mut opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            tun_enabled: false,
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            mitm: Some(MitmCompileBridge {
                mitm_listen_port: 31123,
                mitm_out_user: "out-u".into(),
                mitm_out_pass: "out-p".into(),
                mitm_reinject_port: 31124,
                mitm_in_user: "in-u".into(),
                mitm_in_pass: "in-p".into(),
                redact_secrets_for_preview: false,
            }),
            ..Default::default()
        };
        opts.remote_rule_sets
            .insert("https://example.com/custom.list".into(), ruleset);
        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: true,
            gateway_dns_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 1053,
            }),
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6152,
            }),
            lan_socks_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 6153,
            }),
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: 6154,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![8443],
            blocked_internal_cidrs: vec!["192.168.1.2/32".into()],
            trusted_ruleset_dir: Some(dir.path().to_path_buf()),
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: vec![
                "-localhost:0".into(),
                "-127.0.0.1:0".into(),
                "-panel.local:0".into(),
            ],
            dns_probe_domain: Some(DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN.into()),
        };
        let plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();
        let config_path = dir.path().join("candidate.json");
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&plan.config_json).unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new(binary)
            .arg("check")
            .arg("-c")
            .arg(&config_path)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sing-box check failed:\n{}\nconfig:\n{}",
            String::from_utf8_lossy(&output.stderr),
            serde_json::to_string_pretty(&plan.config_json).unwrap()
        );
    }

    #[test]
    fn post_resolve_guard_covers_auto_direct_runtime_selection_unspecified_mapped_and_internal_fetch_exclusion(
    ) {
        // Profile with NO GEOIP / resolving IP-CIDR rules, testing:
        // - P0-1: `fallback` / nested `url-test`->`smart` reachable to DIRECT, and runtime
        //   selected `Proxy -> DIRECT` / `GLOBAL -> DIRECT`
        // - P0-2: `0.0.0.0/8`, `::/128`, `::ffff:*` in both CLIENT_BLOCKED_DEST_CIDRS and mgmt_target_cidrs
        // - P1-2: `webui_port = 443` and `lan_mixed_listen = 8080` NOT globally blocked on internal-fetch-in
        // - P1-3: EVERY `build_dns_local_resolve_rule` excludes `internal-fetch-in` via logical AND
        let cfg = parse_surge_conf_raw(
            r#"
[General]
dns-server = 223.5.5.5
ipv6 = false

[Proxy]
Relay = socks5, 198.51.100.10, 1080

[Proxy Group]
Proxy = select, Relay, DIRECT
AutoFallback = fallback, Relay, DIRECT
SubSmart = smart, Relay, DIRECT
NestedAuto = url-test, SubSmart, Relay

[Rule]
DOMAIN-SUFFIX,auto-fb.example,AutoFallback
DOMAIN-SUFFIX,nested-auto.example,NestedAuto
DOMAIN-SUFFIX,selected.example,Proxy
FINAL,Proxy
"#,
        );
        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: true,
            gateway_dns_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 1053,
            }),
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 8080,
            }),
            lan_socks_listen: None,
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: 6154,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![443],
            blocked_internal_cidrs: vec!["192.168.1.2/32".into(), "93.184.216.34/32".into()],
            trusted_ruleset_dir: None,
            allow_mitm: true,
            redact_secrets_for_preview: false,
            mandatory_mitm_exclusions: Vec::new(),
            dns_probe_domain: None,
        };

        // 1. Default selection: Proxy -> Relay. AutoFallback and NestedAuto MUST still emit
        //    targeted `dns-local` resolve (excluding `internal-fetch-in`) + post-resolve guards.
        let opts_proxy = CompileOptions {
            target: CompileTarget::LinuxServer,
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            selected_policies: BTreeMap::from([("Proxy".into(), "Relay".into())]),
            ..Default::default()
        };
        let plan_proxy = compile_linux_server(&cfg, &opts_proxy, &linux_opts).unwrap();
        let rules = plan_proxy.config_json["route"]["rules"].as_array().unwrap();

        for (domain, out_tag) in [
            ("auto-fb.example", "AutoFallback"),
            ("nested-auto.example", "NestedAuto"),
        ] {
            let route_idx = rules
                .iter()
                .position(|r| r["domain_suffix"] == json!([domain]) && r["outbound"] == out_tag)
                .unwrap_or_else(|| panic!("missing route rule for {domain}"));
            let resolve_idx = rules[..route_idx]
                .iter()
                .rposition(|r| {
                    r["action"] == "resolve"
                        && r["server"] == "dns-local"
                        && r.to_string().contains(domain)
                })
                .unwrap_or_else(|| panic!("missing dns-local resolve before {out_tag}"));
            // P1-3: resolve rule MUST exclude `internal-fetch-in` via logical AND + invert.
            let res_rule = &rules[resolve_idx];
            assert_eq!(res_rule["type"], "logical");
            assert_eq!(res_rule["mode"], "and");
            assert!(
                res_rule["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["inbound"] == json!(["internal-fetch-in"]) && s["invert"] == true),
                "dns-local resolve for {domain} must exclude internal-fetch-in: {res_rule}"
            );
            // P0-2: post-resolve guard right between resolve and route rule must block 0.0.0.0/8,
            // ::/128, and IPv4-mapped IPv6 prefixes.
            assert!(
                rules[(resolve_idx + 1)..route_idx].iter().any(|r| {
                    r["action"] == "reject"
                        && r["ip_cidr"].as_array().is_some_and(|a| {
                            a.contains(&json!("0.0.0.0/8"))
                                && a.contains(&json!("::/128"))
                                && a.contains(&json!("::ffff:0.0.0.0/104"))
                                && a.contains(&json!("::ffff:169.254.0.0/112"))
                                && a.contains(&json!("::ffff:100.100.100.200/128"))
                        })
                }),
                "missing P0-2 CLIENT_BLOCKED_DEST_CIDRS post-resolve guard for {domain}"
            );
            assert!(
                rules[(resolve_idx + 1)..route_idx].iter().any(|r| {
                    r["action"] == "reject"
                        && r["port"]
                            .as_array()
                            .is_some_and(|p| p.contains(&json!(443)))
                        && r["ip_cidr"].as_array().is_some_and(|a| {
                            a.contains(&json!("0.0.0.0/8"))
                                && a.contains(&json!("::/128"))
                                && a.contains(&json!("::ffff:0.0.0.0/104"))
                                && a.contains(&json!("93.184.216.34/32"))
                                && a.contains(&json!("::ffff:93.184.216.34/128"))
                        })
                }),
                "missing P0-2 mgmt_target_cidrs post-resolve guard for {domain}"
            );
        }

        // P1-2: `internal-fetch-in` port reject rule MUST NOT block 443 or 8080 globally!
        let fetch_port_rule = rules
            .iter()
            .find(|r| {
                r["inbound"] == json!(["internal-fetch-in"])
                    && r["action"] == "reject"
                    && r.get("port").is_some()
            })
            .expect("internal-fetch-in internal port rule");
        let fetch_ports = fetch_port_rule["port"].as_array().unwrap();
        assert!(!fetch_ports.contains(&json!(443)), "{fetch_port_rule}");
        assert!(!fetch_ports.contains(&json!(8080)), "{fetch_port_rule}");
        assert!(fetch_ports.contains(&json!(19090)), "{fetch_port_rule}");
        assert!(fetch_ports.contains(&json!(6154)), "{fetch_port_rule}");
        assert!(fetch_ports.contains(&json!(1053)), "{fetch_port_rule}");

        // 2. Runtime switch: `Proxy -> DIRECT` MUST add dns-local resolve + post-resolve guards
        //    for BOTH `selected.example` AND `FINAL,Proxy`.
        let opts_direct = CompileOptions {
            selected_policies: BTreeMap::from([("Proxy".into(), "DIRECT".into())]),
            ..opts_proxy.clone()
        };
        let plan_direct = compile_linux_server(&cfg, &opts_direct, &linux_opts).unwrap();
        let rules_direct = plan_direct.config_json["route"]["rules"]
            .as_array()
            .unwrap();
        let final_resolve = rules_direct
            .iter()
            .rposition(|r| {
                r["action"] == "resolve"
                    && r["server"] == "dns-local"
                    && !r.to_string().contains("selected.example")
                    && !r.to_string().contains("auto-fb.example")
                    && !r.to_string().contains("nested-auto.example")
            })
            .expect("missing final dns-local resolve after switching Proxy -> DIRECT");
        assert!(
            rules_direct[final_resolve]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["inbound"] == json!(["internal-fetch-in"]) && s["invert"] == true),
            "final dns-local resolve must exclude internal-fetch-in"
        );
        assert!(rules_direct[(final_resolve + 1)..]
            .iter()
            .any(|r| r["action"] == "reject" && r["ip_cidr"].to_string().contains("0.0.0.0/8")));

        // 3. OutboundMode::Global with `GLOBAL -> DIRECT` and `GLOBAL -> AutoFallback` MUST both
        //    emit final dns-local resolve (excluding internal-fetch-in) + post-resolve guards.
        for choice in ["DIRECT", "AutoFallback"] {
            let opts_global = CompileOptions {
                outbound_mode: OutboundMode::Global,
                selected_policies: BTreeMap::from([("GLOBAL".into(), choice.into())]),
                ..opts_proxy.clone()
            };
            let plan_global = compile_linux_server(&cfg, &opts_global, &linux_opts).unwrap();
            let rules_global = plan_global.config_json["route"]["rules"]
                .as_array()
                .unwrap();
            let res_idx = rules_global
                .iter()
                .rposition(|r| r["action"] == "resolve" && r["server"] == "dns-local")
                .unwrap_or_else(|| panic!("missing resolve rule for GLOBAL -> {choice}"));
            assert!(
                rules_global[res_idx]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["inbound"] == json!(["internal-fetch-in"]) && s["invert"] == true),
                "GLOBAL -> {choice} resolve must exclude internal-fetch-in"
            );
            assert!(
                rules_global[(res_idx + 1)..].iter().any(|r| {
                    r["action"] == "reject"
                        && r["ip_cidr"].to_string().contains("::ffff:0.0.0.0/104")
                }),
                "GLOBAL -> {choice} missing post-resolve guard"
            );
        }
    }

    #[test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    fn compiled_linux_server_round2_guards_pass_sing_box_check() {
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let dir = tempfile::tempdir().unwrap();
        let cfg = parse_surge_conf_raw(
            r#"
[General]
dns-server = 223.5.5.5
ipv6 = false
[Proxy]
Relay = socks5, 198.51.100.10, 1080
[Proxy Group]
Proxy = select, Relay, DIRECT
Auto = fallback, Relay, DIRECT
[Rule]
DOMAIN-SUFFIX,auto.example,Auto
FINAL,Proxy
"#,
        );
        let opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            selected_policies: BTreeMap::from([("Proxy".into(), "DIRECT".into())]),
            ..Default::default()
        };
        let linux_opts = LinuxServerCompileOptions {
            gateway_tun_enabled: true,
            gateway_dns_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 1053,
            }),
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "192.168.1.2".into(),
                port: 8080,
            }),
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: 6154,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![443],
            blocked_internal_cidrs: vec![
                "192.168.1.2/32".into(),
                "::ffff:192.168.1.2/128".into(),
                "93.184.216.34/32".into(),
                "::ffff:93.184.216.34/128".into(),
            ],
            ..Default::default()
        };
        let plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();
        let config_path = dir.path().join("round2-candidate.json");
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&plan.config_json).unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new(binary)
            .arg("check")
            .arg("-c")
            .arg(&config_path)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sing-box check failed:\n{}\nconfig:\n{}",
            String::from_utf8_lossy(&output.stderr),
            serde_json::to_string_pretty(&plan.config_json).unwrap()
        );
    }

    #[tokio::test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    async fn real_sing_box_internal_fetch_blocks_host_public_ip_and_allows_public_443() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::net::Ipv4Addr;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream, UdpSocket};

        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let dir = tempfile::tempdir().unwrap();

        // 1. Minimal mock UDP DNS server on loopback returning:
        //    - host-rebind.test -> 93.184.216.34 (host public IP in `blocked_internal_cidrs`)
        //    - public-sub.test  -> 1.1.1.1 (non-host public IP)
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                let mut pos = 12usize;
                let mut labels = Vec::new();
                while pos < n {
                    let len = buf[pos] as usize;
                    pos += 1;
                    if len == 0 || pos + len > n {
                        break;
                    }
                    labels.push(String::from_utf8_lossy(&buf[pos..pos + len]).to_ascii_lowercase());
                    pos += len;
                }
                if pos + 4 > n {
                    continue;
                }
                let qend = pos + 4;
                let qname = labels.join(".");
                let answer_ip: Option<Ipv4Addr> = if qname == "host-rebind.test" {
                    Some(Ipv4Addr::new(93, 184, 216, 34))
                } else if qname == "public-sub.test" {
                    Some(Ipv4Addr::new(1, 1, 1, 1))
                } else {
                    None
                };
                let mut resp = Vec::with_capacity(qend + 16);
                resp.extend_from_slice(&buf[0..2]); // txid
                if let Some(ip) = answer_ip {
                    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response NOERROR
                    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
                    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&buf[12..qend]);
                    resp.extend_from_slice(&0xc00cu16.to_be_bytes()); // name ptr
                    resp.extend_from_slice(&1u16.to_be_bytes()); // A
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
                    resp.extend_from_slice(&ip.octets());
                } else {
                    resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&buf[12..qend]);
                }
                let _ = dns_sock.send_to(&resp, peer).await;
            }
        });

        // 2. Trap upstream SOCKS5 server counting every connection routed to `Relay`.
        let trap_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap_socks.local_addr().unwrap().port();
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let trap_hits_clone = Arc::clone(&trap_hits);
        let trap_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = trap_socks.accept().await {
                trap_hits_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 3];
                    if s.read_exact(&mut hdr).await.is_ok() {
                        let _ = s.write_all(&[5, 0]).await;
                        let mut req = [0u8; 4];
                        if s.read_exact(&mut req).await.is_ok() {
                            match req[3] {
                                1 => {
                                    let mut skip = [0u8; 6];
                                    let _ = s.read_exact(&mut skip).await;
                                }
                                3 => {
                                    let mut len = [0u8; 1];
                                    if s.read_exact(&mut len).await.is_ok() {
                                        let mut skip = vec![0u8; len[0] as usize + 2];
                                        let _ = s.read_exact(&mut skip).await;
                                    }
                                }
                                4 => {
                                    let mut skip = [0u8; 18];
                                    let _ = s.read_exact(&mut skip).await;
                                }
                                _ => {}
                            }
                            let _ = s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await;
                            let mut http_req = [0u8; 1024];
                            let _ = s.read(&mut http_req).await;
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                        }
                    }
                });
            }
        });

        // Reserve ephemeral ports for sing-box listeners.
        let pick_port = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mixed_port = pick_port();
        let lan_mixed_port = pick_port();
        let fetch_port = pick_port();
        let ctrl_port = pick_port();

        let cfg = parse_surge_conf_raw(&format!(
            r#"
[General]
dns-server = 127.0.0.1
ipv6 = false
[Proxy]
Relay = socks5, 127.0.0.1, {trap_port}
[Rule]
FINAL,Relay
"#
        ));
        let opts = CompileOptions {
            target: CompileTarget::LinuxServer,
            mixed_port,
            socks_port: None,
            controller_addr: format!("127.0.0.1:{ctrl_port}"),
            controller_secret: "0123456789abcdef0123456789abcdef".into(),
            ..Default::default()
        };
        let linux_opts = LinuxServerCompileOptions {
            lan_mixed_listen: Some(LanListenEndpoint {
                listen: "127.0.0.1".into(),
                port: lan_mixed_port,
            }),
            internal_fetch_listen: Some(LoopbackAuthInbound {
                listen: "127.0.0.1".into(),
                port: fetch_port,
                username: "fetch-u".into(),
                password: "fetch-p".into(),
            }),
            blocked_internal_ports: vec![443],
            blocked_internal_cidrs: vec!["93.184.216.34/32".into()],
            ..Default::default()
        };
        let mut plan = compile_linux_server(&cfg, &opts, &linux_opts).unwrap();
        // Redirect `dns-local` to our unprivileged mock UDP DNS port for this live test.
        plan.config_json["dns"]["servers"][0]["server_port"] = json!(dns_port);
        let config_path = dir.path().join("live-ssrf.json");
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&plan.config_json).unwrap(),
        )
        .unwrap();

        let mut child = std::process::Command::new(binary)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sing-box");

        // Wait for `internal-fetch-in` to accept TCP connections.
        let mut ready = false;
        for _ in 0..60 {
            if TcpStream::connect(("127.0.0.1", fetch_port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "sing-box internal-fetch-in did not start");

        let auth_hdr = format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode("fetch-u:fetch-p")
        );
        let send_proxy_http = |proxy_port: u16,
                               target_url: &str,
                               host_hdr: &str,
                               with_auth: bool| {
            let auth = if with_auth {
                auth_hdr.clone()
            } else {
                String::new()
            };
            let target_url = target_url.to_owned();
            let host_hdr = host_hdr.to_owned();
            async move {
                let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
                let req = format!(
                    "GET {target_url} HTTP/1.1\r\nHost: {host_hdr}\r\n{auth}Connection: close\r\n\r\n"
                );
                let _ = s.write_all(req.as_bytes()).await;
                let mut resp = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await;
                String::from_utf8_lossy(&resp).into_owned()
            }
        };

        // Case A: `internal-fetch-in` -> `host-rebind.test:443` resolves to host public IP
        // 93.184.216.34 -> MUST be rejected by sing-box `fetch_blocked_cidrs` (0 trap hits!).
        let blocked_resp = send_proxy_http(
            fetch_port,
            "http://host-rebind.test:443/admin",
            "host-rebind.test:443",
            true,
        )
        .await;
        assert!(
            !blocked_resp.contains("200 OK"),
            "host-rebind.test:443 must be rejected by internal-fetch-in, got: {blocked_resp:?}"
        );
        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            0,
            "host-rebind.test resolving to host public IP must never reach Relay"
        );

        // Case B: `internal-fetch-in` -> `public-sub.test:443` resolves to non-host public IP
        // 1.1.1.1 -> MUST succeed even though `webui_port = 443`!
        let ok_resp = send_proxy_http(
            fetch_port,
            "http://public-sub.test:443/sub.conf",
            "public-sub.test:443",
            true,
        )
        .await;
        assert!(
            ok_resp.contains("200 OK"),
            "public-sub.test:443 must succeed when webui_port=443, got: {ok_resp:?}"
        );
        assert_eq!(trap_hits.load(Ordering::SeqCst), 1);

        // Case C: Client `lan-mixed-in` -> `0.0.0.0:443`, `[::]:443`, `[::ffff:93.184.216.34]:443`,
        // `[::ffff:169.254.169.254]:80` -> MUST ALL be rejected (0 additional trap hits!).
        for (url, host) in [
            ("http://0.0.0.0:443/", "0.0.0.0:443"),
            ("http://[::]:443/", "[::]:443"),
            (
                "http://[::ffff:93.184.216.34]:443/",
                "[::ffff:93.184.216.34]:443",
            ),
            (
                "http://[::ffff:169.254.169.254]:80/",
                "[::ffff:169.254.169.254]:80",
            ),
        ] {
            let r = send_proxy_http(lan_mixed_port, url, host, false).await;
            assert!(
                !r.contains("200 OK"),
                "client inbound {url} must be rejected by P0-2 guards, got: {r:?}"
            );
        }
        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            1,
            "blocked client P0-2 destinations must never reach Relay"
        );

        let _ = child.kill();
        let _ = child.wait();
        dns_task.abort();
        trap_task.abort();
    }
}
