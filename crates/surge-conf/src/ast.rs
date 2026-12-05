use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ManagedConfigMeta {
    pub url: String,
    pub interval_secs: Option<u64>,
    pub strict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SgModuleMeta {
    pub name: String,
    pub desc: String,
    pub category: Option<String>,
    pub default_arguments: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneralConfig {
    pub loglevel: String,
    pub dns_servers: Vec<String>,
    pub encrypted_dns_servers: Vec<String>,
    pub skip_proxy: Vec<String>,
    pub ipv6: bool,
    pub http_listen: String,
    pub socks5_listen: String,
    pub internet_test_url: String,
    pub proxy_test_url: String,
    pub test_timeout_secs: u64,
    pub tun_included_routes: Vec<String>,
    pub tun_excluded_routes: Vec<String>,
    pub extra: BTreeMap<String, String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            loglevel: "info".to_string(),
            dns_servers: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            encrypted_dns_servers: Vec::new(),
            skip_proxy: vec![
                "127.0.0.1".to_string(),
                "192.168.0.0/16".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "localhost".to_string(),
                "*.local".to_string(),
            ],
            ipv6: false,
            http_listen: "127.0.0.1:6152".to_string(),
            socks5_listen: "127.0.0.1:6153".to_string(),
            internet_test_url: "http://cp.cloudflare.com/generate_204".to_string(),
            proxy_test_url: "http://www.gstatic.com/generate_204".to_string(),
            test_timeout_secs: 5,
            tun_included_routes: vec!["0.0.0.0/0".to_string()],
            tun_excluded_routes: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Shadowsocks,
    Trojan,
    VMess,
    Hysteria2,
    Tuic,
    WireGuard,
    Http,
    Https,
    Socks5,
    Socks5Tls,
    AnyTls,
    Direct,
    Reject,
    External,
    Unsupported(String),
}

impl ProxyProtocol {
    pub fn label(&self) -> &str {
        match self {
            Self::Shadowsocks => "Shadowsocks",
            Self::Trojan => "Trojan",
            Self::VMess => "VMess",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::WireGuard => "WireGuard",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Socks5 => "SOCKS5",
            Self::Socks5Tls => "SOCKS5-TLS",
            Self::AnyTls => "AnyTLS",
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::External => "External",
            Self::Unsupported(raw) => raw.as_str(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNode {
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    pub params: BTreeMap<String, String>,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
    Subnet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroup {
    pub name: String,
    pub kind: ProxyGroupKind,
    pub proxies: Vec<String>,
    pub include_other_groups: Vec<String>,
    pub policy_path: Option<String>,
    pub policy_regex_filter: Option<String>,
    pub test_url: Option<String>,
    pub interval_secs: Option<u64>,
    pub tolerance_ms: Option<u64>,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    IpCidr6,
    GeoIp,
    ProcessName,
    ProcessPath,
    DestPort,
    SrcIp,
    Protocol,
    RuleSet,
    DomainSet,
    And,
    Or,
    Not,
    Final,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurgeRule {
    pub id: usize,
    pub line_number: usize,
    pub raw: String,
    pub source: String,
    pub kind: RuleKind,
    pub pattern: String,
    pub policy: String,
    pub no_resolve: bool,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostEntry {
    pub pattern: String,
    pub value: String,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlRewriteEntry {
    pub pattern: String,
    pub replacement: String,
    pub mode: String,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MitmConfig {
    pub skip_server_cert_verify: bool,
    pub tcp_connection: bool,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptEntry {
    pub name: String,
    pub script_type: String,
    pub pattern: Option<String>,
    pub script_path: String,
    pub requires_body: bool,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseDiagnostic {
    pub severity: DiagnosticSeverity,
    pub line_number: usize,
    pub section: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SurgeConfig {
    pub managed: Option<ManagedConfigMeta>,
    pub general: GeneralConfig,
    pub proxies: Vec<ProxyNode>,
    pub proxy_groups: Vec<ProxyGroup>,
    pub rules: Vec<SurgeRule>,
    pub hosts: Vec<HostEntry>,
    pub url_rewrites: Vec<UrlRewriteEntry>,
    pub mitm: MitmConfig,
    pub scripts: Vec<ScriptEntry>,
    pub applied_modules: Vec<SgModuleMeta>,
    pub diagnostics: Vec<ParseDiagnostic>,
}
