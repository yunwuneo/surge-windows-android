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
    #[serde(default)]
    pub arguments_desc: Option<String>,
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
    Vless,
    Hysteria2,
    Tuic,
    WireGuard,
    ShadowTls,
    Ssh,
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
            Self::Vless => "VLESS",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::WireGuard => "WireGuard",
            Self::ShadowTls => "ShadowTLS",
            Self::Ssh => "SSH",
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNode {
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    pub params: BTreeMap<String, String>,
    pub line_number: usize,
    pub source: String,
    #[serde(skip)]
    pub allow_local_keys: bool,
}

impl ProxyNode {
    pub fn is_sensitive_param(key: &str) -> bool {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "password"
                | "obfs-password"
                | "salamander-password"
                | "shadow-tls-password"
                | "private-key"
                | "private-key-path"
                | "private-key-passphrase"
                | "passphrase"
                | "token"
                | "username"
                | "uuid"
                | "psk"
                | "reality-short-id"
                | "ws-headers"
        )
    }
}

impl std::fmt::Debug for ProxyNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let params: BTreeMap<_, _> = self
            .params
            .iter()
            .map(|(key, value)| {
                let value = if Self::is_sensitive_param(key) {
                    "<redacted>"
                } else {
                    value.as_str()
                };
                (key, value)
            })
            .collect();
        f.debug_struct("ProxyNode")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("params", &params)
            .field("line_number", &self.line_number)
            .field("source", &self.source)
            .field("allow_local_keys", &self.allow_local_keys)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardSection {
    pub section_name: String,
    #[serde(default, skip_serializing)]
    pub private_key: Option<String>,
    pub self_ip: Option<String>,
    pub self_ip_v6: Option<String>,
    pub dns_server: Vec<String>,
    pub mtu: Option<u16>,
    pub prefer_ipv6: Option<bool>,
    pub peers: Vec<WireGuardPeer>,
    #[serde(default, skip_serializing)]
    pub invalid: bool,
    pub line_number: usize,
    pub source: String,
}

impl std::fmt::Debug for WireGuardSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardSection")
            .field("section_name", &self.section_name)
            .field("self_ip", &self.self_ip)
            .field("self_ip_v6", &self.self_ip_v6)
            .field("dns_server", &self.dns_server)
            .field("mtu", &self.mtu)
            .field("prefer_ipv6", &self.prefer_ipv6)
            .field("peers", &self.peers)
            .field("line_number", &self.line_number)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardPeer {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: String,
    #[serde(default, skip_serializing)]
    pub preshared_key: Option<String>,
    pub keepalive: Option<u16>,
    pub client_id: Option<String>,
}

impl std::fmt::Debug for WireGuardPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardPeer")
            .field("public_key", &self.public_key)
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint", &self.endpoint)
            .field("keepalive", &self.keepalive)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystoreEntry {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing)]
    pub base64: String,
    #[serde(default, skip_serializing)]
    pub passphrase: Option<String>,
    pub line_number: usize,
    pub source: String,
}

impl std::fmt::Debug for KeystoreEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeystoreEntry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("line_number", &self.line_number)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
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
    #[serde(default)]
    pub include_all_proxies: bool,
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub no_alert: bool,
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
    PackageName,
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

pub fn is_valid_android_package_name(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.starts_with('.')
        && !pattern.ends_with('.')
        && !pattern.contains("..")
        && pattern
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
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
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UrlRewriteMode {
    Header,
    #[serde(rename = "302")]
    Redirect302,
    #[serde(rename = "307")]
    Redirect307,
    Reject,
    #[serde(rename = "reject-200")]
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    RejectTinygif,
}

impl UrlRewriteMode {
    pub fn from_keyword(value: &str) -> Option<Self> {
        Some(match value.to_ascii_lowercase().as_str() {
            "header" => Self::Header,
            "302" => Self::Redirect302,
            "307" => Self::Redirect307,
            "reject" => Self::Reject,
            "reject-200" => Self::Reject200,
            "reject-img" => Self::RejectImg,
            "reject-dict" => Self::RejectDict,
            "reject-array" => Self::RejectArray,
            "reject-tinygif" => Self::RejectTinygif,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Redirect302 => "302",
            Self::Redirect307 => "307",
            Self::Reject => "reject",
            Self::Reject200 => "reject-200",
            Self::RejectImg => "reject-img",
            Self::RejectDict => "reject-dict",
            Self::RejectArray => "reject-array",
            Self::RejectTinygif => "reject-tinygif",
        }
    }

    pub fn is_reject(self) -> bool {
        !matches!(self, Self::Header | Self::Redirect302 | Self::Redirect307)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HeaderRewriteScope {
    HttpRequest,
    HttpResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HeaderRewriteAction {
    HeaderAdd,
    HeaderDel,
    HeaderReplace,
    HeaderReplaceRegex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderRewriteEntry {
    pub scope: HeaderRewriteScope,
    pub pattern: String,
    pub action: HeaderRewriteAction,
    pub header_name: String,
    pub value_regex: Option<String>,
    pub value: Option<String>,
    pub line_number: usize,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MapLocalDataType {
    Text,
    Base64,
    TinyGif,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapLocalEntry {
    pub pattern: String,
    pub data_type: MapLocalDataType,
    pub data: String,
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub line_number: usize,
    pub source: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MitmConfig {
    pub enable: bool,
    pub skip_server_cert_verify: bool,
    pub tcp_connection: bool,
    pub h2: bool,
    pub has_ca_p12: bool,
    pub has_ca_passphrase: bool,
    #[serde(default, skip_serializing)]
    pub ca_p12: Option<String>,
    #[serde(default, skip_serializing)]
    pub ca_passphrase: Option<String>,
    pub hostnames: Vec<String>,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enable: true,
            skip_server_cert_verify: false,
            tcp_connection: false,
            h2: false,
            has_ca_p12: false,
            has_ca_passphrase: false,
            ca_p12: None,
            ca_passphrase: None,
            hostnames: Vec::new(),
        }
    }
}

impl std::fmt::Debug for MitmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmConfig")
            .field("enable", &self.enable)
            .field("skip_server_cert_verify", &self.skip_server_cert_verify)
            .field("tcp_connection", &self.tcp_connection)
            .field("h2", &self.h2)
            .field("has_ca_p12", &self.has_ca_p12)
            .field("has_ca_passphrase", &self.has_ca_passphrase)
            .field("hostnames", &self.hostnames)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptKind {
    HttpRequest,
    HttpResponse,
    Generic,
    Cron,
    Event,
    Dns,
    Rule,
    #[serde(untagged)]
    Unsupported(String),
}

impl ScriptKind {
    pub fn from_keyword(value: &str) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "http-request" => Self::HttpRequest,
            "http-response" => Self::HttpResponse,
            "generic" => Self::Generic,
            "cron" => Self::Cron,
            "event" => Self::Event,
            "dns" => Self::Dns,
            "rule" => Self::Rule,
            _ => Self::Unsupported(value.to_string()),
        }
    }
}

impl Default for ScriptKind {
    fn default() -> Self {
        Self::Unsupported(String::new())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScriptEntry {
    pub name: String,
    pub script_type: String,
    pub pattern: Option<String>,
    pub script_path: String,
    pub requires_body: bool,
    pub line_number: usize,
    pub source: String,
    pub kind: ScriptKind,
    pub max_size: Option<usize>,
    pub timeout_secs: Option<u64>,
    pub argument: Option<String>,
    pub debug: bool,
    pub binary_body_mode: bool,
    pub script_update_interval_secs: Option<u64>,
    pub enabled: bool,
}

impl Default for ScriptEntry {
    fn default() -> Self {
        Self {
            name: String::new(),
            script_type: String::new(),
            pattern: None,
            script_path: String::new(),
            requires_body: false,
            line_number: 0,
            source: String::new(),
            kind: ScriptKind::default(),
            max_size: None,
            timeout_secs: None,
            argument: None,
            debug: false,
            binary_body_mode: false,
            script_update_interval_secs: None,
            enabled: true,
        }
    }
}

impl ScriptEntry {
    pub fn effective_kind(&self) -> ScriptKind {
        if self.kind == ScriptKind::default() {
            // Earlier snapshots stored the kind only in scriptType.
            let keyword = self
                .script_type
                .strip_prefix("type=")
                .unwrap_or(&self.script_type);
            ScriptKind::from_keyword(keyword.trim())
        } else {
            self.kind.clone()
        }
    }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedProxyList {
    pub proxies: Vec<ProxyNode>,
    pub diagnostics: Vec<ParseDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SurgeConfig {
    pub managed: Option<ManagedConfigMeta>,
    pub general: GeneralConfig,
    pub proxies: Vec<ProxyNode>,
    /// Keys are lowercase WireGuard section names.
    #[serde(default)]
    pub wireguard_sections: BTreeMap<String, WireGuardSection>,
    /// Keys are lowercase keystore entry names.
    #[serde(default)]
    pub keystores: BTreeMap<String, KeystoreEntry>,
    pub proxy_groups: Vec<ProxyGroup>,
    pub rules: Vec<SurgeRule>,
    pub hosts: Vec<HostEntry>,
    pub url_rewrites: Vec<UrlRewriteEntry>,
    #[serde(default)]
    pub header_rewrites: Vec<HeaderRewriteEntry>,
    #[serde(default)]
    pub map_locals: Vec<MapLocalEntry>,
    pub mitm: MitmConfig,
    pub scripts: Vec<ScriptEntry>,
    pub applied_modules: Vec<SgModuleMeta>,
    pub diagnostics: Vec<ParseDiagnostic>,
    /// Retain declarations for repeated resolution and the legacy resolved module API.
    #[doc(hidden)]
    #[serde(skip)]
    pub resolution_base: Option<std::sync::Arc<SurgeConfig>>,
}
