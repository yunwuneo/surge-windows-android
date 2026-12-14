use crate::ruleset::{self, ParsedRuleSet};
use crate::write_atomic;
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::StreamExt;
use parking_lot::RwLock;
use reqwest::header::{
    HeaderMap, AUTHORIZATION, COOKIE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
    LOCATION, PROXY_AUTHORIZATION,
};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use surge_conf::{
    parse_proxy_list_text, resolve_surge_config, CachedRuleSet, ProxyNode, ProxyProtocol, RuleKind,
    ScriptKind, SurgeConfig,
};

pub(crate) const MAX_RULESET_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_RULESET_CACHE_BYTES: usize = MAX_RULESET_BYTES * 8;
const MAX_POLICY_PATH_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PROFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_UPDATE_INTERVAL: u64 = 43_200;
pub(crate) const MAX_UPDATE_INTERVAL_SECS: u64 = 30 * 86_400;
const HTTP_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalResourceKind {
    RuleSet,
    DomainSet,
    PolicyPath,
    Script,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalResourceSyncStatus {
    #[default]
    Uncached,
    Syncing,
    Updated,
    NotModified,
    Cached,
    StaleFallback,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetEntryBreakdown {
    pub domains: usize,
    pub domain_suffixes: usize,
    pub domain_keywords: usize,
    pub ip_cidrs: usize,
    pub process_names: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub package_names: usize,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalResourceItem {
    pub id: String,
    pub kind: ExternalResourceKind,
    pub display_label: String,
    pub host: String,
    pub associated_groups: Vec<String>,
    pub associated_policies: Vec<String>,
    pub reference_count: usize,
    pub reference_lines: Vec<usize>,
    pub entry_count: Option<usize>,
    pub entry_breakdown: Option<RuleSetEntryBreakdown>,
    pub update_interval_secs: u64,
    pub status: ExternalResourceSyncStatus,
    pub http_status: Option<u16>,
    pub has_etag: bool,
    pub etag_hint: Option<String>,
    pub has_valid_cache: bool,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_updated_at: Option<DateTime<Utc>>,
    pub next_check_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalResourcesSummary {
    pub total: usize,
    pub policy_path_count: usize,
    pub ruleset_count: usize,
    #[serde(default)]
    pub script_count: usize,
    pub updated_count: usize,
    pub not_modified_count: usize,
    pub fallback_count: usize,
    pub error_count: usize,
    pub uncached_count: usize,
    pub syncing_count: usize,
    pub last_sync_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalResourcesSnapshot {
    pub revision: u64,
    pub syncing: bool,
    pub items: Vec<ExternalResourceItem>,
    pub summary: ExternalResourcesSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalResourceRefreshTrigger {
    ManualAll,
    ManualKind,
    ManualSingle,
    Background,
    Startup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalResourceRefreshResult {
    pub trigger: ExternalResourceRefreshTrigger,
    pub profile_revision: u64,
    pub checked_count: usize,
    pub updated_count: usize,
    pub not_modified_count: usize,
    pub fallback_count: usize,
    pub error_count: usize,
    pub reloaded: bool,
    pub reload_error: Option<String>,
    pub snapshot: ExternalResourcesSnapshot,
}

#[derive(Debug, Clone)]
pub enum RefreshFilter {
    All,
    Kinds(Vec<ExternalResourceKind>),
    ResourceId(String),
}

#[derive(Clone)]
pub(crate) struct ResourceSpec {
    pub(crate) id: String,
    pub(crate) kind: ExternalResourceKind,
    kinds: BTreeSet<ExternalResourceKind>,
    url: String,
    groups: Vec<String>,
    policies: Vec<String>,
    lines: Vec<usize>,
    interval: u64,
}

impl ResourceSpec {
    pub(crate) fn matches(&self, filter: &RefreshFilter) -> bool {
        match filter {
            RefreshFilter::All => true,
            RefreshFilter::Kinds(kinds) => kinds.iter().any(|kind| self.kinds.contains(kind)),
            RefreshFilter::ResourceId(id) => *id == self.id,
        }
    }

    fn is_policy_path(&self) -> bool {
        self.kind == ExternalResourceKind::PolicyPath
    }

    fn is_script(&self) -> bool {
        self.kind == ExternalResourceKind::Script
    }

    fn directory(&self, data_dir: &Path) -> PathBuf {
        if self.is_script() {
            data_dir.join("scripts").join("remote")
        } else if self.is_policy_path() {
            data_dir.join("subscriptions").join("policy-path")
        } else {
            ruleset::remote_ruleset_dir(data_dir)
        }
    }

    fn extension(&self) -> &str {
        if self.is_script() {
            "js"
        } else if self.is_policy_path() {
            "list"
        } else {
            "json"
        }
    }

    fn download_limit(&self) -> usize {
        if self.is_script() {
            MAX_SCRIPT_BYTES
        } else if self.is_policy_path() {
            MAX_POLICY_PATH_BYTES
        } else {
            MAX_RULESET_BYTES
        }
    }

    fn cache_limit(&self) -> usize {
        if self.is_script() {
            MAX_SCRIPT_BYTES
        } else if self.is_policy_path() {
            MAX_POLICY_PATH_BYTES
        } else {
            MAX_RULESET_CACHE_BYTES
        }
    }

    fn meta_path(&self, data_dir: &Path) -> PathBuf {
        self.directory(data_dir)
            .join(format!("{}.meta.json", self.id))
    }

    fn payload_path(&self, data_dir: &Path, hash: &str) -> PathBuf {
        self.directory(data_dir)
            .join(format!("{}.{}.{}", self.id, &hash[..12], self.extension()))
    }
}

fn collect_specs(config: &SurgeConfig) -> BTreeMap<String, ResourceSpec> {
    let mut specs = BTreeMap::new();
    let mut add = |kind, url: &str, reference: &str, line, interval: Option<u64>| {
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return;
        }
        let is_policy_path = kind == ExternalResourceKind::PolicyPath;
        let id = if kind == ExternalResourceKind::Script {
            format!("sc-{}", &sha256(url.as_bytes())[..16])
        } else if is_policy_path {
            format!("pp-{}", &sha256(url.as_bytes())[..16])
        } else {
            ruleset::ruleset_tag_for_url(url)
        };
        let interval = interval
            .unwrap_or(DEFAULT_UPDATE_INTERVAL)
            .clamp(60, MAX_UPDATE_INTERVAL_SECS);
        let spec = specs.entry(id.clone()).or_insert_with(|| ResourceSpec {
            id,
            kind,
            kinds: BTreeSet::new(),
            url: url.to_string(),
            groups: Vec::new(),
            policies: Vec::new(),
            lines: Vec::new(),
            interval,
        });
        spec.kinds.insert(kind);
        spec.interval = spec.interval.min(interval);
        spec.lines.push(line);
        let references = if is_policy_path {
            &mut spec.groups
        } else {
            &mut spec.policies
        };
        let reference = redact_reference(reference, url);
        if !references.contains(&reference) {
            references.push(reference);
        }
    };
    for group in &config.proxy_groups {
        if let Some(url) = &group.policy_path {
            add(
                ExternalResourceKind::PolicyPath,
                url,
                &group.name,
                group.line_number,
                group.update_interval_secs,
            );
        }
    }
    for rule in &config.rules {
        let kind = match rule.kind {
            RuleKind::RuleSet => ExternalResourceKind::RuleSet,
            RuleKind::DomainSet => ExternalResourceKind::DomainSet,
            _ => continue,
        };
        add(
            kind,
            rule.pattern.trim(),
            &rule.policy,
            rule.line_number,
            rule.update_interval_secs,
        );
    }
    for script in config.scripts.iter().filter(|script| {
        script.enabled
            && matches!(
                script.effective_kind(),
                ScriptKind::HttpRequest | ScriptKind::HttpResponse
            )
    }) {
        add(
            ExternalResourceKind::Script,
            &script.script_path,
            &script.name,
            script.line_number,
            script.script_update_interval_secs,
        );
    }
    specs
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn valid_hash(hash: &str, length: usize) -> bool {
    hash.len() == length
        && hash
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn sensitive_segment(segment: &str) -> bool {
    let token = segment.rsplit_once('.').map_or(segment, |(stem, _)| stem);
    let mixed = token.bytes().any(|byte| byte.is_ascii_alphabetic())
        && token.bytes().any(|byte| byte.is_ascii_digit());
    token.len() >= 16 || (token.len() >= 10 && mixed) || segment.contains(['%', '=', '@', ':', ';'])
}

fn display_segments(url: &Url) -> impl Iterator<Item = (&str, bool)> {
    path_segments_with_sensitivity(url, sensitive_segment)
}

pub(crate) fn has_sensitive_filename(url: &Url) -> bool {
    path_segments_with_sensitivity(url, |segment| {
        let decoded = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
        // Escaped spaces and path separators can occur in ordinary filenames.
        // Continue to check every decoded component and the enclosing path context.
        sensitive_segment(&decoded) || decoded.split('/').any(sensitive_segment)
    })
    .last()
    .is_some_and(|(segment, sensitive)| {
        sensitive
            || references_url_credentials(segment, url)
            || references_url_credentials(
                &percent_encoding::percent_decode_str(segment).decode_utf8_lossy(),
                url,
            )
    })
}

fn path_segments_with_sensitivity(
    url: &Url,
    detect_sensitive: impl Fn(&str) -> bool,
) -> impl Iterator<Item = (&str, bool)> {
    url.path_segments()
        .into_iter()
        .flatten()
        .filter(|segment| !segment.is_empty())
        .scan(false, move |after_secret_key, segment| {
            let is_version = matches!(segment.as_bytes(), [b'v' | b'V', b'1'..=b'9']);
            let sensitive = (!is_version && *after_secret_key) || detect_sensitive(segment);
            if !is_version {
                *after_secret_key =
                    url::form_urlencoded::parse(segment.as_bytes()).any(|(key, value)| {
                        value.is_empty()
                            && matches!(
                                key.to_ascii_lowercase().as_str(),
                                "sub"
                                    | "subscribe"
                                    | "subscription"
                                    | "link"
                                    | "token"
                                    | "api"
                                    | "key"
                                    | "secret"
                                    | "auth"
                                    | "pass"
                                    | "password"
                                    | "apikey"
                                    | "api-key"
                                    | "s"
                                    | "u"
                                    | "d"
                                    | "feed"
                                    | "profile"
                                    | "download"
                            )
                    });
            }
            Some((segment, sensitive))
        })
}

/// A display label for a remote subscription that excludes URL credentials.
pub fn sanitize_url_label(raw: &str) -> String {
    let Some(url) = Url::parse(raw)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
    else {
        return "远程资源".to_string();
    };
    let mut label = url.host_str().unwrap_or("远程资源").to_string();
    let segments: Vec<_> = display_segments(&url)
        .map(|(segment, sensitive)| {
            if sensitive || references_url_credentials(segment, &url) {
                "•••"
            } else {
                segment
            }
        })
        .collect();
    if segments.len() > 3
        || segments
            .iter()
            .map(|segment| segment.len() + 1)
            .sum::<usize>()
            > 64
    {
        if let Some(last) = segments.last() {
            label.push_str("/.../");
            label.push_str(last);
        }
    } else {
        for segment in segments {
            label.push('/');
            label.push_str(segment);
        }
    }
    label
}

fn contains_secret(value: &str, secret: &str) -> bool {
    (!secret.is_empty() && value.contains(secret))
        || (secret.contains(['%', '+'])
            && url::form_urlencoded::parse(
                format!("value={}", secret.replace('&', "%26")).as_bytes(),
            )
            .any(|(_, decoded)| !decoded.is_empty() && value.contains(decoded.as_ref())))
}

fn references_url_credentials(value: &str, url: &Url) -> bool {
    let matches = |secret: &str| contains_secret(value, secret);
    [
        Some(url.username()),
        url.password(),
        url.fragment(),
        url.query(),
    ]
    .into_iter()
    .flatten()
    .any(matches)
        || url.query_pairs().any(|(key, secret)| {
            let key = key.to_ascii_lowercase();
            let sensitive = [
                "token", "key", "auth", "secret", "pass", "pwd", "sig", "code", "uuid", "access",
                "ticket", "sid", "cookie",
            ]
            .iter()
            .any(|keyword| key.contains(keyword));
            let min_length = if sensitive { 4 } else { 8 };
            secret.chars().count() >= min_length && matches(&secret)
        })
}

fn references_url_secret(value: &str, url: &Url) -> bool {
    references_url_credentials(value, url)
        || display_segments(url)
            .any(|(segment, sensitive)| sensitive && contains_secret(value, segment))
}

fn redact_reference(value: &str, raw_url: &str) -> String {
    if value.contains("://")
        || Url::parse(raw_url).is_ok_and(|url| references_url_secret(value, &url))
    {
        "•••".to_string()
    } else {
        value.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum CacheError {
    Network,
    BlockedAddress,
    Redirect,
    BadStatus,
    InvalidContent,
    TooLarge,
    CacheWrite,
    CheckFailed,
    ReloadFailed,
}

impl CacheError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Network => "远程资源连接或读取失败",
            Self::BlockedAddress => "远程资源域名解析到非公网地址",
            Self::Redirect => "远程资源重定向被拒绝",
            Self::BadStatus => "远程服务器返回了意外的 HTTP 状态",
            Self::InvalidContent => "远程资源未包含有效的 Surge 条目",
            Self::TooLarge => "远程资源超过体积上限",
            Self::CacheWrite => "远程资源缓存写入失败",
            Self::CheckFailed => "sing-box 未通过候选配置校验",
            Self::ReloadFailed => "sing-box 已通过校验，但重新启动失败",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CacheMeta {
    active_canonical_sha256: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    status: ExternalResourceSyncStatus,
    http_status: Option<u16>,
    last_checked_at: Option<DateTime<Utc>>,
    last_updated_at: Option<DateTime<Utc>>,
    consecutive_failures: u32,
    last_error: Option<CacheError>,
}

enum PayloadData {
    Rules(ParsedRuleSet),
    Proxies(Vec<ProxyNode>),
    Script,
}

struct CachePayload {
    hash: String,
    path: PathBuf,
    bytes: Vec<u8>,
    data: PayloadData,
}

#[derive(Clone, Copy)]
enum LegacyProxyFormat {
    WithVless,
    BeforeVless,
}

fn proxy_canonical_bytes(
    proxies: &[ProxyNode],
    legacy: Option<(LegacyProxyFormat, &BTreeSet<usize>)>,
) -> Option<Vec<u8>> {
    let old_vless = ProxyProtocol::Unsupported("vless".to_string());
    let old_shadowtls = ProxyProtocol::Unsupported("shadowtls".to_string());
    let old_ssh = ProxyProtocol::Unsupported("ssh".to_string());
    let entries: Vec<_> = proxies
        .iter()
        .filter_map(|node| {
            let protocol = if let Some((format, shadow_tls_alias_lines)) = legacy {
                match node.protocol {
                    ProxyProtocol::Hysteria2 if node.port == 0 => return None,
                    ProxyProtocol::ShadowTls
                        if shadow_tls_alias_lines.contains(&node.line_number) =>
                    {
                        return None;
                    }
                    ProxyProtocol::ShadowTls => &old_shadowtls,
                    ProxyProtocol::Ssh => &old_ssh,
                    ProxyProtocol::Vless if matches!(format, LegacyProxyFormat::BeforeVless) => {
                        &old_vless
                    }
                    _ => &node.protocol,
                }
            } else {
                &node.protocol
            };
            Some((&node.name, protocol, &node.server, node.port, &node.params))
        })
        .collect();
    // Older cache writers never persisted an empty proxy list.
    if entries.is_empty() {
        return None;
    }
    serde_json::to_vec(&entries).ok()
}

impl CachePayload {
    fn new(
        spec: &ResourceSpec,
        data_dir: &Path,
        data: PayloadData,
        mut bytes: Vec<u8>,
    ) -> Option<Self> {
        let canonical = match &data {
            PayloadData::Rules(rules) => {
                bytes = serde_json::to_vec(&rules.to_singbox_source_json()).ok()?;
                &bytes
            }
            PayloadData::Proxies(proxies) => &proxy_canonical_bytes(proxies, None)?,
            PayloadData::Script => &bytes,
        };
        let hash = sha256(canonical);
        let path = spec.payload_path(data_dir, &hash);
        Some(Self {
            hash,
            path,
            bytes,
            data,
        })
    }

    fn proxies(spec: &ResourceSpec, data_dir: &Path, bytes: Vec<u8>) -> Option<Self> {
        let parsed = parse_proxy_list_text(
            std::str::from_utf8(&bytes).ok()?,
            &sanitize_url_label(&spec.url),
        );
        if parsed.proxies.is_empty() {
            return None;
        }
        Self::new(spec, data_dir, PayloadData::Proxies(parsed.proxies), bytes)
    }

    fn download(spec: &ResourceSpec, data_dir: &Path, bytes: Vec<u8>) -> Option<Self> {
        if spec.is_script() {
            script_source(&bytes)?;
            return Self::new(spec, data_dir, PayloadData::Script, bytes);
        }
        if spec.is_policy_path() {
            return Self::proxies(spec, data_dir, bytes);
        }
        let rules = ruleset::parse_surge_ruleset_list(std::str::from_utf8(&bytes).ok()?);
        if rules.is_empty() {
            return None;
        }
        Self::new(spec, data_dir, PayloadData::Rules(rules), Vec::new())
    }

    fn read(spec: &ResourceSpec, data_dir: &Path, path: &Path) -> Option<Self> {
        let bytes = read_limited(path, spec.cache_limit()).ok()?;
        if spec.is_script() {
            return Self::download(spec, data_dir, bytes);
        }
        if spec.is_policy_path() {
            return Self::proxies(spec, data_dir, bytes);
        }
        let rules = ruleset::read_ruleset_json(&bytes)?;
        Self::new(spec, data_dir, PayloadData::Rules(rules), Vec::new())
    }

    fn matches_legacy_proxy_hash(&self, hash: &str) -> bool {
        let PayloadData::Proxies(proxies) = &self.data else {
            return false;
        };
        let Ok(source) = std::str::from_utf8(&self.bytes) else {
            return false;
        };
        // Older parsers accepted "shadowtls" but discarded the hyphenated spelling.
        let shadow_tls_alias_lines = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                let (_, rhs) = line.split_once('=')?;
                rhs.split(',')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("shadow-tls")
                    .then_some(index + 1)
            })
            .collect();
        [LegacyProxyFormat::WithVless, LegacyProxyFormat::BeforeVless]
            .into_iter()
            .any(|format| {
                proxy_canonical_bytes(proxies, Some((format, &shadow_tls_alias_lines)))
                    .is_some_and(|bytes| sha256(&bytes) == hash)
            })
    }
}

fn script_source(bytes: &[u8]) -> Option<&str> {
    let source = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    let start = source.trim_start();
    let prefix = start
        .as_bytes()
        .get(..start.len().min(9))?
        .to_ascii_lowercase();
    (!start.is_empty() && !prefix.starts_with(b"<!doctype") && !prefix.starts_with(b"<html"))
        .then_some(source)
}

fn read_local_script(data_dir: &Path, raw: &str) -> Option<String> {
    if raw.contains([':', '\0'])
        || raw.split(['/', '\\']).any(|part| {
            part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' '])
        })
    {
        return None;
    }
    let path = Path::new(raw);
    if path
        .components()
        .any(|piece| !matches!(piece, Component::Normal(_)))
    {
        return None;
    }
    let root = data_dir.canonicalize().ok()?;
    let expected = root.join("scripts").join("local");
    let local = expected.canonicalize().ok()?;
    if local != expected {
        return None;
    }
    let file = local.join(path).canonicalize().ok()?;
    if !file.starts_with(&local) || !file.is_file() {
        return None;
    }
    script_source(&read_limited(&file, MAX_SCRIPT_BYTES).ok()?).map(str::to_owned)
}

pub(crate) fn local_script_sources(
    config: &SurgeConfig,
    data_dir: &Path,
) -> BTreeMap<String, String> {
    config
        .scripts
        .iter()
        .filter(|script| {
            script.enabled
                && matches!(
                    script.effective_kind(),
                    ScriptKind::HttpRequest | ScriptKind::HttpResponse
                )
        })
        .filter_map(|script| {
            read_local_script(data_dir, &script.script_path)
                .map(|source| (script.script_path.clone(), source))
        })
        .collect()
}

pub(crate) fn read_limited(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache payload exceeds limit",
        ));
    }
    Ok(bytes)
}

#[derive(Clone)]
pub(crate) struct ResourceState {
    pub(crate) spec: ResourceSpec,
    meta: CacheMeta,
    payload: Option<Arc<CachePayload>>,
}

impl ResourceState {
    fn load(spec: ResourceSpec, data_dir: &Path) -> Self {
        let mut meta: Option<CacheMeta> = read_limited(&spec.meta_path(data_dir), 8192)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let payload = meta.as_mut().and_then(|meta| {
            let hash = meta
                .active_canonical_sha256
                .as_deref()
                .filter(|hash| valid_hash(hash, 64))?;
            let path = spec.payload_path(data_dir, hash);
            let mut payload = CachePayload::read(&spec, data_dir, &path)?;
            if payload.hash != hash {
                if !payload.matches_legacy_proxy_hash(hash) {
                    return None;
                }
                let next = CacheMeta {
                    active_canonical_sha256: Some(payload.hash.clone()),
                    ..meta.clone()
                };
                if let Ok(file) = prepare_payload(&spec, data_dir, &payload) {
                    if persist_meta(&spec, data_dir, &next).is_ok() {
                        if let Some(file) = file {
                            file.keep();
                        }
                        *meta = next;
                        return Some(payload);
                    }
                }
                // The canonical content still matches on read-only caches.
                payload.path = path;
            }
            Some(payload)
        });
        let migrate = meta
            .as_ref()
            .is_none_or(|meta| meta.active_canonical_sha256.is_none());
        let mut resource = Self {
            spec,
            meta: meta.unwrap_or_default(),
            payload: payload.map(Arc::new),
        };
        if migrate && !resource.spec.is_policy_path() && !resource.spec.is_script() {
            resource.migrate_legacy(data_dir);
        }
        if matches!(
            resource.meta.status,
            ExternalResourceSyncStatus::Updated | ExternalResourceSyncStatus::NotModified
        ) {
            resource.meta.status = ExternalResourceSyncStatus::Cached;
        }
        resource
    }

    fn migrate_legacy(&mut self, data_dir: &Path) {
        let Some((rules, modified)) = ruleset::load_legacy_ruleset(data_dir, &self.spec.url) else {
            return;
        };
        let Some(payload) =
            CachePayload::new(&self.spec, data_dir, PayloadData::Rules(rules), Vec::new())
        else {
            return;
        };
        let modified = DateTime::<Utc>::from(modified).min(Utc::now());
        let meta = CacheMeta {
            active_canonical_sha256: Some(payload.hash.clone()),
            last_checked_at: Some(modified),
            last_updated_at: Some(modified),
            status: ExternalResourceSyncStatus::Cached,
            ..Default::default()
        };
        if let Ok(file) = prepare_payload(&self.spec, data_dir, &payload) {
            if persist_meta(&self.spec, data_dir, &meta).is_ok() {
                if let Some(file) = file {
                    file.keep();
                }
                self.meta = meta;
                self.payload = Some(Arc::new(payload));
                return;
            }
        }
        // A read-only cache can still use an existing validated legacy JSON file.
        let path = ruleset::ruleset_json_path(data_dir, &self.spec.url);
        if let Some(mut legacy) = CachePayload::read(&self.spec, data_dir, &path) {
            legacy.path = path;
            self.meta = CacheMeta {
                active_canonical_sha256: None,
                ..meta
            };
            self.payload = Some(Arc::new(legacy));
        }
    }

    pub(crate) fn has_cache(&self) -> bool {
        self.payload
            .as_ref()
            .is_some_and(|payload| payload.path.is_file())
    }

    pub(crate) fn next_check_at(&self) -> Option<DateTime<Utc>> {
        let interval = match self.meta.consecutive_failures {
            0 => self.spec.interval,
            1 => 60,
            2 => 300,
            3 => 900,
            _ => 3600,
        }
        .min(self.spec.interval);
        let seconds = interval.min(MAX_UPDATE_INTERVAL_SECS) as i64;
        self.meta.last_checked_at.map(|checked| {
            checked
                .checked_add_signed(TimeDelta::seconds(seconds))
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
        })
    }

    pub(crate) fn is_due(&self, now: DateTime<Utc>) -> bool {
        (!self.has_cache() && self.meta.consecutive_failures == 0)
            || self.next_check_at().is_none_or(|next| next <= now)
    }

    fn validated_disk_cache(&self, data_dir: &Path) -> bool {
        let Some(active) = &self.payload else {
            return false;
        };
        let Ok(bytes) = read_limited(&active.path, self.spec.cache_limit()) else {
            return false;
        };
        bytes == active.bytes
            || CachePayload::read(&self.spec, data_dir, &active.path)
                .is_some_and(|cached| cached.hash == active.hash)
    }

    fn item(&self, syncing: bool) -> ExternalResourceItem {
        use ExternalResourceSyncStatus::*;
        let (entry_count, entry_breakdown) =
            match self.payload.as_deref().map(|payload| &payload.data) {
                Some(PayloadData::Rules(rules)) => {
                    let breakdown = RuleSetEntryBreakdown {
                        domains: rules.domains.len(),
                        domain_suffixes: rules.domain_suffixes.len(),
                        domain_keywords: rules.domain_keywords.len(),
                        ip_cidrs: rules.ip_cidrs.len(),
                        process_names: rules.process_names.len(),
                        package_names: rules.package_names.len(),
                    };
                    let count = breakdown.domains
                        + breakdown.domain_suffixes
                        + breakdown.domain_keywords
                        + breakdown.ip_cidrs
                        + breakdown.process_names
                        + breakdown.package_names;
                    (Some(count), Some(breakdown))
                }
                Some(PayloadData::Proxies(proxies)) => (Some(proxies.len()), None),
                Some(PayloadData::Script) => (None, None),
                None => (None, None),
            };
        let has_valid_cache = self.has_cache();
        let status = if syncing {
            Syncing
        } else if !has_valid_cache {
            if self.meta.last_error.is_some() {
                Error
            } else {
                Uncached
            }
        } else {
            self.meta.status
        };
        ExternalResourceItem {
            id: self.spec.id.clone(),
            kind: self.spec.kind,
            display_label: sanitize_url_label(&self.spec.url),
            host: Url::parse(&self.spec.url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_string))
                .unwrap_or_default(),
            associated_groups: self.spec.groups.clone(),
            associated_policies: self.spec.policies.clone(),
            reference_count: self.spec.lines.len(),
            reference_lines: self.spec.lines.clone(),
            entry_count,
            entry_breakdown,
            update_interval_secs: self.spec.interval,
            status,
            http_status: self.meta.http_status,
            has_etag: self.meta.etag.is_some(),
            etag_hint: self
                .meta
                .etag
                .as_ref()
                .map(|etag| sha256(etag.as_bytes())[..16].to_string()),
            has_valid_cache,
            last_checked_at: self.meta.last_checked_at,
            last_updated_at: self.meta.last_updated_at,
            next_check_at: self.next_check_at(),
            last_error: self
                .meta
                .last_error
                .map(|error| error.message().to_string()),
        }
    }

    pub(crate) fn gc(&self, data_dir: &Path) {
        let Some(active) = &self.payload else { return };
        let prefix = format!("{}.", self.spec.id);
        let suffix = format!(".{}", self.spec.extension());
        if let Ok(entries) = fs::read_dir(self.spec.directory(data_dir)) {
            for entry in entries.flatten() {
                if entry.path() == active.path {
                    continue;
                }
                let name = entry.file_name();
                if name
                    .to_str()
                    .and_then(|name| name.strip_prefix(&prefix))
                    .and_then(|name| name.strip_suffix(&suffix))
                    .is_some_and(|sha| valid_hash(sha, 12))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

pub(crate) type Resources = BTreeMap<String, ResourceState>;

pub(crate) fn load_resources(config: &SurgeConfig, data_dir: &Path) -> Resources {
    collect_specs(config)
        .into_iter()
        .map(|(id, spec)| (id, ResourceState::load(spec, data_dir)))
        .collect()
}

pub(crate) fn snapshot(
    resources: &Resources,
    revision: u64,
    syncing: &BTreeSet<String>,
) -> ExternalResourcesSnapshot {
    use ExternalResourceSyncStatus::*;
    let items: Vec<_> = resources
        .values()
        .map(|resource| resource.item(syncing.contains(&resource.spec.id)))
        .collect();
    let mut summary = ExternalResourcesSummary {
        total: items.len(),
        ..Default::default()
    };
    for item in &items {
        match item.kind {
            ExternalResourceKind::PolicyPath => summary.policy_path_count += 1,
            ExternalResourceKind::Script => summary.script_count += 1,
            _ => summary.ruleset_count += 1,
        }
        match item.status {
            Updated => summary.updated_count += 1,
            NotModified => summary.not_modified_count += 1,
            StaleFallback => summary.fallback_count += 1,
            Error => summary.error_count += 1,
            Uncached => summary.uncached_count += 1,
            Syncing => summary.syncing_count += 1,
            Cached => {}
        }
        summary.last_sync_at = summary.last_sync_at.max(item.last_checked_at);
    }
    ExternalResourcesSnapshot {
        revision,
        syncing: !syncing.is_empty(),
        items,
        summary,
    }
}

pub(crate) struct ResolvedResources {
    pub(crate) config: SurgeConfig,
    pub(crate) remote_ruleset_paths: BTreeMap<String, PathBuf>,
    pub(crate) cached_rulesets: BTreeMap<String, CachedRuleSet>,
    pub(crate) resolved_scripts: BTreeMap<String, String>,
}

impl ResolvedResources {
    pub(crate) fn from_resources(
        base: &SurgeConfig,
        resources: &Resources,
        data_dir: &Path,
    ) -> Self {
        let mut remote_ruleset_paths = BTreeMap::new();
        let mut cached_rulesets = BTreeMap::new();
        let mut external_proxies = BTreeMap::new();
        let mut resolved_scripts = BTreeMap::new();
        for resource in resources.values() {
            let Some(payload) = &resource.payload else {
                continue;
            };
            match &payload.data {
                PayloadData::Rules(rules) => {
                    remote_ruleset_paths.insert(resource.spec.url.clone(), payload.path.clone());
                    cached_rulesets.insert(resource.spec.url.clone(), rules.clone().into());
                }
                PayloadData::Proxies(proxies) => {
                    external_proxies.insert(resource.spec.url.clone(), proxies.clone());
                }
                PayloadData::Script => {
                    if let Some(source) = script_source(&payload.bytes) {
                        resolved_scripts.insert(resource.spec.url.clone(), source.to_owned());
                    }
                }
            }
        }
        let config = resolve_surge_config(base, &external_proxies);
        resolved_scripts.extend(local_script_sources(&config, data_dir));
        Self {
            config,
            remote_ruleset_paths,
            cached_rulesets,
            resolved_scripts,
        }
    }
}

pub(crate) fn export_linux_inline_resources(
    resources: &Resources,
) -> (Vec<crate::driver::InlineRuleSet>, BTreeMap<String, String>) {
    let mut inline_rule_sets = Vec::new();
    let mut policy_path_lists = BTreeMap::new();
    for resource in resources.values() {
        let Some(payload) = &resource.payload else {
            continue;
        };
        match &payload.data {
            PayloadData::Rules(_) => {
                if let Ok(content_json) = String::from_utf8(payload.bytes.clone()) {
                    let digest: String = Sha256::digest(content_json.as_bytes())
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    inline_rule_sets.push(crate::driver::InlineRuleSet {
                        url: resource.spec.url.clone(),
                        content_json,
                        sha256: digest,
                    });
                }
            }
            PayloadData::Proxies(_) => {
                if let Ok(raw_list) = String::from_utf8(payload.bytes.clone()) {
                    policy_path_lists.insert(resource.spec.url.clone(), raw_list);
                }
            }
            PayloadData::Script => {}
        }
    }
    (inline_rule_sets, policy_path_lists)
}

fn persist_meta(spec: &ResourceSpec, data_dir: &Path, meta: &CacheMeta) -> io::Result<()> {
    fs::create_dir_all(spec.directory(data_dir))?;
    write_atomic(&spec.meta_path(data_dir), &serde_json::to_vec(meta)?)
}

struct StagedFile {
    path: Option<PathBuf>,
    meta_path: PathBuf,
    hash: String,
}

impl StagedFile {
    fn keep(mut self) {
        self.path.take();
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let active = read_limited(&self.meta_path, 8192)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<CacheMeta>(&bytes).ok())
                .and_then(|meta| meta.active_canonical_sha256);
            if active.as_deref() != Some(&self.hash) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn prepare_payload(
    spec: &ResourceSpec,
    data_dir: &Path,
    payload: &CachePayload,
) -> io::Result<Option<StagedFile>> {
    if let Some(existing) = CachePayload::read(spec, data_dir, &payload.path) {
        if existing.hash == payload.hash {
            return Ok(None);
        }
        if existing.path == payload.path {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cache hash prefix collision",
            ));
        }
    }
    fs::create_dir_all(spec.directory(data_dir))?;
    write_atomic(&payload.path, &payload.bytes)?;
    Ok(Some(StagedFile {
        path: Some(payload.path.clone()),
        meta_path: spec.meta_path(data_dir),
        hash: payload.hash.clone(),
    }))
}

pub(crate) struct StagedResource {
    previous: ResourceState,
    pub(crate) next: ResourceState,
    pub(crate) content_changed: bool,
    file: Option<StagedFile>,
}

impl StagedResource {
    pub(crate) fn needs_resolution(&self) -> bool {
        self.content_changed
            || self.previous.payload.as_ref().map(|payload| &payload.path)
                != self.next.payload.as_ref().map(|payload| &payload.path)
    }

    pub(crate) fn status(&self) -> ExternalResourceSyncStatus {
        self.next.meta.status
    }

    pub(crate) fn persist(&self, data_dir: &Path) -> io::Result<()> {
        persist_meta(&self.next.spec, data_dir, &self.next.meta)
    }

    pub(crate) fn rollback(&self, data_dir: &Path) -> io::Result<()> {
        persist_meta(&self.previous.spec, data_dir, &self.previous.meta)
    }

    pub(crate) fn keep_file(&mut self) {
        if let Some(file) = self.file.take() {
            file.keep();
        }
    }

    pub(crate) fn reject(&mut self, error: CacheError) {
        let status = self.next.meta.http_status;
        self.next = self.previous.clone();
        self.next.meta.last_checked_at = Some(Utc::now());
        self.next.meta.http_status = status;
        self.next.meta.consecutive_failures = self.next.meta.consecutive_failures.saturating_add(1);
        self.next.meta.last_error = Some(error);
        self.next.meta.status = if self.next.has_cache() {
            ExternalResourceSyncStatus::StaleFallback
        } else {
            ExternalResourceSyncStatus::Error
        };
        self.content_changed = false;
        self.file.take();
    }
}

/// Shared SSRF endpoint guard injected into `remote_cache` fetches and redirects.
/// Blocks host interface IPs (including host public IPs) and strictly internal anti-loop
/// daemon ports (`controller_port`, `internal_fetch_port`, `dns_internal_port`) alongside
/// standard non-public/private/metadata IP checks. Client-facing service ports (such as
/// `webui_port` or `explicit_proxy` ports) are intentionally NOT globally blacklisted here
/// so public `:443` / `:8443` / `:8080` resources remain reachable while host/loopback IPs
/// are blocked on every port.
#[derive(Clone, Default, Debug)]
pub struct RemoteFetchGuard {
    pub blocked_ips: Arc<RwLock<Vec<IpAddr>>>,
    pub blocked_ports: Arc<RwLock<Vec<u16>>>,
}

impl RemoteFetchGuard {
    pub fn new(
        blocked_ips: Arc<RwLock<Vec<IpAddr>>>,
        blocked_ports: Arc<RwLock<Vec<u16>>>,
    ) -> Self {
        Self {
            blocked_ips,
            blocked_ports,
        }
    }

    pub fn has_custom_blocks(&self) -> bool {
        !self.blocked_ips.read().is_empty() || !self.blocked_ports.read().is_empty()
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        if !surge_mitm::script::is_public_http_ip(canonical) {
            return false;
        }
        !self
            .blocked_ips
            .read()
            .iter()
            .any(|blocked| blocked.to_canonical() == canonical)
    }

    pub fn is_port_allowed(&self, port: u16) -> bool {
        port != 0 && !self.blocked_ports.read().contains(&port)
    }
}

fn localhost_name(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        let host = host.trim_end_matches('.');
        host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
    })
}

fn is_public_origin_with_guard(url: &Url, guard: &RemoteFetchGuard) -> bool {
    if !url
        .port_or_known_default()
        .is_some_and(|port| guard.is_port_allowed(port))
    {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(host)) => {
            host.trim_end_matches('.').contains('.') && !localhost_name(url)
        }
        Some(url::Host::Ipv4(addr)) => guard.is_ip_allowed(addr.into()),
        Some(url::Host::Ipv6(addr)) => guard.is_ip_allowed(addr.into()),
        None => false,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("remote hostname resolved to a private or blocked host address")]
struct BlockedAddressError;

fn public_addresses_with_guard(
    addresses: impl Iterator<Item = SocketAddr>,
    guard: &RemoteFetchGuard,
) -> Result<reqwest::dns::Addrs, Box<dyn Error + Send + Sync>> {
    let addresses: Vec<_> = addresses.collect();
    if addresses.iter().any(|addr| !guard.is_ip_allowed(addr.ip())) {
        return Err(BlockedAddressError.into());
    }
    Ok(Box::new(addresses.into_iter()))
}

#[cfg(test)]
fn public_addresses(
    addresses: impl Iterator<Item = SocketAddr>,
) -> Result<reqwest::dns::Addrs, Box<dyn Error + Send + Sync>> {
    public_addresses_with_guard(addresses, &RemoteFetchGuard::default())
}

#[derive(Debug, Clone)]
struct PublicDns {
    guard: RemoteFetchGuard,
}

impl reqwest::dns::Resolve for PublicDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let guard = self.guard.clone();
        Box::pin(async move {
            public_addresses_with_guard(tokio::net::lookup_host((name.as_str(), 0)).await?, &guard)
        })
    }
}

fn public_http_origin_with_guard(url: &Url, guard: &RemoteFetchGuard) -> bool {
    matches!(url.scheme(), "http" | "https") && is_public_origin_with_guard(url, guard)
}

#[derive(Clone, PartialEq, Eq)]
pub struct RemoteFetchProxy {
    pub port: u16,
    pub credentials: Option<(String, String)>,
}

impl RemoteFetchProxy {
    pub fn unauthenticated(port: u16) -> Self {
        Self {
            port,
            credentials: None,
        }
    }

    pub fn authenticated(port: u16, username: String, password: String) -> Self {
        Self {
            port,
            credentials: Some((username, password)),
        }
    }
}

impl std::fmt::Debug for RemoteFetchProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteFetchProxy")
            .field("port", &self.port)
            .field("authenticated", &self.credentials.is_some())
            .finish()
    }
}

fn redirect_permitted_with_guard(
    public_origin: bool,
    previous: &[Url],
    next: &Url,
    guard: &RemoteFetchGuard,
) -> bool {
    previous.len() <= 5
        && matches!(next.scheme(), "http" | "https")
        && next
            .port_or_known_default()
            .is_some_and(|port| guard.is_port_allowed(port))
        && !(next.scheme() == "http" && previous.iter().any(|url| url.scheme() == "https"))
        && (!public_origin || is_public_origin_with_guard(next, guard))
}

#[cfg(test)]
fn redirect_permitted(public_origin: bool, previous: &[Url], next: &Url) -> bool {
    redirect_permitted_with_guard(public_origin, previous, next, &RemoteFetchGuard::default())
}

fn strip_cross_origin_sensitive_headers(headers: &mut HeaderMap) {
    headers.retain(|name, _| {
        !matches!(
            *name,
            AUTHORIZATION | PROXY_AUTHORIZATION | COOKIE | IF_NONE_MATCH | IF_MODIFIED_SINCE
        ) && !surge_mitm::events::is_sensitive_header(name.as_str())
    });
}

async fn reject_resolved_private_host(
    url: &Url,
    guard: &RemoteFetchGuard,
) -> Result<(), CacheError> {
    let Some(port) = url.port_or_known_default() else {
        return Err(CacheError::BlockedAddress);
    };
    if !guard.is_port_allowed(port) {
        return Err(CacheError::BlockedAddress);
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) if !guard.is_ip_allowed(ip.into()) => {
            return Err(CacheError::BlockedAddress);
        }
        Some(url::Host::Ipv6(ip)) if !guard.is_ip_allowed(ip.into()) => {
            return Err(CacheError::BlockedAddress);
        }
        Some(url::Host::Domain(host)) => {
            if let Ok(addresses) = tokio::net::lookup_host((host, port)).await {
                if addresses
                    .into_iter()
                    .any(|addr| !guard.is_ip_allowed(addr.ip()))
                {
                    return Err(CacheError::BlockedAddress);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn http_client_with_guard(
    initial: &Url,
    proxy: Option<&RemoteFetchProxy>,
    guard: &RemoteFetchGuard,
) -> Result<Client, CacheError> {
    let mut builder = Client::builder()
        .no_proxy()
        .user_agent(concat!(
            "Surge/5.0 surge-windows/",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(Duration::from_secs(5))
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy_cfg) = proxy {
        let mut req_proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", proxy_cfg.port))
            .map_err(|err| {
                let _ = err.without_url();
                CacheError::Network
            })?;
        if let Some((username, password)) = &proxy_cfg.credentials {
            req_proxy = req_proxy.basic_auth(username, password);
        }
        builder = builder.proxy(req_proxy);
    } else if is_public_origin_with_guard(initial, guard) {
        builder = builder.dns_resolver(Arc::new(PublicDns {
            guard: guard.clone(),
        }));
    }
    builder.build().map_err(|err| {
        let _ = err.without_url();
        CacheError::Network
    })
}

fn initial_request_headers(etag: Option<&str>, modified: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(etag) = etag.and_then(|v| v.parse().ok()) {
        headers.insert(IF_NONE_MATCH, etag);
    }
    if let Some(modified) = modified.and_then(|v| v.parse().ok()) {
        headers.insert(IF_MODIFIED_SINCE, modified);
    }
    headers
}

async fn send_with_headers(
    client: &Client,
    url: &Url,
    headers: &HeaderMap,
) -> Result<reqwest::Response, reqwest::Error> {
    let mut request = client.get(url.clone());
    if !headers.is_empty() {
        request = request.headers(headers.clone());
    }
    request.send().await.map_err(reqwest::Error::without_url)
}

#[cfg(test)]
async fn send(
    client: &Client,
    url: &Url,
    etag: Option<&str>,
    modified: Option<&str>,
) -> Result<reqwest::Response, reqwest::Error> {
    let headers = initial_request_headers(etag, modified);
    send_with_headers(client, url, &headers).await
}

struct RemoteReply {
    status: StatusCode,
    etag: Option<String>,
    last_modified: Option<String>,
    body: Result<Vec<u8>, CacheError>,
}

fn classify_connect_error(error: reqwest::Error) -> CacheError {
    let mut source: Option<&dyn Error> = Some(&error);
    while let Some(cause) = source {
        if cause.is::<BlockedAddressError>() {
            return CacheError::BlockedAddress;
        }
        source = cause.source();
    }
    if error.is_builder() {
        CacheError::InvalidContent
    } else {
        CacheError::Network
    }
}

#[derive(Clone, Copy)]
struct DownloadPolicy {
    limit: usize,
    reject_html: bool,
    #[cfg(test)]
    allow_test_fixture: bool,
}

impl DownloadPolicy {
    fn resource(spec: &ResourceSpec) -> Self {
        Self {
            limit: spec.download_limit(),
            reject_html: spec.is_script(),
            #[cfg(test)]
            allow_test_fixture: !spec.is_script(),
        }
    }

    fn profile() -> Self {
        Self {
            limit: MAX_PROFILE_BYTES,
            reject_html: true,
            #[cfg(test)]
            allow_test_fixture: true,
        }
    }

    fn permits(self, url: &Url, guard: &RemoteFetchGuard) -> bool {
        #[cfg(test)]
        if self.allow_test_fixture && !guard.has_custom_blocks() && tests::fixture_origin(url) {
            return true;
        }
        public_http_origin_with_guard(url, guard)
    }
}

async fn download_once(
    policy: DownloadPolicy,
    url: Url,
    client: &Client,
    etag: Option<&str>,
    modified: Option<&str>,
    via_mixed: bool,
    guard: &RemoteFetchGuard,
) -> Result<RemoteReply, CacheError> {
    let deadline = tokio::time::Instant::now() + HTTP_TIMEOUT;
    let headers = initial_request_headers(etag, modified);
    let first = tokio::time::timeout_at(deadline, send_with_headers(client, &url, &headers))
        .await
        .map_err(|_| CacheError::Network)?
        .map_err(classify_connect_error)?;
    // Follow only permitted redirects. Transport failures on those hops can retry via mixed.
    let response = tokio::time::timeout_at(
        deadline,
        follow_redirects_with_headers(client, url, first, headers, via_mixed, policy, guard),
    )
    .await
    .map_err(|_| CacheError::Network)??;
    let status = response.status();
    let headers = response.headers();
    let etag = headers
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let last_modified = headers
        .get(LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let date = DateTime::parse_from_rfc2822(value).ok()?;
            Some(
                date.with_timezone(&Utc)
                    .format("%a, %d %b %Y %H:%M:%S GMT")
                    .to_string(),
            )
        });
    let html = policy.reject_html
        && headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|mime| {
                mime.split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
            });
    let body = if html && status == StatusCode::OK {
        Err(CacheError::InvalidContent)
    } else if status == StatusCode::OK {
        tokio::time::timeout_at(deadline, response_body(response, policy.limit))
            .await
            .unwrap_or(Err(CacheError::Network))
    } else {
        Ok(Vec::new())
    };
    Ok(RemoteReply {
        status,
        etag,
        last_modified,
        body,
    })
}

async fn download(
    spec: &ResourceSpec,
    etag: Option<&str>,
    modified: Option<&str>,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
    guard: &RemoteFetchGuard,
) -> Result<RemoteReply, CacheError> {
    let url = Url::parse(&spec.url).map_err(|_| CacheError::Network)?;
    let policy = DownloadPolicy::resource(spec);
    if !policy.permits(&url, guard) {
        return Err(CacheError::Redirect);
    }
    let client = http_client_with_guard(&url, None, guard)?;
    download_with_client(policy, url, &client, etag, modified, mixed_proxy, guard).await
}

#[cfg(test)]
pub(crate) async fn download_profile(
    url: Url,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
) -> Result<String, CacheError> {
    download_profile_with_guard(url, mixed_proxy, &RemoteFetchGuard::default()).await
}

pub(crate) async fn download_profile_with_guard(
    url: Url,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
    guard: &RemoteFetchGuard,
) -> Result<String, CacheError> {
    let policy = DownloadPolicy::profile();
    if !policy.permits(&url, guard) {
        return Err(CacheError::BlockedAddress);
    }
    let client = http_client_with_guard(&url, None, guard)?;
    let reply = download_with_client(policy, url, &client, None, None, mixed_proxy, guard).await?;
    if reply.status != StatusCode::OK {
        return Err(CacheError::BadStatus);
    }
    String::from_utf8(reply.body?).map_err(|_| CacheError::InvalidContent)
}

async fn download_with_client(
    policy: DownloadPolicy,
    url: Url,
    client: &Client,
    etag: Option<&str>,
    modified: Option<&str>,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
    guard: &RemoteFetchGuard,
) -> Result<RemoteReply, CacheError> {
    let direct = download_once(policy, url.clone(), client, etag, modified, false, guard).await;
    let transport_failed = match &direct {
        // BlockedAddress is a hard SSRF security rejection and must NEVER fall back
        // through a local proxy (prevents DNS rebinding / loopback / metadata bypass).
        Err(CacheError::Network) => true,
        Ok(reply) => matches!(reply.body, Err(CacheError::Network)),
        Err(_) => false,
    };
    if transport_failed && is_public_origin_with_guard(&url, guard) {
        reject_resolved_private_host(&url, guard).await?;
        if let Some(proxy) = mixed_proxy.await {
            let client = http_client_with_guard(&url, Some(&proxy), guard)?;
            return download_once(policy, url, &client, etag, modified, true, guard).await;
        }
    }
    direct
}

#[cfg(test)]
async fn follow_redirects(
    client: &Client,
    initial: Url,
    response: reqwest::Response,
    etag: Option<&str>,
    modified: Option<&str>,
    via_mixed: bool,
    policy: DownloadPolicy,
) -> Result<reqwest::Response, CacheError> {
    let headers = initial_request_headers(etag, modified);
    follow_redirects_with_headers(
        client,
        initial,
        response,
        headers,
        via_mixed,
        policy,
        &RemoteFetchGuard::default(),
    )
    .await
}

async fn follow_redirects_with_headers(
    client: &Client,
    initial: Url,
    mut response: reqwest::Response,
    mut request_headers: HeaderMap,
    via_mixed: bool,
    policy: DownloadPolicy,
    guard: &RemoteFetchGuard,
) -> Result<reqwest::Response, CacheError> {
    let public_origin = via_mixed || is_public_origin_with_guard(&initial, guard);
    let mut previous = vec![initial];
    while matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        let current = previous.last().expect("initial resource URL");
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(CacheError::Redirect)?;
        let mut next = current.join(location).map_err(|_| CacheError::Redirect)?;
        if !redirect_permitted_with_guard(public_origin, &previous, &next, guard)
            || (policy.reject_html && !policy.permits(&next, guard))
        {
            return Err(CacheError::Redirect);
        }
        if next.origin() != current.origin() {
            let _ = next.set_username("");
            let _ = next.set_password(None);
            strip_cross_origin_sensitive_headers(&mut request_headers);
        }
        if public_origin {
            reject_resolved_private_host(&next, guard)
                .await
                .map_err(|_| CacheError::Redirect)?;
        }
        response = send_with_headers(client, &next, &request_headers)
            .await
            .map_err(|error| match classify_connect_error(error) {
                CacheError::BlockedAddress => CacheError::Redirect,
                other => other,
            })?;
        previous.push(next);
    }
    Ok(response)
}

async fn response_body(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, CacheError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(CacheError::TooLarge);
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| {
            let _ = err.without_url();
            CacheError::Network
        })?;
        if chunk.len() > limit - bytes.len() {
            return Err(CacheError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn safe_etag(etag: &str, url: &str, data: &PayloadData) -> bool {
    let candidate = etag.strip_prefix("W/").unwrap_or(etag);
    let Some(value) = candidate
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return false;
    };
    if value.len() > 128
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'+')
        })
    {
        return false;
    }
    if Url::parse(url).is_ok_and(|url| references_url_secret(value, &url)) {
        return false;
    }
    if let PayloadData::Proxies(proxies) = data {
        return !proxies.iter().any(|proxy| {
            proxy.params.iter().any(|(key, param)| {
                [
                    "password", "username", "uuid", "psk", "key", "token", "auth", "secret",
                ]
                .iter()
                .any(|part| key.contains(part))
                    && !param.is_empty()
                    && value.contains(param)
            })
        });
    }
    true
}

pub(crate) async fn fetch(
    data_dir: &Path,
    previous: ResourceState,
    force: bool,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
) -> StagedResource {
    fetch_with_guard(
        data_dir,
        previous,
        force,
        mixed_proxy,
        &RemoteFetchGuard::default(),
    )
    .await
}

pub(crate) async fn fetch_with_guard(
    data_dir: &Path,
    previous: ResourceState,
    force: bool,
    mixed_proxy: impl Future<Output = Option<RemoteFetchProxy>>,
    guard: &RemoteFetchGuard,
) -> StagedResource {
    let valid = previous.validated_disk_cache(data_dir);
    let conditional = !force && valid;
    let etag = previous.meta.etag.as_deref().filter(|etag| {
        conditional
            && previous
                .payload
                .as_ref()
                .is_some_and(|payload| safe_etag(etag, &previous.spec.url, &payload.data))
    });
    let modified = previous
        .meta
        .last_modified
        .as_deref()
        .filter(|value| conditional && DateTime::parse_from_rfc2822(value).is_ok());
    let response = download(&previous.spec, etag, modified, mixed_proxy, guard).await;
    let sent_validator = etag.is_some() || modified.is_some();
    let mut staged = StagedResource {
        next: previous.clone(),
        previous,
        content_changed: false,
        file: None,
    };
    if let Err(error) = apply_response(data_dir, &mut staged, response, sent_validator) {
        staged.reject(error);
        if !valid {
            if let Some(payload) = &staged.next.payload {
                // Recreate a deleted active file from the verified in-memory copy, if available.
                if let Ok(file) = prepare_payload(&staged.next.spec, data_dir, payload) {
                    staged.file = file;
                    staged.next.meta.status = ExternalResourceSyncStatus::StaleFallback;
                }
            }
        }
    }
    staged
}

fn apply_response(
    data_dir: &Path,
    staged: &mut StagedResource,
    response: Result<RemoteReply, CacheError>,
    sent_validator: bool,
) -> Result<(), CacheError> {
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            staged.next.meta.http_status = None;
            return Err(error);
        }
    };
    let status = response.status;
    let next = &mut staged.next;
    next.meta.http_status = Some(status.as_u16());
    if status == StatusCode::NOT_MODIFIED && sent_validator && next.validated_disk_cache(data_dir) {
        if let Some(etag) = response.etag.filter(|etag| {
            next.payload
                .as_ref()
                .is_some_and(|payload| safe_etag(etag, &next.spec.url, &payload.data))
        }) {
            next.meta.etag = Some(etag);
        }
        if response.last_modified.is_some() {
            next.meta.last_modified = response.last_modified;
        }
        next.meta.status = ExternalResourceSyncStatus::NotModified;
    } else if status == StatusCode::OK {
        let payload = CachePayload::download(&next.spec, data_dir, response.body?)
            .ok_or(CacheError::InvalidContent)?;
        staged.content_changed = next
            .payload
            .as_ref()
            .is_none_or(|active| active.hash != payload.hash);
        let active = next
            .payload
            .as_ref()
            .filter(|active| active.path == payload.path && active.hash == payload.hash);
        let to_store = active.map_or(&payload, Arc::as_ref);
        staged.file =
            prepare_payload(&next.spec, data_dir, to_store).map_err(|_| CacheError::CacheWrite)?;
        next.meta.etag = response
            .etag
            .filter(|etag| safe_etag(etag, &next.spec.url, &payload.data));
        next.meta.last_modified = response.last_modified;
        if next.meta.active_canonical_sha256.as_deref() != Some(payload.hash.as_str()) {
            next.meta.active_canonical_sha256 = Some(payload.hash.clone());
        }
        if staged.content_changed || next.meta.last_updated_at.is_none() {
            next.meta.last_updated_at = Some(Utc::now());
        }
        if active.is_none() {
            next.payload = Some(Arc::new(payload));
        }
        next.meta.status = ExternalResourceSyncStatus::Updated;
    } else {
        return Err(CacheError::BadStatus);
    }
    next.meta.last_checked_at = Some(Utc::now());
    next.meta.last_error = None;
    next.meta.consecutive_failures = 0;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    static FIXTURE_PORTS: std::sync::LazyLock<parking_lot::Mutex<BTreeSet<u16>>> =
        std::sync::LazyLock::new(|| parking_lot::Mutex::new(BTreeSet::new()));

    pub(super) fn fixture_origin(url: &Url) -> bool {
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url
                .port()
                .is_some_and(|port| FIXTURE_PORTS.lock().contains(&port))
    }

    pub(crate) async fn listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        FIXTURE_PORTS.lock().insert(addr.port());
        let origin = format!("http://{addr}");
        (listener, origin)
    }

    pub(crate) async fn request(listener: &TcpListener) -> (TcpStream, String) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(stream.read_u8().await.unwrap());
            }
            (
                stream,
                String::from_utf8(headers).unwrap().to_ascii_lowercase(),
            )
        })
        .await
        .expect("HTTP request should arrive")
    }

    pub(crate) async fn reply(mut stream: TcpStream, status: &str, headers: &str, body: &str) {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    }

    const VLESS_LIST: &[u8] = b"Node = vless, proxy.example.test, 443, username=example\nHop = socks5, hop.example.test, 1080";

    #[test]
    fn proxy_cache_canonical_bytes_ignore_local_key_permission() {
        let text = std::str::from_utf8(VLESS_LIST).unwrap();
        let remote = parse_proxy_list_text(text, "profile").proxies;
        let local = surge_conf::parse_surge_conf_raw(&format!("[Proxy]\n{text}")).proxies;
        assert!(remote.iter().all(|node| !node.allow_local_keys));
        assert!(local.iter().all(|node| node.allow_local_keys));
        let canonical = br#"[["Node","vless","proxy.example.test",443,{"username":"example"}],["Hop","socks5","hop.example.test",1080,{}]]"#;
        assert_eq!(
            proxy_canonical_bytes(&remote, None).as_deref(),
            Some(canonical.as_slice())
        );
        assert_eq!(
            proxy_canonical_bytes(&local, None).as_deref(),
            Some(canonical.as_slice())
        );
    }

    fn legacy_vless_cache(data_dir: &Path, bytes: &[u8]) -> (ResourceSpec, CacheMeta, PathBuf) {
        // This is the canonical JSON emitted before VLESS had a protocol variant.
        let canonical = br#"[["Node",{"unsupported":"vless"},"proxy.example.test",443,{"username":"example"}],["Hop","socks5","hop.example.test",1080,{}]]"#;
        let config = surge_conf::parse_surge_conf_raw(
            "[Proxy Group]\nFeed = select, policy-path=https://example.test/proxies.list",
        );
        let spec = collect_specs(&config).into_values().next().unwrap();
        let hash = sha256(canonical);
        let path = spec.payload_path(data_dir, &hash);
        let meta = CacheMeta {
            active_canonical_sha256: Some(hash),
            etag: Some("\"policy-v1\"".into()),
            status: ExternalResourceSyncStatus::NotModified,
            ..Default::default()
        };
        persist_meta(&spec, data_dir, &meta).unwrap();
        fs::write(&path, bytes).unwrap();
        (spec, meta, path)
    }

    #[test]
    fn migrates_authenticated_legacy_vless_policy_path_cache() {
        let root = tempfile::tempdir().unwrap();
        let (spec, legacy, old_path) = legacy_vless_cache(root.path(), VLESS_LIST);
        let resource = ResourceState::load(spec.clone(), root.path());
        assert!(resource.validated_disk_cache(root.path()));
        let payload = resource.payload.unwrap();
        assert_ne!(payload.path, old_path);
        assert!(old_path.is_file());
        let PayloadData::Proxies(nodes) = &payload.data else {
            panic!("policy-path proxies");
        };
        assert_eq!(nodes[0].protocol, ProxyProtocol::Vless);
        assert_eq!(nodes[1].protocol, ProxyProtocol::Socks5);
        let persisted: CacheMeta =
            serde_json::from_slice(&fs::read(spec.meta_path(root.path())).unwrap()).unwrap();
        assert_eq!(
            persisted.active_canonical_sha256.as_deref(),
            Some(payload.hash.as_str())
        );
        assert_eq!(persisted.etag, legacy.etag);
        assert!(ResourceState::load(spec, root.path()).validated_disk_cache(root.path()));
    }

    #[test]
    fn migrates_both_proxy_cache_generations_with_new_protocols_and_hopping() {
        let body = concat!(
            "Node = vless, proxy.example.test, 443, username=example\n",
            "Shadow = shadowtls, edge.example.test, 443\n",
            "Alias = shadow-tls, edge.example.test, 443\n",
            "Login = ssh, edge.example.test, 22\n",
            "Hop = hysteria2, edge.example.test, port-hopping=443",
        )
        .as_bytes();
        for vless in [r#""vless""#, r#"{"unsupported":"vless"}"#] {
            let root = tempfile::tempdir().unwrap();
            let (spec, mut meta, _) = legacy_vless_cache(root.path(), VLESS_LIST);
            let canonical = format!(
                r#"[["Node",{vless},"proxy.example.test",443,{{"username":"example"}}],["Shadow",{{"unsupported":"shadowtls"}},"edge.example.test",443,{{}}],["Login",{{"unsupported":"ssh"}},"edge.example.test",22,{{}}]]"#
            );
            let hash = sha256(canonical.as_bytes());
            let path = spec.payload_path(root.path(), &hash);
            meta.active_canonical_sha256 = Some(hash);
            persist_meta(&spec, root.path(), &meta).unwrap();
            fs::write(&path, body).unwrap();

            let resource = ResourceState::load(spec.clone(), root.path());
            assert!(resource.validated_disk_cache(root.path()));
            let payload = resource.payload.unwrap();
            assert_ne!(payload.path, path);
            let PayloadData::Proxies(nodes) = &payload.data else {
                panic!("expected a policy-path cache");
            };
            assert_eq!(
                nodes
                    .iter()
                    .map(|node| node.protocol.clone())
                    .collect::<Vec<_>>(),
                [
                    ProxyProtocol::Vless,
                    ProxyProtocol::ShadowTls,
                    ProxyProtocol::ShadowTls,
                    ProxyProtocol::Ssh,
                    ProxyProtocol::Hysteria2
                ]
            );
            assert_eq!(nodes[4].port, 0);
            assert_eq!(resource.meta.etag, meta.etag);
            assert!(ResourceState::load(spec, root.path()).validated_disk_cache(root.path()));
        }
    }

    #[test]
    fn accepts_valid_legacy_vless_cache_when_migration_cannot_write() {
        let root = tempfile::tempdir().unwrap();
        let (spec, legacy, old_path) = legacy_vless_cache(root.path(), VLESS_LIST);
        let new_path = CachePayload::proxies(&spec, root.path(), VLESS_LIST.to_vec())
            .unwrap()
            .path;
        fs::create_dir(&new_path).unwrap();
        let resource = ResourceState::load(spec, root.path());
        assert!(resource.validated_disk_cache(root.path()));
        assert_eq!(
            resource.meta.active_canonical_sha256,
            legacy.active_canonical_sha256
        );
        assert_eq!(resource.payload.as_ref().unwrap().path, old_path);

        // Once the cache becomes writable again, an identical 200 OK must update active_canonical_sha256.
        fs::remove_dir(&new_path).unwrap();
        let expected_hash = resource.payload.as_ref().unwrap().hash.clone();
        let mut staged = StagedResource {
            next: resource.clone(),
            previous: resource,
            content_changed: false,
            file: None,
        };
        apply_response(
            root.path(),
            &mut staged,
            Ok(RemoteReply {
                status: StatusCode::OK,
                etag: None,
                last_modified: None,
                body: Ok(VLESS_LIST.to_vec()),
            }),
            false,
        )
        .unwrap();
        if let Some(file) = staged.file.take() {
            file.keep();
        }
        persist_meta(&staged.next.spec, root.path(), &staged.next.meta).unwrap();
        assert!(!staged.content_changed);
        assert_eq!(
            staged.next.meta.active_canonical_sha256.as_deref(),
            Some(expected_hash.as_str())
        );
        assert_eq!(staged.next.payload.as_ref().unwrap().path, new_path);
        fs::remove_file(&old_path).unwrap();
        let reloaded = ResourceState::load(staged.next.spec, root.path());
        assert_eq!(reloaded.payload.as_ref().unwrap().path, new_path);
        assert_eq!(
            reloaded.meta.active_canonical_sha256.as_deref(),
            Some(expected_hash.as_str())
        );
    }

    #[test]
    fn legacy_vless_cache_rejects_modified_contents() {
        let root = tempfile::tempdir().unwrap();
        let (spec, _, _) = legacy_vless_cache(
            root.path(),
            b"Node = vless, other.example.test, 443, username=example\nHop = socks5, hop.example.test, 1080",
        );
        let resource = ResourceState::load(spec, root.path());
        assert!(resource.payload.is_none());
    }

    #[tokio::test]
    async fn caches_scripts_conditionally_and_keeps_valid_source_after_html() {
        let root = tempfile::tempdir().unwrap();
        let (listener, _) = listener().await;
        let address = listener.local_addr().unwrap();
        let initial = Url::parse(&format!(
            "http://fixture.example:{}/script.js",
            address.port()
        ))
        .unwrap();
        let profile = surge_conf::parse_surge_conf_raw(&format!(
            "[Script]\nremote = type=http-request, pattern=example, script-path={initial}"
        ));
        let mut resources = load_resources(&profile, root.path());
        let spec = resources.values().next().unwrap().spec.clone();
        assert!(spec.id.starts_with("sc-"));
        assert_eq!(spec.id.len(), 19);
        let client = Client::builder()
            .no_proxy()
            .resolve("fixture.example", address)
            .build()
            .unwrap();
        let source = "$done({body: 'remote script'});";
        let server = tokio::spawn(async move {
            let (stream, request_headers) = request(&listener).await;
            assert!(!request_headers.contains("if-none-match"));
            reply(
                stream,
                "200 OK",
                "ETag: \"test-v1\"\r\nContent-Type: text/javascript\r\n",
                source,
            )
            .await;
            let (stream, request_headers) = request(&listener).await;
            assert!(request_headers.contains("if-none-match: \"test-v1\""));
            reply(stream, "304 Not Modified", "", "").await;
            let (stream, _) = request(&listener).await;
            reply(
                stream,
                "200 OK",
                "",
                "\u{feff}  <!DOCTYPE html><html>oops</html>",
            )
            .await;
        });
        for expected in [
            ExternalResourceSyncStatus::Updated,
            ExternalResourceSyncStatus::NotModified,
            ExternalResourceSyncStatus::StaleFallback,
        ] {
            let previous = resources.remove(&spec.id).unwrap();
            let validator = previous.meta.etag.clone();
            let response = download_with_client(
                DownloadPolicy::resource(&spec),
                initial.clone(),
                &client,
                validator.as_deref(),
                None,
                async { None },
                &RemoteFetchGuard::default(),
            )
            .await;
            let mut staged = StagedResource {
                next: previous.clone(),
                previous,
                content_changed: false,
                file: None,
            };
            if let Err(error) =
                apply_response(root.path(), &mut staged, response, validator.is_some())
            {
                staged.reject(error);
            }
            staged.persist(root.path()).unwrap();
            staged.keep_file();
            assert_eq!(staged.next.meta.status, expected);
            resources.insert(spec.id.clone(), staged.next);
            let result = ResolvedResources::from_resources(&profile, &resources, root.path());
            assert_eq!(result.resolved_scripts[initial.as_str()], source);
            let stats = snapshot(&resources, 1, &BTreeSet::new()).summary;
            assert_eq!(
                (stats.total, stats.script_count, stats.ruleset_count),
                (1, 1, 0)
            );
        }
        server.await.unwrap();
        let resource = ResourceState::load(spec.clone(), root.path());
        assert!(resource.validated_disk_cache(root.path()));
        let payload = resource.payload.unwrap();
        assert_eq!(payload.path.extension().unwrap(), "js");
        assert!(payload.path.starts_with(root.path().join("scripts/remote")));
        assert!(spec.meta_path(root.path()).is_file());

        let mut blocked = spec;
        blocked.url = format!("http://{address}/must-not-connect");
        let response = download(
            &blocked,
            None,
            None,
            async { panic!("script fell back to a mixed proxy") },
            &RemoteFetchGuard::default(),
        )
        .await;
        assert!(matches!(response, Err(CacheError::Redirect)));
    }

    #[test]
    fn local_script_sources_refuse_traversal_absolute_paths_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let local = root.path().join("scripts/local");
        fs::create_dir_all(local.join("child")).unwrap();
        fs::write(local.join("child/ok.js"), "$done();").unwrap();
        let outside = root.path().join("outside.js");
        fs::write(&outside, "$done();").unwrap();
        fs::write(local.join("large.js"), vec![b'x'; MAX_SCRIPT_BYTES + 1]).unwrap();
        assert_eq!(
            read_local_script(root.path(), "child/ok.js").as_deref(),
            Some("$done();")
        );
        for raw in [
            "large.js",
            "../outside.js",
            "child/../ok.js",
            r"..\outside.js",
            r"C:outside.js",
            r"\\host\folder\outside.js",
            "file:///outside.js",
            "/outside.js",
            outside.to_str().unwrap(),
        ] {
            assert!(read_local_script(root.path(), raw).is_none(), "{raw}");
        }
        let link = local.join("link.js");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        {
            // Windows can deny file symlink creation outside Developer Mode.
            let _ = std::os::windows::fs::symlink_file(&outside, &link);
        }
        assert!(read_local_script(root.path(), "link.js").is_none());
    }

    #[tokio::test]
    async fn blocks_public_origin_redirect_to_local_address() {
        for address in ["192.168.1.1", "10.0.0.1", "127.0.0.1"] {
            let (listener, _) = listener().await;
            let initial = Url::parse(&format!(
                "http://fixture.example:{}/remote.list",
                listener.local_addr().unwrap().port()
            ))
            .unwrap();
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .resolve("fixture.example", listener.local_addr().unwrap())
                .build()
                .unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = request(&listener).await;
                let location = format!("Location: http://{address}/redirect-target\r\n");
                reply(stream, "302 Found", &location, "").await;
            });
            let response = send(&client, &initial, None, None).await.unwrap();
            assert!(
                matches!(
                    follow_redirects(
                        &client,
                        initial,
                        response,
                        None,
                        None,
                        false,
                        DownloadPolicy::profile()
                    )
                    .await,
                    Err(CacheError::Redirect)
                ),
                "{address}"
            );
            server.await.unwrap();
        }

        let source = Url::parse("https://fixture.example/rules").unwrap();
        for target in [
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://[::1]/",
            "https://[::]/",
            "https://[fc00::1]/",
            "https://[fe80::1]/",
            "https://[ff02::1]/",
            "https://172.16.0.1/",
            "https://100.64.0.1/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
            "https://169.254.1.1/",
            "https://0.12.34.56/",
            "https://localhost./",
            "https://child.localhost/",
            "http://fixture.example/",
            "file:///tmp/file",
        ] {
            assert!(
                !redirect_permitted(
                    true,
                    std::slice::from_ref(&source),
                    &Url::parse(target).unwrap()
                ),
                "{target}"
            );
        }
        assert!(!redirect_permitted(
            true,
            &[
                source.clone(),
                source.clone(),
                source.clone(),
                source.clone(),
                source.clone(),
                source.clone()
            ],
            &source
        ));
        assert!(redirect_permitted(
            false,
            &[Url::parse("https://10.0.0.1/").unwrap()],
            &Url::parse("https://localhost/").unwrap()
        ));
    }

    struct FixtureDns(Option<SocketAddr>);

    impl reqwest::dns::Resolve for FixtureDns {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let address = self.0;
            Box::pin(async move {
                let address = address.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                public_addresses(std::iter::once(address))
            })
        }
    }

    #[tokio::test]
    async fn blocked_address_never_falls_back_to_mixed_proxy() {
        for addr in [
            "127.0.0.1:0",
            "169.254.169.254:0",
            "100.100.100.200:0",
            "192.88.99.1:0",
            "10.0.0.1:0",
            "[::1]:0",
        ] {
            let url = Url::parse("https://rebind.example/profile.conf").unwrap();
            let client = Client::builder()
                .no_proxy()
                .dns_resolver(Arc::new(FixtureDns(Some(addr.parse().unwrap()))))
                .build()
                .unwrap();
            let result = download_with_client(
                DownloadPolicy::profile(),
                url,
                &client,
                None,
                None,
                async { panic!("BlockedAddress must never fall back to mixed proxy ({addr})") },
                &RemoteFetchGuard::default(),
            )
            .await;
            assert!(
                matches!(result, Err(CacheError::BlockedAddress)),
                "expected BlockedAddress for {addr}"
            );
        }
    }

    #[tokio::test]
    async fn transport_failure_uses_mixed_for_public_script_and_blocks_private_redirect() {
        let (mixed, _) = listener().await;
        let port = mixed.local_addr().unwrap().port();
        let url = Url::parse("http://fixture.example/first.js").unwrap();
        let profile = surge_conf::parse_surge_conf_raw(&format!(
            "[Script]\nfixture = type=http-request, pattern=.*, script-path={url}"
        ));
        let spec = collect_specs(&profile).into_values().next().unwrap();
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(FixtureDns(None)))
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            let (stream, headers) = request(&mixed).await;
            assert!(headers.starts_with("get http://fixture.example/first.js "));
            reply(
                stream,
                "302 Found",
                "Location: http://public.example/second.js\r\n",
                "",
            )
            .await;
            let (stream, headers) = request(&mixed).await;
            assert!(headers.starts_with("get http://public.example/second.js "));
            reply(
                stream,
                "302 Found",
                "Location: http://localhost/blocked\r\n",
                "",
            )
            .await;
        });
        let result = download_with_client(
            DownloadPolicy::resource(&spec),
            url,
            &client,
            None,
            None,
            async { Some(RemoteFetchProxy::unauthenticated(port)) },
            &RemoteFetchGuard::default(),
        )
        .await;
        assert!(matches!(result, Err(CacheError::Redirect)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_sensitive_headers_and_rechecks_resolved_address() {
        let (origin_a, _) = listener().await;
        let (origin_b, _) = listener().await;
        let addr_a = origin_a.local_addr().unwrap();
        let addr_b = origin_b.local_addr().unwrap();
        let initial = Url::parse(&format!(
            "http://user:secret@origin-a.example:{}/start",
            addr_a.port()
        ))
        .unwrap();
        let target = format!("http://origin-b.example:{}/end", addr_b.port());
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve("origin-a.example", addr_a)
            .resolve("origin-b.example", addr_b)
            .build()
            .unwrap();
        let server_a = tokio::spawn(async move {
            let (stream, headers) = request(&origin_a).await;
            assert!(headers.contains("authorization: bearer initial-token"));
            assert!(headers.contains("cookie: sid=secret-cookie"));
            assert!(headers.contains("if-none-match: \"v1\""));
            reply(stream, "302 Found", &format!("Location: {target}\r\n"), "").await;
        });
        let server_b = tokio::spawn(async move {
            let (stream, headers) = request(&origin_b).await;
            assert!(!headers.contains("authorization:"));
            assert!(!headers.contains("cookie:"));
            assert!(!headers.contains("if-none-match:"));
            assert!(!headers.contains("initial-token"));
            assert!(!headers.contains("secret-cookie"));
            reply(stream, "200 OK", "", "[Rule]\nFINAL,DIRECT").await;
        });
        let mut headers = initial_request_headers(Some("\"v1\""), None);
        headers.insert(AUTHORIZATION, "Bearer initial-token".parse().unwrap());
        headers.insert(COOKIE, "sid=secret-cookie".parse().unwrap());
        let first = send_with_headers(&client, &initial, &headers)
            .await
            .unwrap();
        let final_response = follow_redirects_with_headers(
            &client,
            initial,
            first,
            headers,
            false,
            DownloadPolicy::profile(),
            &RemoteFetchGuard::default(),
        )
        .await
        .unwrap();
        assert_eq!(final_response.status(), StatusCode::OK);
        server_a.await.unwrap();
        server_b.await.unwrap();

        // Redirect whose resolved DNS hits a private/metadata address must be rejected.
        let (redir_origin, _) = listener().await;
        let redir_addr = redir_origin.local_addr().unwrap();
        let redir_url = Url::parse(&format!(
            "http://safe-start.example:{}/start",
            redir_addr.port()
        ))
        .unwrap();
        let rebind_client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve("safe-start.example", redir_addr)
            .dns_resolver(Arc::new(FixtureDns(Some(
                "169.254.169.254:0".parse().unwrap(),
            ))))
            .build()
            .unwrap();
        let redir_server = tokio::spawn(async move {
            let (stream, _) = request(&redir_origin).await;
            reply(
                stream,
                "302 Found",
                "Location: http://metadata-rebind.example/latest/meta-data\r\n",
                "",
            )
            .await;
        });
        let first = send(&rebind_client, &redir_url, None, None).await.unwrap();
        let res = follow_redirects(
            &rebind_client,
            redir_url,
            first,
            None,
            None,
            false,
            DownloadPolicy::profile(),
        )
        .await;
        assert!(matches!(res, Err(CacheError::Redirect)));
        redir_server.await.unwrap();
    }

    #[tokio::test]
    async fn private_literals_do_not_reach_the_network_or_mixed_proxy() {
        for url in [
            "http://localhost/rules",
            "http://10.0.0.1/rules",
            "http://[::1]/rules",
        ] {
            let config =
                surge_conf::parse_surge_conf_raw(&format!("[Rule]\nRULE-SET,{url},DIRECT"));
            let spec = collect_specs(&config).into_values().next().unwrap();
            let result = download(
                &spec,
                None,
                None,
                async { panic!("private origin used mixed") },
                &RemoteFetchGuard::default(),
            )
            .await;
            assert!(matches!(result, Err(CacheError::Redirect)), "{url}");
        }
    }

    #[tokio::test]
    async fn profile_download_rejects_private_origins_redirects_html_and_oversize() {
        for url in [
            "http://localhost/profile.conf",
            "https://192.168.1.1/profile.conf",
            "http://[::ffff:127.0.0.1]/profile.conf",
            "file:///profile.conf",
        ] {
            assert!(matches!(
                download_profile(Url::parse(url).unwrap(), async {
                    panic!("unexpected mixed fallback")
                })
                .await,
                Err(CacheError::BlockedAddress)
            ));
        }
        let (http, origin) = listener().await;
        let server = tokio::spawn(async move {
            let (stream, _) = request(&http).await;
            reply(
                stream,
                "302 Found",
                "Location: http://localhost/share\r\n",
                "",
            )
            .await;
            let (stream, _) = request(&http).await;
            reply(
                stream,
                "200 OK",
                "Content-Type: text/html; charset=utf-8\r\n",
                "<html></html>",
            )
            .await;
            let (mut stream, _) = request(&http).await;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_PROFILE_BYTES + 1
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        for expected in [
            CacheError::Redirect,
            CacheError::InvalidContent,
            CacheError::TooLarge,
        ] {
            let error = download_profile(Url::parse(&origin).unwrap(), async { None })
                .await
                .unwrap_err();
            assert_eq!(error, expected);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn profile_download_can_use_the_running_mixed_proxy_after_transport_failure() {
        let (mixed, _) = listener().await;
        let port = mixed.local_addr().unwrap().port();
        let url = Url::parse("http://fixture.example/profile.conf").unwrap();
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(FixtureDns(None)))
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            let (stream, headers) = request(&mixed).await;
            assert!(headers.starts_with("get http://fixture.example/profile.conf "));
            reply(stream, "200 OK", "", "[Rule]\nFINAL,DIRECT").await;
        });
        let response = download_with_client(
            DownloadPolicy::profile(),
            url,
            &client,
            None,
            None,
            async { Some(RemoteFetchProxy::unauthenticated(port)) },
            &RemoteFetchGuard::default(),
        )
        .await
        .unwrap();
        assert_eq!(response.body.unwrap(), b"[Rule]\nFINAL,DIRECT");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn retries_mixed_after_a_permitted_redirect_loses_its_connection() {
        let (origin, _) = listener().await;
        let url = Url::parse(&format!(
            "http://fixture.example:{}/first",
            origin.local_addr().unwrap().port()
        ))
        .unwrap();
        let client = Client::builder()
            .no_proxy()
            .resolve("fixture.example", origin.local_addr().unwrap())
            .dns_resolver(Arc::new(FixtureDns(None)))
            .build()
            .unwrap();
        let (mixed, _) = listener().await;
        let port = mixed.local_addr().unwrap().port();
        let direct = tokio::spawn(async move {
            let (stream, _) = request(&origin).await;
            reply(
                stream,
                "302 Found",
                "Location: http://redirect.example/second\r\n",
                "",
            )
            .await;
        });
        let proxy = tokio::spawn(async move {
            let (stream, headers) = request(&mixed).await;
            assert!(headers.contains("fixture.example:"));
            reply(
                stream,
                "302 Found",
                "Location: http://redirect.example/second\r\n",
                "",
            )
            .await;
            let (stream, headers) = request(&mixed).await;
            assert!(headers.starts_with("get http://redirect.example/second "));
            reply(stream, "200 OK", "", "[Rule]\nFINAL,DIRECT").await;
        });
        let response = download_with_client(
            DownloadPolicy::profile(),
            url,
            &client,
            None,
            None,
            async { Some(RemoteFetchProxy::unauthenticated(port)) },
            &RemoteFetchGuard::default(),
        )
        .await
        .unwrap();
        assert_eq!(response.body.unwrap(), b"[Rule]\nFINAL,DIRECT");
        direct.await.unwrap();
        proxy.await.unwrap();
    }

    #[tokio::test]
    async fn uses_mixed_only_after_transport_failure() {
        let (mixed, _) = listener().await;
        let mixed_port = mixed.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, headers) = request(&mixed).await;
            assert!(headers.starts_with("get http://fixture.example/transport-only "));
            reply(stream, "200 OK", "", "DOMAIN,through-mixed.example").await;
        });
        let dir = tempfile::tempdir().unwrap();
        let url = Url::parse("http://fixture.example/transport-only").unwrap();
        let config = surge_conf::parse_surge_conf_raw(&format!("[Rule]\nRULE-SET,{url},DIRECT"));
        let spec = collect_specs(&config).into_values().next().unwrap();
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(FixtureDns(None)))
            .build()
            .unwrap();
        let response = download_with_client(
            DownloadPolicy::resource(&spec),
            url,
            &client,
            None,
            None,
            async { Some(RemoteFetchProxy::unauthenticated(mixed_port)) },
            &RemoteFetchGuard::default(),
        )
        .await
        .unwrap();
        assert_eq!(response.body.unwrap(), b"DOMAIN,through-mixed.example");
        server.await.unwrap();

        let (origin, url) = listener().await;
        let server = tokio::spawn(async move {
            let (stream, _) = request(&origin).await;
            reply(stream, "503 Service Unavailable", "", "").await;
        });
        let config =
            surge_conf::parse_surge_conf_raw(&format!("[Rule]\nRULE-SET,{url}/status,DIRECT"));
        let resource = load_resources(&config, dir.path())
            .into_values()
            .next()
            .unwrap();
        let update = fetch(dir.path(), resource, false, async {
            panic!("an HTTP error cannot use mixed fallback");
        })
        .await;
        assert_eq!(update.status(), ExternalResourceSyncStatus::Error);
        assert_eq!(update.next.meta.http_status, Some(503));
        server.await.unwrap();
    }

    #[test]
    fn masks_subscription_tokens_without_masking_short_query_values() {
        let config = surge_conf::parse_surge_conf_raw(
            "[Proxy Group]\nHK-01 = select, policy-path=https://example.com/nodes.list?target=surge&ver=4&udp=1",
        );
        let spec = collect_specs(&config).into_values().next().unwrap();
        assert_eq!(spec.groups, ["HK-01"]);
        assert_eq!(sanitize_url_label(&spec.url), "example.com/nodes.list");

        for (path, secret, label) in [
            (
                "subscribe/a1b2c3d4e5f6/nodes.list",
                "a1b2c3d4e5f6",
                "example.com/subscribe/•••/nodes.list",
            ),
            (
                "api/v1/shorttok/nodes.list",
                "shorttok",
                "example.com/.../nodes.list",
            ),
            (
                "rules/a1b2c3d4e5f6/nodes.list",
                "a1b2c3d4e5f6",
                "example.com/rules/•••/nodes.list",
            ),
        ] {
            let url = format!("https://example.com/{path}");
            assert_eq!(sanitize_url_label(&url), label);
            assert_eq!(redact_reference(secret, &url), "•••");
        }
    }

    #[tokio::test]
    async fn rejects_chunked_payloads_over_both_resource_limits() {
        for (kind, max) in [
            (ExternalResourceKind::PolicyPath, MAX_POLICY_PATH_BYTES),
            (ExternalResourceKind::RuleSet, MAX_RULESET_BYTES),
        ] {
            let (listener, origin) = listener().await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = request(&listener).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                    .await.unwrap();
                let chunk = vec![b'x'; 64 * 1024];
                for _ in 0..max / chunk.len() {
                    stream.write_all(b"10000\r\n").await.unwrap();
                    stream.write_all(&chunk).await.unwrap();
                    stream.write_all(b"\r\n").await.unwrap();
                }
                let _ = stream.write_all(b"1\r\nx\r\n0\r\n\r\n").await;
            });
            let dir = tempfile::tempdir().unwrap();
            let profile = if kind == ExternalResourceKind::PolicyPath {
                format!("[Proxy Group]\nRemote = select, policy-path={origin}/large")
            } else {
                format!("[Rule]\nRULE-SET,{origin}/large,DIRECT")
            };
            let state = load_resources(&surge_conf::parse_surge_conf_raw(&profile), dir.path())
                .into_values()
                .next()
                .unwrap();
            let update = fetch(dir.path(), state, false, async { None }).await;
            assert_eq!(update.status(), ExternalResourceSyncStatus::Error);
            assert!(matches!(
                update.next.meta.last_error,
                Some(CacheError::TooLarge)
            ));
            assert!(update.next.payload.is_none());
            server.await.unwrap();
        }
    }

    #[test]
    fn deduplicates_references_and_clamps_schedule_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://example.org/a.list";
        let conf = surge_conf::parse_surge_conf_raw(&format!(
            "[Rule]\nDOMAIN-SET,{url},First,update-interval=10\nRULE-SET,{url},Second,update-interval=650\nRULE-SET,{url},First"
        ));
        let mut resource = load_resources(&conf, dir.path())
            .into_values()
            .next()
            .unwrap();
        assert!(resource
            .spec
            .matches(&RefreshFilter::Kinds(vec![ExternalResourceKind::RuleSet])));
        let item = resource.item(false);
        assert_eq!(item.id, ruleset::ruleset_tag_for_url(url));
        assert_eq!(item.reference_count, 3);
        assert_eq!(item.reference_lines, [2, 3, 4]);
        assert_eq!(item.associated_policies, ["First", "Second"]);
        assert_eq!(item.update_interval_secs, 60);
        resource.spec.interval = 1_200;
        let now = Utc::now();
        resource.meta.last_checked_at = Some(now);
        for (failures, seconds) in [
            (0, 1_200),
            (1, 60),
            (2, 300),
            (3, 900),
            (4, 1_200),
            (20, 1_200),
        ] {
            resource.meta.consecutive_failures = failures;
            assert_eq!(
                resource.next_check_at(),
                Some(now + TimeDelta::seconds(seconds))
            );
        }

        let conf = surge_conf::parse_surge_conf_raw(&format!(
            "[Rule]\nRULE-SET,{url},First,update-interval={}",
            u64::MAX
        ));
        let mut resource = load_resources(&conf, dir.path())
            .into_values()
            .next()
            .unwrap();
        resource.meta.last_checked_at = Some(now);
        assert_eq!(
            resource.item(false).update_interval_secs,
            MAX_UPDATE_INTERVAL_SECS
        );
        assert_eq!(
            resource.next_check_at(),
            Some(now + TimeDelta::seconds(30 * 86_400))
        );
    }

    #[tokio::test]
    async fn remote_fetch_guard_blocks_host_public_ip_and_internal_ports_across_redirects() {
        // Use real routable public IPv4 addresses (not RFC 5737 documentation ranges which are
        // already rejected by `is_public_ip`) so we genuinely prove `RemoteFetchGuard` blocks them.
        // Only strictly internal anti-loop daemon ports (`19090`, `6154`, `1053`) belong in
        // `blocked_ports`; client-facing WebUI/proxy ports (`443`, `8443`, `8080`) MUST stay
        // allowed for public IPs while blocked on every host/loopback IP.
        let host_public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let guard = RemoteFetchGuard::new(
            Arc::new(parking_lot::RwLock::new(vec![host_public_ip])),
            Arc::new(parking_lot::RwLock::new(vec![19090, 6154, 1053])),
        );

        // Literal host public IP (and IPv4-mapped form) is rejected on ALL ports, including :443 / :8443.
        for blocked_host in [
            "https://93.184.216.34/admin.conf",
            "https://93.184.216.34:443/admin.conf",
            "https://93.184.216.34:8443/admin.conf",
            "https://[::ffff:93.184.216.34]:443/admin.conf",
        ] {
            let host_url = Url::parse(blocked_host).unwrap();
            assert!(
                !is_public_origin_with_guard(&host_url, &guard),
                "{blocked_host}"
            );
        }
        let host_url = Url::parse("https://93.184.216.34/admin.conf").unwrap();
        let source = Url::parse("https://safe.example/sub.conf").unwrap();
        assert!(!redirect_permitted_with_guard(
            true,
            std::slice::from_ref(&source),
            &host_url,
            &guard
        ));
        assert!(public_addresses_with_guard(
            std::iter::once(SocketAddr::new(host_public_ip, 443)),
            &guard
        )
        .is_err());

        // Strictly internal daemon port is rejected even on a non-host public IP.
        let internal_port_url = Url::parse("http://1.1.1.1:19090/version").unwrap();
        assert!(!is_public_origin_with_guard(&internal_port_url, &guard));
        assert!(!redirect_permitted_with_guard(
            true,
            std::slice::from_ref(&source),
            &internal_port_url,
            &guard
        ));

        // Common public client/WebUI/proxy ports (:443, :8443, :8080) remain allowed on public IPs.
        for allowed in [
            "https://1.1.1.1:443/sub.conf",
            "https://1.1.1.1:8443/sub.conf",
            "https://1.1.1.1:8080/sub.conf",
        ] {
            let ok_url = Url::parse(allowed).unwrap();
            assert!(is_public_origin_with_guard(&ok_url, &guard), "{allowed}");
            assert!(
                redirect_permitted_with_guard(true, std::slice::from_ref(&source), &ok_url, &guard),
                "{allowed}"
            );
        }
        let http_8080 = Url::parse("http://1.1.1.1:8080/sub.conf").unwrap();
        assert!(is_public_origin_with_guard(&http_8080, &guard));

        // Redirect hop to host public IP is rejected inside follow_redirects_with_headers.
        let (origin, _) = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let initial = Url::parse(&format!(
            "http://fixture.example:{}/start",
            origin_addr.port()
        ))
        .unwrap();
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve("fixture.example", origin_addr)
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = request(&origin).await;
            reply(
                stream,
                "302 Found",
                "Location: http://93.184.216.34/internal-admin\r\n",
                "",
            )
            .await;
        });
        let first = send(&client, &initial, None, None).await.unwrap();
        let res = follow_redirects_with_headers(
            &client,
            initial,
            first,
            HeaderMap::new(),
            false,
            DownloadPolicy::profile(),
            &guard,
        )
        .await;
        assert!(
            matches!(res, Err(CacheError::Redirect)),
            "302 to host public IP must be blocked, got {res:?}"
        );
        server.await.unwrap();
    }
}
