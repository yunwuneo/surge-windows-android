use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use parking_lot::RwLock;
use rand::Rng;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tracing::field::{Field, Visit};
use tracing::{span, Event, Level, Metadata, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, Filter, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use url::{Host, Url};
use zeroize::Zeroizing;

const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;
const MAX_CARGO_TOML_SCAN_BYTES: u64 = 256 * 1024;
const MAX_WORKSPACE_SEARCH_DEPTH: usize = 6;

const LOG_CHANNEL_CAPACITY: usize = 1024;
const MAX_BATCH_RECORDS: usize = 50;
const MAX_BATCH_BYTES: usize = 256 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_millis(1200);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const BACKOFF_BASE: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
const AUTH_BACKOFF: Duration = Duration::from_secs(300);
const STDERR_REPORT_INTERVAL: Duration = Duration::from_secs(60);
const MAX_ERROR_BODY_BYTES: usize = 512;
const MAX_SUCCESS_DRAIN_BYTES: usize = 4 * 1024;
const MIN_RUNTIME_SECRET_LEN: usize = 8;
const MAX_IDENTIFIER_CHARS: usize = 128;

const MAX_MESSAGE_BYTES: usize = 4 * 1024;
const MAX_FIELDS_JSON_BYTES: usize = 8 * 1024;
const MAX_ORG_STREAM_LEN: usize = 128;

const DEFAULT_ORG: &str = "default";
const DEFAULT_STREAM: &str = "surge-windows";
const DEFAULT_LEVEL: &str = "info";
const REDACTED: &str = "[REDACTED]";

const IGNORED_TARGET_PREFIXES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper_util",
    "h2",
    "rustls",
    "tokio_rustls",
    "rustls_webpki",
    "tower",
    "mio",
    "want",
    "tokio_util",
    "tracing_subscriber",
    "tao",
    "wry",
    "surge_engine::observability",
];

const SENSITIVE_FIELD_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "api_key",
    "apikey",
    "private_key",
    "passphrase",
    "pre_shared_key",
    "preshared_key",
    "preshared",
    "ca_p12",
    "csrf",
    "bootstrap_token",
    "session",
    "credential",
];

thread_local! {
    static IN_SHIPPER: Cell<bool> = const { Cell::new(false) };
}

fn set_in_shipper(active: bool) {
    IN_SHIPPER.with(|flag| flag.set(active));
}

fn is_in_shipper() -> bool {
    IN_SHIPPER.with(Cell::get)
}

struct ShipperFlagReset(bool);

impl ShipperFlagReset {
    fn enter() -> Self {
        let prev = is_in_shipper();
        set_in_shipper(true);
        Self(prev)
    }
}

impl Drop for ShipperFlagReset {
    fn drop(&mut self) {
        set_in_shipper(self.0);
    }
}

static RUNTIME_SECRETS: OnceLock<RwLock<Vec<Zeroizing<String>>>> = OnceLock::new();

fn runtime_secrets_store() -> &'static RwLock<Vec<Zeroizing<String>>> {
    RUNTIME_SECRETS.get_or_init(|| RwLock::new(Vec::new()))
}

fn register_runtime_secrets(token: &str, basic_b64: &str) {
    let mut guard = runtime_secrets_store().write();
    for candidate in [token, basic_b64] {
        if candidate.chars().count() >= MIN_RUNTIME_SECRET_LEN
            && !guard.iter().any(|existing| existing.as_str() == candidate)
        {
            guard.push(Zeroizing::new(candidate.to_owned()));
        }
    }
    guard.sort_by(|a, b| b.len().cmp(&a.len()));
}

#[derive(Clone)]
pub struct OpenObserveConfig {
    endpoint: String,
    ingest_url: String,
    org: String,
    stream: String,
    username: String,
    token: Zeroizing<String>,
    basic_auth_header: Zeroizing<String>,
    basic_b64: Zeroizing<String>,
    env: String,
    level: String,
}

impl fmt::Debug for OpenObserveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenObserveConfig")
            .field("endpoint", &self.endpoint)
            .field("ingest_url", &self.ingest_url)
            .field("org", &self.org)
            .field("stream", &self.stream)
            .field("username", &self.username)
            .field("token", &REDACTED)
            .field("authorization", &REDACTED)
            .field("env", &self.env)
            .field("level", &self.level)
            .finish()
    }
}

impl OpenObserveConfig {
    pub fn from_env() -> Option<Self> {
        let cwd = std::env::current_dir().ok();
        Self::load_with(
            |key| std::env::var(key).ok(),
            cwd.as_deref(),
            cfg!(debug_assertions),
            false,
        )
    }

    pub fn ingest_url(&self) -> &str {
        &self.ingest_url
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn stream(&self) -> &str {
        &self.stream
    }

    pub fn env(&self) -> &str {
        &self.env
    }

    pub fn level(&self) -> &str {
        &self.level
    }

    fn load_with<F>(
        env_get: F,
        cwd: Option<&Path>,
        allow_auto_discover: bool,
        allow_insecure_loopback: bool,
    ) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(raw_enabled) = env_get("OPENOBSERVE_ENABLED") {
            if !is_explicitly_enabled(&raw_enabled) {
                return None;
            }
        }

        let explicit_env_file = env_get("OPENOBSERVE_ENV_FILE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let dotenv: HashMap<String, Zeroizing<String>> = if let Some(path_str) = explicit_env_file
        {
            let path = Path::new(&path_str);
            if !path.is_absolute() {
                return None;
            }
            match read_and_parse_env_file(path) {
                Some(map) => map,
                None => HashMap::new(),
            }
        } else if allow_auto_discover {
            cwd.and_then(find_workspace_root)
                .map(|root| root.join(".env"))
                .and_then(|env_path| read_and_parse_env_file(&env_path))
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let Some(enabled_val) = env_get("OPENOBSERVE_ENABLED")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| dotenv.get("OPENOBSERVE_ENABLED").map(|v| v.to_string()))
        else {
            return None;
        };
        if !is_explicitly_enabled(&enabled_val) {
            return None;
        }

        let proc_endpoint = env_get("OPENOBSERVE_ENDPOINT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let file_endpoint = dotenv
            .get("OPENOBSERVE_ENDPOINT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let endpoint_overridden_differently = match (&proc_endpoint, &file_endpoint) {
            (Some(proc_ep), Some(file_ep)) => {
                proc_ep.trim_end_matches('/') != file_ep.trim_end_matches('/')
            }
            (Some(_), None) => true,
            (None, _) => false,
        };

        let pick_non_secret = |key: &str| -> Option<String> {
            env_get(key)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    dotenv
                        .get(key)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                })
        };

        let pick_credential = |key: &str| -> Option<Zeroizing<String>> {
            if let Some(val) = env_get(key).filter(|s| !s.trim().is_empty()) {
                return Some(Zeroizing::new(val.trim().to_owned()));
            }
            if endpoint_overridden_differently {
                return None;
            }
            dotenv
                .get(key)
                .filter(|s| !s.trim().is_empty())
                .map(|s| Zeroizing::new(s.trim().to_owned()))
        };

        let endpoint = proc_endpoint.or(file_endpoint)?;
        let username = pick_credential("OPENOBSERVE_USERNAME")?;
        let token = pick_credential("OPENOBSERVE_TOKEN")?;
        let org = pick_non_secret("OPENOBSERVE_ORG").unwrap_or_else(|| DEFAULT_ORG.to_owned());
        let stream =
            pick_non_secret("OPENOBSERVE_STREAM").unwrap_or_else(|| DEFAULT_STREAM.to_owned());
        let env = pick_non_secret("OPENOBSERVE_ENV").unwrap_or_else(|| {
            if cfg!(debug_assertions) {
                "development".to_owned()
            } else {
                "production".to_owned()
            }
        });
        let level =
            pick_non_secret("OPENOBSERVE_LEVEL").unwrap_or_else(|| DEFAULT_LEVEL.to_owned());

        Self::validate_and_build(
            &endpoint,
            &org,
            &stream,
            username.as_str(),
            token,
            &env,
            &level,
            allow_insecure_loopback,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_and_build(
        endpoint: &str,
        org: &str,
        stream: &str,
        username: &str,
        token: Zeroizing<String>,
        env: &str,
        level: &str,
        allow_insecure_loopback: bool,
    ) -> Option<Self> {
        let endpoint = endpoint.trim();
        let org = org.trim();
        let stream = stream.trim();
        let username = username.trim();
        let env = env.trim();
        let level = level.trim();

        if !is_valid_identifier(org) || !is_valid_identifier(stream) {
            return None;
        }
        if username.is_empty() || username.contains([':', '\r', '\n', '\0']) {
            return None;
        }
        if token.is_empty() || token.contains(['\r', '\n', '\0']) {
            return None;
        }
        if env.is_empty() || level.is_empty() {
            return None;
        }

        let parsed = Url::parse(endpoint).ok()?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.host_str().is_none()
        {
            return None;
        }

        let scheme_ok = match parsed.scheme() {
            "https" => true,
            "http" if allow_insecure_loopback => is_loopback_url_host(&parsed),
            _ => false,
        };
        if !scheme_ok {
            return None;
        }

        let base_endpoint = parsed.as_str().trim_end_matches('/').to_owned();
        let ingest_url = format!("{base_endpoint}/api/{org}/{stream}/_json");
        if Url::parse(&ingest_url).is_err() {
            return None;
        }

        let raw_pair = Zeroizing::new(format!("{username}:{}", token.as_str()));
        let basic_b64 = Zeroizing::new(STANDARD.encode(raw_pair.as_bytes()));
        let basic_auth_header = Zeroizing::new(format!("Basic {}", basic_b64.as_str()));
        if HeaderValue::from_str(basic_auth_header.as_str()).is_err() {
            return None;
        }

        Some(Self {
            endpoint: base_endpoint,
            ingest_url,
            org: org.to_owned(),
            stream: stream.to_owned(),
            username: username.to_owned(),
            token,
            basic_auth_header,
            basic_b64,
            env: env.to_owned(),
            level: level.to_owned(),
        })
    }

    fn build_http_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let mut headers = HeaderMap::new();
        let mut auth_val = HeaderValue::from_str(self.basic_auth_header.as_str())
            .expect("validated Basic auth header");
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .default_headers(headers)
            .build()
    }
}

fn is_explicitly_enabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

fn is_valid_identifier(value: &str) -> bool {
    (1..=MAX_ORG_STREAM_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_loopback_url_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn find_workspace_root(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    for _ in 0..=MAX_WORKSPACE_SEARCH_DEPTH {
        let dir = current?;
        if is_workspace_root(dir) {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

fn is_workspace_root(dir: &Path) -> bool {
    let git_path = dir.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&git_path) {
        if !meta.file_type().is_symlink() && meta.is_dir() {
            return true;
        }
    }

    let cargo_path = dir.join("Cargo.toml");
    if let Ok(meta) = fs::symlink_metadata(&cargo_path) {
        if !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= MAX_CARGO_TOML_SCAN_BYTES
        {
            if let Ok(text) = read_bounded_utf8(&cargo_path, MAX_CARGO_TOML_SCAN_BYTES) {
                return text.lines().any(|line| {
                    let trimmed = line.trim();
                    trimmed == "[workspace]" || trimmed.starts_with("[workspace.")
                });
            }
        }
    }

    false
}

fn read_and_parse_env_file(path: &Path) -> Option<HashMap<String, Zeroizing<String>>> {
    let text = read_bounded_utf8(path, MAX_ENV_FILE_BYTES).ok()?;
    Some(parse_dotenv_in_memory(text.as_str()))
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>, ()> {
    let sym_meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() || sym_meta.len() > max_bytes {
        return Err(());
    }

    let file = File::open(path).map_err(|_| ())?;
    let file_meta = file.metadata().map_err(|_| ())?;
    if !file_meta.is_file() || file_meta.len() > max_bytes {
        return Err(());
    }

    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    if buf.len() as u64 > max_bytes {
        return Err(());
    }

    let raw_bytes = std::mem::take(&mut *buf);
    let text = String::from_utf8(raw_bytes).map_err(|_| ())?;
    Ok(Zeroizing::new(text))
}

fn parse_dotenv_in_memory(raw: &str) -> HashMap<String, Zeroizing<String>> {
    let mut map = HashMap::new();
    let content = raw.strip_prefix('\u{feff}').unwrap_or(raw);

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = if let Some(rest) = line.strip_prefix("export") {
            if rest.starts_with(char::is_whitespace) {
                rest.trim_start()
            } else {
                line
            }
        } else {
            line
        };

        let Some((raw_key, raw_val)) = body.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        let value = parse_dotenv_value(raw_val);
        map.insert(key.to_owned(), value);
    }

    map
}

fn parse_dotenv_value(raw_val: &str) -> Zeroizing<String> {
    let trimmed = raw_val.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut out = Zeroizing::new(String::new());
        let mut chars = after_quote.chars();
        let mut escaped = false;
        for ch in chars.by_ref() {
            if escaped {
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                // Everything after closing quote (whitespace / # comment) is ignored.
                return out;
            } else {
                out.push(ch);
            }
        }
        return out;
    }

    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        if let Some((inside, _after)) = after_quote.split_once('\'') {
            return Zeroizing::new(inside.to_owned());
        }
        return Zeroizing::new(after_quote.to_owned());
    }

    // Unquoted value: '#' at index 0 or preceded by whitespace starts an inline comment.
    let mut end = trimmed.len();
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && (idx == 0 || trimmed[..idx].ends_with(char::is_whitespace)) {
            end = idx;
            break;
        }
    }
    Zeroizing::new(trimmed[..end].trim_end().to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenObserveLogRecord {
    pub _timestamp: i64,
    pub timestamp: String,
    pub level: String,
    pub log_type: String,
    pub env: String,
    pub service: String,
    pub module: String,
    pub version: String,
    pub platform: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields_json: Option<String>,
}

#[derive(Default)]
pub struct ObservabilityMetrics {
    pub dropped_records: AtomicU64,
    pub failed_batches: AtomicU64,
    pub failed_records: AtomicU64,
    pub sent_batches: AtomicU64,
    pub sent_records: AtomicU64,
}

impl ObservabilityMetrics {
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.dropped_records.load(Ordering::Relaxed),
            self.failed_batches.load(Ordering::Relaxed),
            self.failed_records.load(Ordering::Relaxed),
            self.sent_batches.load(Ordering::Relaxed),
            self.sent_records.load(Ordering::Relaxed),
        )
    }
}

#[derive(Default, Clone)]
struct SpanTraceContext {
    trace_id: Option<String>,
    request_id: Option<String>,
}

#[derive(Default)]
struct SpanContextVisitor {
    trace_id: Option<String>,
    request_id: Option<String>,
}

impl SpanContextVisitor {
    fn assign(&mut self, field: &Field, value: String) {
        let Some(cleaned) = sanitize_identifier_text(&value) else {
            return;
        };
        match field.name() {
            "trace_id" => self.trace_id = Some(cleaned),
            "request_id" => self.request_id = Some(cleaned),
            _ => {}
        }
    }
}

impl Visit for SpanContextVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if matches!(field.name(), "trace_id" | "request_id") {
            self.assign(field, value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if matches!(field.name(), "trace_id" | "request_id") {
            self.assign(field, format!("{value:?}"));
        }
    }
}

fn sanitize_identifier_text(raw: &str) -> Option<String> {
    let filtered: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let cleaned: String = filtered
        .trim()
        .trim_matches('"')
        .trim()
        .chars()
        .take(MAX_IDENTIFIER_CHARS)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn record_new_span_trace_context<S>(
    attrs: &span::Attributes<'_>,
    id: &span::Id,
    ctx: &Context<'_, S>,
) where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    if is_in_shipper() || is_ignored_target(attrs.metadata().target()) {
        return;
    }
    let mut visitor = SpanContextVisitor::default();
    attrs.record(&mut visitor);
    if visitor.trace_id.is_some() || visitor.request_id.is_some() {
        if let Some(span) = ctx.span(id) {
            let mut exts = span.extensions_mut();
            exts.insert(SpanTraceContext {
                trace_id: visitor.trace_id,
                request_id: visitor.request_id,
            });
        }
    }
}

fn record_existing_span_trace_context<S>(
    id: &span::Id,
    values: &span::Record<'_>,
    ctx: &Context<'_, S>,
) where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    if is_in_shipper() {
        return;
    }
    let Some(span) = ctx.span(id) else {
        return;
    };
    if is_ignored_target(span.metadata().target()) {
        return;
    }
    let mut visitor = SpanContextVisitor::default();
    values.record(&mut visitor);
    if visitor.trace_id.is_some() || visitor.request_id.is_some() {
        let mut exts = span.extensions_mut();
        let entry = exts.get_mut::<SpanTraceContext>();
        match entry {
            Some(existing) => {
                if let Some(trace_id) = visitor.trace_id {
                    existing.trace_id = Some(trace_id);
                }
                if let Some(request_id) = visitor.request_id {
                    existing.request_id = Some(request_id);
                }
            }
            None => {
                exts.insert(SpanTraceContext {
                    trace_id: visitor.trace_id,
                    request_id: visitor.request_id,
                });
            }
        }
    }
}

/// Per-layer filter that lets trace-context spans (`trace_id` / `request_id`) pass through
/// regardless of `OPENOBSERVE_LEVEL`, while delegating other spans and events to `EnvFilter`.
struct OpenObserveFilter(EnvFilter);

impl OpenObserveFilter {
    fn from_level(level: &str) -> Self {
        Self(EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new(DEFAULT_LEVEL)))
    }

    fn allows_trace_context_span(&self, meta: &Metadata<'_>) -> bool {
        self.0.max_level_hint() != Some(LevelFilter::OFF)
            && !is_ignored_target(meta.target())
            && (meta.fields().field("trace_id").is_some()
                || meta.fields().field("request_id").is_some())
    }
}

impl<S> Filter<S> for OpenObserveFilter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn enabled(&self, meta: &Metadata<'_>, cx: &Context<'_, S>) -> bool {
        if meta.is_span() && self.allows_trace_context_span(meta) {
            return true;
        }
        <EnvFilter as Filter<S>>::enabled(&self.0, meta, cx)
    }

    fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> tracing::subscriber::Interest {
        let inner = <EnvFilter as Filter<S>>::callsite_enabled(&self.0, meta);
        if meta.is_span() && self.allows_trace_context_span(meta) {
            return tracing::subscriber::Interest::always();
        }
        inner
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        if self.0.max_level_hint() == Some(LevelFilter::OFF) {
            Some(LevelFilter::OFF)
        } else {
            // Avoid clamping lower-level trace-context spans (such as `info_span!("http_request", ...)`)
            // when `OPENOBSERVE_LEVEL` is `warn` or `error`.
            None
        }
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        <EnvFilter as Filter<S>>::on_new_span(&self.0, attrs, id, ctx);
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        <EnvFilter as Filter<S>>::on_record(&self.0, id, values, ctx);
    }

    fn on_enter(&self, id: &span::Id, ctx: Context<'_, S>) {
        <EnvFilter as Filter<S>>::on_enter(&self.0, id, ctx);
    }

    fn on_exit(&self, id: &span::Id, ctx: Context<'_, S>) {
        <EnvFilter as Filter<S>>::on_exit(&self.0, id, ctx);
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        <EnvFilter as Filter<S>>::on_close(&self.0, id, ctx);
    }
}

pub struct OpenObserveLayer<S = tracing_subscriber::Registry> {
    tx: mpsc::Sender<OpenObserveLogRecord>,
    service: String,
    env: String,
    metrics: Arc<ObservabilityMetrics>,
    enabled: Arc<AtomicBool>,
    _subscriber: PhantomData<fn(S)>,
}

impl<S> OpenObserveLayer<S> {
    fn new(
        tx: mpsc::Sender<OpenObserveLogRecord>,
        service: impl Into<String>,
        env: impl Into<String>,
        metrics: Arc<ObservabilityMetrics>,
        enabled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            tx,
            service: service.into(),
            env: env.into(),
            metrics,
            enabled,
            _subscriber: PhantomData,
        }
    }
}

impl<S> Layer<S> for OpenObserveLayer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        record_new_span_trace_context(attrs, id, &ctx);
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        record_existing_span_trace_context(id, values, &ctx);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        if is_in_shipper() {
            return;
        }
        let metadata = event.metadata();
        if is_ignored_target(metadata.target()) {
            return;
        }

        let mut visitor = EventFieldVisitor::default();
        event.record(&mut visitor);

        if visitor.trace_id.is_none() || visitor.request_id.is_none() {
            if let Some(scope) = ctx.event_scope(event) {
                for span in scope {
                    let exts = span.extensions();
                    if let Some(span_ctx) = exts.get::<SpanTraceContext>() {
                        if visitor.trace_id.is_none() {
                            visitor.trace_id.clone_from(&span_ctx.trace_id);
                        }
                        if visitor.request_id.is_none() {
                            visitor.request_id.clone_from(&span_ctx.request_id);
                        }
                        if visitor.trace_id.is_some() && visitor.request_id.is_some() {
                            break;
                        }
                    }
                }
            }
        }

        let now = Utc::now();
        let level_str = normalize_level(metadata.level());
        let log_type = normalize_log_type(visitor.log_type.as_deref(), metadata.level());
        let message = truncate_utf8(&sanitize_text(&visitor.message), MAX_MESSAGE_BYTES);

        let fields_json = if visitor.extra_fields.is_empty() {
            None
        } else {
            serde_json::to_string(&visitor.extra_fields)
                .ok()
                .map(|raw| truncate_utf8(&raw, MAX_FIELDS_JSON_BYTES))
        };

        let record = OpenObserveLogRecord {
            _timestamp: now.timestamp_micros(),
            timestamp: now.to_rfc3339(),
            level: level_str.to_owned(),
            log_type: log_type.to_owned(),
            env: self.env.clone(),
            service: self.service.clone(),
            module: metadata.target().to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            message,
            trace_id: visitor.trace_id,
            request_id: visitor.request_id,
            http_method: visitor.http_method.map(|s| sanitize_text(&s)),
            http_path: visitor.http_path.map(|s| sanitize_text(&s)),
            http_status: visitor.http_status,
            latency_ms: visitor.latency_ms,
            client_ip: visitor.client_ip.map(|s| sanitize_text(&s)),
            fields_json,
        };

        if self.tx.try_send(record).is_err() {
            self.metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
struct EventFieldVisitor {
    message: String,
    log_type: Option<String>,
    trace_id: Option<String>,
    request_id: Option<String>,
    http_method: Option<String>,
    http_path: Option<String>,
    http_status: Option<u16>,
    latency_ms: Option<u64>,
    client_ip: Option<String>,
    extra_fields: BTreeMap<String, serde_json::Value>,
}

impl EventFieldVisitor {
    fn record_string_value(&mut self, name: &str, value: String) {
        match name {
            "message" => self.message = value,
            "log_type" => self.log_type = Some(value),
            "trace_id" => {
                if let Some(cleaned) = sanitize_identifier_text(&value) {
                    self.trace_id = Some(cleaned);
                }
            }
            "request_id" => {
                if let Some(cleaned) = sanitize_identifier_text(&value) {
                    self.request_id = Some(cleaned);
                }
            }
            "http_method" => self.http_method = Some(value),
            "http_path" => self.http_path = Some(value),
            "client_ip" => self.client_ip = Some(value),
            other => {
                let val = if is_sensitive_field_name(other) {
                    serde_json::Value::String(REDACTED.to_owned())
                } else {
                    serde_json::Value::String(sanitize_text(&value))
                };
                self.extra_fields.insert(other.to_owned(), val);
            }
        }
    }
}

impl Visit for EventFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_string_value(field.name(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        self.record_string_value(field.name(), formatted);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        let name = field.name();
        match name {
            "http_status" => {
                if let Ok(code) = u16::try_from(value) {
                    self.http_status = Some(code);
                    return;
                }
            }
            "latency_ms" => {
                if let Ok(ms) = u64::try_from(value) {
                    self.latency_ms = Some(ms);
                    return;
                }
            }
            _ => {}
        }
        let json_val = if is_sensitive_field_name(name) {
            serde_json::Value::String(REDACTED.to_owned())
        } else {
            serde_json::Value::Number(value.into())
        };
        self.extra_fields.insert(name.to_owned(), json_val);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        let name = field.name();
        match name {
            "http_status" => {
                if let Ok(code) = u16::try_from(value) {
                    self.http_status = Some(code);
                    return;
                }
            }
            "latency_ms" => {
                self.latency_ms = Some(value);
                return;
            }
            _ => {}
        }
        let json_val = if is_sensitive_field_name(name) {
            serde_json::Value::String(REDACTED.to_owned())
        } else {
            serde_json::Value::Number(value.into())
        };
        self.extra_fields.insert(name.to_owned(), json_val);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        let name = field.name();
        let json_val = if is_sensitive_field_name(name) {
            serde_json::Value::String(REDACTED.to_owned())
        } else if let Some(num) = serde_json::Number::from_f64(value) {
            serde_json::Value::Number(num)
        } else {
            serde_json::Value::String(value.to_string())
        };
        self.extra_fields.insert(name.to_owned(), json_val);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let name = field.name();
        let json_val = if is_sensitive_field_name(name) {
            serde_json::Value::String(REDACTED.to_owned())
        } else {
            serde_json::Value::Bool(value)
        };
        self.extra_fields.insert(name.to_owned(), json_val);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_string_value(field.name(), value.to_string());
    }
}

fn normalize_level(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "error",
        Level::WARN => "warn",
        Level::INFO => "info",
        Level::DEBUG | Level::TRACE => "debug",
    }
}

fn normalize_log_type(explicit: Option<&str>, level: &Level) -> &'static str {
    if let Some(raw) = explicit {
        match raw.trim() {
            "runtime" => return "runtime",
            "access" => return "access",
            "exception" => return "exception",
            "audit" => return "audit",
            _ => {}
        }
    }
    if *level == Level::ERROR {
        "exception"
    } else {
        "runtime"
    }
}

fn is_ignored_target(target: &str) -> bool {
    IGNORED_TARGET_PREFIXES.iter().any(|prefix| {
        target == *prefix
            || target
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "trace_id"
            | "request_id"
            | "log_type"
            | "http_method"
            | "http_path"
            | "http_status"
            | "latency_ms"
            | "client_ip"
            | "message"
    ) {
        return false;
    }
    let normalized = lower.replace('-', "_");
    SENSITIVE_FIELD_KEYWORDS
        .iter()
        .any(|kw| normalized.contains(kw))
}

pub fn sanitize_text(input: &str) -> String {
    let store = runtime_secrets_store().read();
    let refs: Vec<&str> = store.iter().map(|s| s.as_str()).collect();
    sanitize_text_with_secrets(input, &refs)
}

fn sanitize_text_with_secrets(input: &str, extra_secrets: &[&str]) -> String {
    if input.is_empty() {
        return String::new();
    }

    static RE_ANSI: OnceLock<Regex> = OnceLock::new();
    static RE_PEM_CLOSED: OnceLock<Regex> = OnceLock::new();
    static RE_PEM_UNCLOSED: OnceLock<Regex> = OnceLock::new();
    static RE_ARGON2: OnceLock<Regex> = OnceLock::new();
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_SESSION_COOKIE: OnceLock<Regex> = OnceLock::new();
    static RE_JSON_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH_HEADER: OnceLock<Regex> = OnceLock::new();
    static RE_HEADER_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_COOKIE_HEADER: OnceLock<Regex> = OnceLock::new();
    static RE_COLON_QUOTED_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_COLON_UNQUOTED_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_KV_SECRET: OnceLock<Regex> = OnceLock::new();

    let re_ansi = RE_ANSI
        .get_or_init(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap());
    let re_pem_closed = RE_PEM_CLOSED.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap()
    });
    let re_pem_unclosed = RE_PEM_UNCLOSED
        .get_or_init(|| Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*").unwrap());
    let re_argon2 = RE_ARGON2.get_or_init(|| {
        Regex::new(r#"\$argon2(?:id|i|d)?\$[A-Za-z0-9$+,=_./-]+"#).unwrap()
    });
    let re_url =
        RE_URL.get_or_init(|| Regex::new(r#"(?i)\b(?:https?|wss?|socks5h?)://[^\s"'<>]+"#).unwrap());
    let re_session_cookie = RE_SESSION_COOKIE
        .get_or_init(|| Regex::new(r#"(?i)__host-surge_session\s*=\s*[^;\s,"']+"#).unwrap());
    let re_json_secret = RE_JSON_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)"([A-Za-z0-9_.-]*(?:password|passwd|pwd|token|secret|authorization|proxy_authorization|proxy-authorization|cookie|set_cookie|set-cookie|api_key|api-key|apikey|private_key|private-key|passphrase|pre_shared_key|pre-shared-key|preshared_key|preshared-key|preshared|ca_p12|ca-p12|csrf|bootstrap_token|bootstrap-token|session|credential|x-update-token|x-surge-csrf|x-api-key)[A-Za-z0-9_.-]*)"\s*:\s*"((?:\\.|[^"\\])*)""#,
        )
        .unwrap()
    });
    let re_auth_header = RE_AUTH_HEADER.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(proxy[-_]authorization|authorization)\s*:\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|(?:(?:bearer|token)\s+[A-Za-z0-9._~+/=-]{4,}|basic\s+([A-Za-z0-9+/=:-]{4,})|digest\s+[A-Za-z0-9_-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^\s,;]+)(?:\s*,\s*[A-Za-z0-9_-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^\s,;]+))*|([A-Za-z][A-Za-z0-9_.-]{1,24})\s+([^\s,;'"()\[\]{}<>]+)|([^\s,;'"()\[\]{}<>]+)))"#,
        )
        .unwrap()
    });
    let re_header_secret = RE_HEADER_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(x-update-token|x-surge-csrf|x-api-key)\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n,;"']+)"#,
        )
        .unwrap()
    });
    let re_cookie_header = RE_COOKIE_HEADER.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(set-cookie|cookie)\s*:\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n,"']+)"#,
        )
        .unwrap()
    });
    let re_colon_quoted_secret = RE_COLON_QUOTED_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|token|secret|authorization|proxy_authorization|proxy-authorization|cookie|set_cookie|set-cookie|api_key|api-key|apikey|private_key|private-key|passphrase|pre_shared_key|pre-shared-key|preshared_key|preshared-key|preshared|ca_p12|ca-p12|csrf|bootstrap_token|bootstrap-token|session|credential|x-update-token|x-surge-csrf|x-api-key)[A-Za-z0-9_.-]*)\s*:\s*(?:Some\(\s*"(?:\\.|[^"\\])*"\s*\)|Some\(\s*'(?:\\.|[^'\\])*'\s*\)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#,
        )
        .unwrap()
    });
    let re_colon_unquoted_secret = RE_COLON_UNQUOTED_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|token|secret|proxy_authorization|api_key|api-key|apikey|private_key|private-key|passphrase|pre_shared_key|pre-shared-key|preshared_key|preshared-key|preshared|ca_p12|ca-p12|csrf|bootstrap_token|bootstrap-token|session|credential)[A-Za-z0-9_.-]*)\s*:\s*([^\s,;'"{}()\[\]]+)"#,
        )
        .unwrap()
    });
    let re_bearer = RE_BEARER
        .get_or_init(|| Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}").unwrap());
    let re_basic =
        RE_BASIC.get_or_init(|| Regex::new(r"(?i)\bbasic\s+([A-Za-z0-9+/=:-]{4,})").unwrap());
    let re_kv_secret = RE_KV_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|token|secret|authorization|proxy_authorization|proxy-authorization|cookie|set_cookie|set-cookie|api_key|api-key|apikey|private_key|private-key|passphrase|pre_shared_key|pre-shared-key|preshared_key|preshared-key|preshared|ca_p12|ca-p12|csrf|bootstrap_token|bootstrap-token|session|credential|x-update-token|x-surge-csrf|x-api-key)[A-Za-z0-9_.-]*)\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)'"}]+)"#,
        )
        .unwrap()
    });

    let mut text = re_ansi.replace_all(input, "").into_owned();

    if !extra_secrets.is_empty() {
        let mut sorted: Vec<&str> = extra_secrets
            .iter()
            .copied()
            .filter(|s| !s.is_empty())
            .collect();
        sorted.sort_by(|a, b| b.len().cmp(&a.len()));
        for secret in sorted {
            if text.contains(secret) {
                text = text.replace(secret, REDACTED);
            }
        }
    }

    text = re_pem_closed.replace_all(&text, REDACTED).into_owned();
    text = re_pem_unclosed.replace_all(&text, REDACTED).into_owned();
    text = re_argon2
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let m = caps.get(0).map_or("", |m| m.as_str());
            let trimmed = m.trim_end_matches(',');
            let tail = &m[trimmed.len()..];
            format!("{REDACTED}{tail}")
        })
        .into_owned();

    text = re_url
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            let trimmed = full.trim_end_matches(['.', ',', ';', ')', ']']);
            let suffix = &full[trimmed.len()..];
            let redacted_url = sanitize_url_token(trimmed);
            format!("{redacted_url}{suffix}")
        })
        .into_owned();

    text = re_session_cookie
        .replace_all(&text, "__Host-surge_session=[REDACTED]")
        .into_owned();

    text = re_json_secret
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            format!("\"{key}\":\"{REDACTED}\"")
        })
        .into_owned();

    text = re_colon_quoted_secret
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            format!("{key}: {REDACTED}")
        })
        .into_owned();

    text = re_auth_header
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            let name = caps.get(1).map_or("", |m| m.as_str());
            if let Some(quoted) = caps.get(2).or_else(|| caps.get(3)).map(|m| m.as_str()) {
                return if is_quoted_auth_secret(quoted) {
                    format!("{name}: {REDACTED}")
                } else {
                    full.to_owned()
                };
            }
            if let Some(basic_tok) = caps.get(4).map(|m| m.as_str()) {
                return if looks_like_basic_credential(basic_tok) {
                    format!("{name}: {REDACTED}")
                } else {
                    full.to_owned()
                };
            }
            if let (Some(scheme), Some(cred)) = (
                caps.get(5).map(|m| m.as_str()),
                caps.get(6).map(|m| m.as_str()),
            ) {
                return if is_known_auth_scheme(scheme) || looks_like_auth_credential_token(cred) {
                    format!("{name}: {REDACTED}")
                } else {
                    full.to_owned()
                };
            }
            if let Some(raw_tok) = caps.get(7).map(|m| m.as_str()) {
                return if looks_like_opaque_token(raw_tok) {
                    format!("{name}: {REDACTED}")
                } else {
                    full.to_owned()
                };
            }
            format!("{name}: {REDACTED}")
        })
        .into_owned();

    text = re_header_secret
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let name = caps.get(1).map_or("", |m| m.as_str());
            format!("{name}: {REDACTED}")
        })
        .into_owned();

    text = re_cookie_header
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let name = caps.get(1).map_or("", |m| m.as_str());
            format!("{name}: {REDACTED}")
        })
        .into_owned();

    text = re_colon_unquoted_secret
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            let key = caps.get(1).map_or("", |m| m.as_str());
            let val = caps.get(2).map_or("", |m| m.as_str());
            if looks_like_colon_secret_value(val) {
                format!("{key}: {REDACTED}")
            } else {
                full.to_owned()
            }
        })
        .into_owned();

    text = re_bearer
        .replace_all(&text, "Bearer [REDACTED]")
        .into_owned();

    text = re_basic
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            let token = caps.get(1).map_or("", |m| m.as_str());
            if looks_like_basic_credential(token) {
                "Basic [REDACTED]".to_owned()
            } else {
                full.to_owned()
            }
        })
        .into_owned();

    text = re_kv_secret
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            format!("{key}={REDACTED}")
        })
        .into_owned();

    text
}

fn looks_like_basic_credential(token: &str) -> bool {
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_sym = token.contains(['=', '+', '/', ':']);
    has_sym || has_digit || (has_upper && has_lower) || token.len() >= 16
}

fn is_diagnostic_word(core: &str) -> bool {
    matches!(
        core.to_ascii_lowercase().as_str(),
        "true"
            | "false"
            | "none"
            | "null"
            | "ok"
            | "missing"
            | "invalid"
            | "required"
            | "empty"
            | "failed"
            | "error"
            | "denied"
            | "expired"
            | "unknown"
            | "disabled"
            | "enabled"
            | "redacted"
            | "[redacted]"
            | "skipped"
            | "timeout"
            | "refused"
            | "present"
            | "absent"
            | "set"
            | "unset"
            | "configured"
            | "unconfigured"
            | "valid"
            | "check"
            | "signature"
            | "header"
            | "connection"
            | "mismatch"
            | "rejected"
    )
}

fn is_known_auth_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "bearer" | "token" | "basic" | "digest" | "apikey" | "api-key" | "oauth" | "aws4-hmac-sha256"
    )
}

fn looks_like_opaque_token(token: &str) -> bool {
    let core = token.trim_end_matches(['.', ':', '!']);
    if core.is_empty()
        || core == REDACTED
        || is_diagnostic_word(core)
        || core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    let has_non_initial_upper = core.bytes().skip(1).any(|b| b.is_ascii_uppercase());
    let has_lower = core.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = core.bytes().any(|b| b.is_ascii_digit());
    let has_token_sym = core.contains(['=', '+', '/', '_', '.']);
    has_token_sym
        || has_digit
        || (has_non_initial_upper && has_lower)
        || (core.contains('-') && core.len() >= 6)
        || core.len() >= 16
}

fn looks_like_auth_credential_token(token: &str) -> bool {
    let core = token.trim_end_matches(['.', ':', '!']);
    if core.is_empty() || core == REDACTED || is_diagnostic_word(core) {
        return false;
    }
    looks_like_opaque_token(core)
        || (core.len() >= 6 && core.bytes().all(|b| b.is_ascii_uppercase()))
}

fn looks_like_colon_secret_value(val: &str) -> bool {
    let core = val.trim_end_matches(['.', ':', '!']);
    if core.is_empty()
        || core == REDACTED
        || is_diagnostic_word(core)
        || core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    if looks_like_opaque_token(core) {
        return true;
    }
    core.len() >= 6
        && (core.bytes().all(|b| b.is_ascii_lowercase())
            || core.bytes().all(|b| b.is_ascii_uppercase()))
}

fn is_quoted_auth_secret(quoted: &str) -> bool {
    let trimmed = quoted.trim();
    if trimmed.is_empty() || trimmed == REDACTED {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") || lower.starts_with("token ") || lower.starts_with("digest ") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("basic ") {
        let tok = trimmed[trimmed.len() - rest.len()..].trim();
        return looks_like_basic_credential(tok);
    }
    let mut parts = trimmed.split_whitespace();
    if let (Some(scheme), Some(cred), None) = (parts.next(), parts.next(), parts.next()) {
        return is_known_auth_scheme(scheme) || looks_like_auth_credential_token(cred);
    }
    if trimmed.contains(char::is_whitespace) {
        return false;
    }
    looks_like_opaque_token(trimmed) || trimmed.len() >= 4
}

fn sanitize_url_token(raw: &str) -> String {
    let Ok(url) = Url::parse(raw) else {
        return fallback_sanitize_url(raw);
    };
    let scheme = url.scheme();
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "socks5" | "socks5h"
    ) {
        return fallback_sanitize_url(raw);
    }
    let Some(host) = url.host_str() else {
        return fallback_sanitize_url(raw);
    };

    let mut out = format!("{scheme}://{host}");
    if let Some(port) = url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }

    let segments = sanitize_url_segments(&url);
    if segments.is_empty() {
        if url.path().starts_with('/') && raw_has_path_slash(raw, &url) {
            out.push('/');
        }
    } else {
        for seg in segments {
            out.push('/');
            out.push_str(&seg);
        }
        if url.path().ends_with('/') {
            out.push('/');
        }
    }

    if url.query().is_some() {
        out.push_str("?***");
    }
    if url.fragment().is_some() {
        out.push_str("#***");
    }
    out
}

fn raw_has_path_slash(raw: &str, url: &Url) -> bool {
    if let Some((_, after_scheme)) = raw.split_once("://") {
        let authority_and_rest = after_scheme.split(['?', '#']).next().unwrap_or("");
        return authority_and_rest.contains('/');
    }
    url.path() == "/"
}

fn sanitize_url_segments(url: &Url) -> Vec<String> {
    let mut after_secret_key = false;
    let mut out = Vec::new();
    let Some(segments) = url.path_segments() else {
        return out;
    };

    for segment in segments.filter(|s| !s.is_empty()) {
        let is_version = matches!(segment.as_bytes(), [b'v' | b'V', b'1'..=b'9']);
        let sensitive = (!is_version && after_secret_key)
            || is_sensitive_url_segment(segment)
            || references_url_credentials(segment, url);
        if !is_version {
            after_secret_key =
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
        if sensitive {
            out.push("***".to_owned());
        } else {
            out.push(segment.to_owned());
        }
    }
    out
}

fn is_sensitive_url_segment(segment: &str) -> bool {
    let token = segment.rsplit_once('.').map_or(segment, |(stem, _)| stem);
    let mixed = token.bytes().any(|b| b.is_ascii_alphabetic())
        && token.bytes().any(|b| b.is_ascii_digit());
    token.len() >= 16 || (token.len() >= 10 && mixed) || segment.contains(['%', '=', '@', ':', ';'])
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

fn fallback_sanitize_url(raw: &str) -> String {
    let mut result = raw.to_owned();
    if let Some(scheme_end) = result.find("://") {
        let after_scheme = scheme_end + 3;
        let path_start = result[after_scheme..]
            .find(['/', '?', '#'])
            .map(|idx| after_scheme + idx)
            .unwrap_or(result.len());
        if let Some(at_rel) = result[after_scheme..path_start].rfind('@') {
            result.replace_range(after_scheme..=after_scheme + at_rel, "");
        }
    }
    if let Some(q_idx) = result.find('?') {
        let frag_idx = result[q_idx..].find('#').map(|i| q_idx + i);
        match frag_idx {
            Some(_f) => result.replace_range(q_idx..result.len(), "?***#***"),
            None => result.replace_range(q_idx..result.len(), "?***"),
        }
    } else if let Some(f_idx) = result.find('#') {
        result.replace_range(f_idx..result.len(), "#***");
    }
    result
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    const SUFFIX: &str = "...[truncated]";
    if max_bytes <= SUFFIX.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input[..end].to_owned();
    }
    let mut end = max_bytes - SUFFIX.len();
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&input[..end]);
    out.push_str(SUFFIX);
    out
}

#[derive(Clone, Copy, Debug)]
struct ShipperTiming {
    flush_interval: Duration,
    shutdown_timeout: Duration,
    backoff_base: Duration,
    backoff_max: Duration,
    auth_backoff: Duration,
    stderr_report_interval: Duration,
}

impl Default for ShipperTiming {
    fn default() -> Self {
        Self {
            flush_interval: FLUSH_INTERVAL,
            shutdown_timeout: SHUTDOWN_FLUSH_TIMEOUT,
            backoff_base: BACKOFF_BASE,
            backoff_max: BACKOFF_MAX,
            auth_backoff: AUTH_BACKOFF,
            stderr_report_interval: STDERR_REPORT_INTERVAL,
        }
    }
}

struct ShipperHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

pub struct ObservabilityGuard {
    inner: parking_lot::Mutex<Option<ShipperHandle>>,
    metrics: Arc<ObservabilityMetrics>,
    enabled: Arc<AtomicBool>,
    configured: bool,
}

impl ObservabilityGuard {
    fn noop() -> Self {
        Self {
            inner: parking_lot::Mutex::new(None),
            metrics: Arc::new(ObservabilityMetrics::default()),
            enabled: Arc::new(AtomicBool::new(false)),
            configured: false,
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn is_enabled(&self) -> bool {
        self.configured && self.enabled.load(Ordering::Acquire)
    }

    pub fn is_configured(&self) -> bool {
        self.configured
    }

    pub fn metrics(&self) -> &Arc<ObservabilityMetrics> {
        &self.metrics
    }

    pub fn flush_and_shutdown(&self) {
        let handle = self.inner.lock().take();
        let Some(mut handle) = handle else {
            return;
        };
        if let Some(tx) = handle.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join_handle) = handle.join_handle.take() {
            let _ = join_handle.join();
        }
    }
}

impl Drop for ObservabilityGuard {
    fn drop(&mut self) {
        self.flush_and_shutdown();
    }
}

pub fn init_observability(service: &str) -> ObservabilityGuard {
    init_observability_with_enabled(service, false)
}

pub fn init_observability_with_enabled(service: &str, initial_enabled: bool) -> ObservabilityGuard {
    let config = OpenObserveConfig::from_env();
    init_observability_with_config_and_enabled(service, config, initial_enabled)
}

struct OpenObserveLayerParts {
    tx: mpsc::Sender<OpenObserveLogRecord>,
    service: String,
    env: String,
    metrics: Arc<ObservabilityMetrics>,
    enabled: Arc<AtomicBool>,
}

impl OpenObserveLayerParts {
    fn into_layer<S>(self) -> OpenObserveLayer<S> {
        OpenObserveLayer::new(self.tx, self.service, self.env, self.metrics, self.enabled)
    }
}

#[cfg(test)]
fn init_observability_with_config(
    service: &str,
    config: Option<OpenObserveConfig>,
) -> ObservabilityGuard {
    init_observability_with_config_and_enabled(service, config, false)
}

fn init_observability_with_config_and_enabled(
    service: &str,
    config: Option<OpenObserveConfig>,
    initial_enabled: bool,
) -> ObservabilityGuard {
    init_observability_internal(service, config, initial_enabled, |maybe_parts, level| {
        let fmt_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let fmt_layer = tracing_subscriber::fmt::layer().with_filter(fmt_filter);
        if let Some(parts) = maybe_parts {
            let oo_filter = OpenObserveFilter::from_level(level);
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(parts.into_layer().with_filter(oo_filter))
                .try_init()
                .map_err(|_| ())
        } else {
            tracing_subscriber::registry()
                .with(fmt_layer)
                .try_init()
                .map_err(|_| ())
        }
    })
}

fn init_observability_internal<F>(
    service: &str,
    config: Option<OpenObserveConfig>,
    initial_enabled: bool,
    install_subscriber: F,
) -> ObservabilityGuard
where
    F: FnOnce(Option<OpenObserveLayerParts>, &str) -> Result<(), ()>,
{
    let Some(config) = config else {
        let _ = install_subscriber(None, DEFAULT_LEVEL);
        return ObservabilityGuard::noop();
    };

    let client = match config.build_http_client() {
        Ok(client) => client,
        Err(err) => {
            eprintln!(
                "[openobserve] failed to construct HTTP client, degrading to local logs: {}",
                sanitize_text(&err.without_url().to_string())
            );
            let _ = install_subscriber(None, DEFAULT_LEVEL);
            return ObservabilityGuard::noop();
        }
    };

    register_runtime_secrets(config.token.as_str(), config.basic_b64.as_str());

    let (tx, rx) = mpsc::channel::<OpenObserveLogRecord>(LOG_CHANNEL_CAPACITY);
    let metrics = Arc::new(ObservabilityMetrics::default());
    let enabled = Arc::new(AtomicBool::new(initial_enabled));
    let parts = OpenObserveLayerParts {
        tx,
        service: service.to_owned(),
        env: config.env.clone(),
        metrics: Arc::clone(&metrics),
        enabled: Arc::clone(&enabled),
    };

    if install_subscriber(Some(parts), &config.level).is_err() {
        return ObservabilityGuard::noop();
    }

    spawn_shipper_thread(
        config,
        client,
        rx,
        metrics,
        enabled,
        ShipperTiming::default(),
    )
}

fn spawn_shipper_thread(
    config: OpenObserveConfig,
    client: reqwest::Client,
    rx: mpsc::Receiver<OpenObserveLogRecord>,
    metrics: Arc<ObservabilityMetrics>,
    enabled: Arc<AtomicBool>,
    timing: ShipperTiming,
) -> ObservabilityGuard {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let metrics_for_thread = Arc::clone(&metrics);
    let ingest_url = config.ingest_url.clone();

    let spawn_res = std::thread::Builder::new()
        .name("surge-openobserve-shipper".to_owned())
        .spawn(move || {
            let _flag_guard = ShipperFlagReset::enter();
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .on_thread_start(|| set_in_shipper(true))
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("[openobserve] failed to build shipper runtime: {err}");
                    return;
                }
            };
            let _keep_config_alive = config;
            rt.block_on(shipper_loop(
                ingest_url,
                client,
                rx,
                shutdown_rx,
                metrics_for_thread,
                timing,
            ));
            // Bound runtime teardown so blocking tasks (such as OS `getaddrinfo` DNS lookups)
            // cannot stall process shutdown.
            rt.shutdown_timeout(Duration::from_millis(50));
        });

    match spawn_res {
        Ok(join_handle) => ObservabilityGuard {
            inner: parking_lot::Mutex::new(Some(ShipperHandle {
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(join_handle),
            })),
            metrics,
            enabled,
            configured: true,
        },
        Err(err) => {
            eprintln!("[openobserve] failed to spawn shipper thread: {err}");
            ObservabilityGuard::noop()
        }
    }
}

struct BatchBuffer {
    items: Vec<Vec<u8>>,
    payload_bytes: usize,
    started_at: Option<Instant>,
}

impl BatchBuffer {
    fn new() -> Self {
        Self {
            items: Vec::with_capacity(MAX_BATCH_RECORDS),
            payload_bytes: 0,
            started_at: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn would_exceed(&self, next_len: usize) -> bool {
        if self.items.is_empty() {
            return false;
        }
        if self.items.len() >= MAX_BATCH_RECORDS {
            return true;
        }
        let next_total = 2 + self.payload_bytes + self.items.len() + next_len;
        next_total > MAX_BATCH_BYTES
    }

    fn is_full(&self) -> bool {
        self.items.len() >= MAX_BATCH_RECORDS
            || (!self.items.is_empty()
                && 2 + self.payload_bytes + (self.items.len() - 1) >= MAX_BATCH_BYTES)
    }

    fn push(&mut self, encoded: Vec<u8>) {
        if self.items.is_empty() {
            self.started_at = Some(Instant::now());
        }
        self.payload_bytes += encoded.len();
        self.items.push(encoded);
    }

    fn take_json_array(&mut self) -> (Vec<u8>, usize) {
        let count = self.items.len();
        let cap = 2 + self.payload_bytes + count.saturating_sub(1);
        let mut body = Vec::with_capacity(cap);
        body.push(b'[');
        for (idx, item) in self.items.drain(..).enumerate() {
            if idx > 0 {
                body.push(b',');
            }
            body.extend_from_slice(&item);
        }
        body.push(b']');
        self.payload_bytes = 0;
        self.started_at = None;
        (body, count)
    }
}

struct ShipperState {
    backoff_until: Option<Instant>,
    consecutive_failures: u32,
    last_stderr_report: Option<Instant>,
    reported_dropped: u64,
    reported_failed_records: u64,
    last_error_summary: Option<String>,
}

impl ShipperState {
    fn new() -> Self {
        Self {
            backoff_until: None,
            consecutive_failures: 0,
            last_stderr_report: None,
            reported_dropped: 0,
            reported_failed_records: 0,
            last_error_summary: None,
        }
    }

    fn in_backoff(&self, now: Instant) -> bool {
        self.backoff_until.is_some_and(|until| until > now)
    }

    fn maybe_report_stderr(&mut self, metrics: &ObservabilityMetrics, timing: ShipperTiming) {
        let dropped = metrics.dropped_records.load(Ordering::Relaxed);
        let failed_batches = metrics.failed_batches.load(Ordering::Relaxed);
        let failed_records = metrics.failed_records.load(Ordering::Relaxed);
        if dropped <= self.reported_dropped && failed_records <= self.reported_failed_records {
            return;
        }
        if self
            .last_stderr_report
            .is_some_and(|last| last.elapsed() < timing.stderr_report_interval)
        {
            return;
        }
        self.reported_dropped = dropped;
        self.reported_failed_records = failed_records;
        self.last_stderr_report = Some(Instant::now());
        let detail = self.last_error_summary.as_deref().unwrap_or("none");
        eprintln!(
            "[openobserve] dropped_records={dropped} failed_batches={failed_batches} failed_records={failed_records} last_error={detail}"
        );
    }
}

enum FlushOutcome {
    Completed,
    ShutdownRequested { deadline: Instant },
}

struct InFlightRecordGuard<'a> {
    metrics: &'a ObservabilityMetrics,
    count: u64,
    armed: bool,
}

impl<'a> InFlightRecordGuard<'a> {
    fn new(metrics: &'a ObservabilityMetrics, count: u64) -> Self {
        Self {
            metrics,
            count,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightRecordGuard<'_> {
    fn drop(&mut self) {
        if self.armed && self.count > 0 {
            self.metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .failed_records
                .fetch_add(self.count, Ordering::Relaxed);
        }
    }
}

async fn shipper_loop(
    ingest_url: String,
    client: reqwest::Client,
    mut rx: mpsc::Receiver<OpenObserveLogRecord>,
    mut shutdown_rx: oneshot::Receiver<()>,
    metrics: Arc<ObservabilityMetrics>,
    timing: ShipperTiming,
) {
    let mut batch = BatchBuffer::new();
    let mut state = ShipperState::new();

    let shutdown_deadline = loop {
        let now = Instant::now();
        if !batch.is_empty() && !state.in_backoff(now) {
            let timer_due = batch
                .started_at
                .is_some_and(|started| now.saturating_duration_since(started) >= timing.flush_interval);
            if batch.is_full() || timer_due {
                if let FlushOutcome::ShutdownRequested { deadline } = flush_batch_with_shutdown(
                    &ingest_url,
                    &client,
                    &mut batch,
                    &mut state,
                    &metrics,
                    timing,
                    &mut shutdown_rx,
                )
                .await
                {
                    break deadline;
                }
                continue;
            }
        }

        let flush_deadline = next_flush_deadline(&batch, &state, timing);

        tokio::select! {
            biased;
            _ = &mut shutdown_rx => {
                break Instant::now() + timing.shutdown_timeout;
            }
            maybe_rec = rx.recv() => {
                match maybe_rec {
                    Some(rec) => {
                        let Ok(encoded) = serde_json::to_vec(&rec) else {
                            metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if encoded.len() + 2 > MAX_BATCH_BYTES {
                            metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if batch.would_exceed(encoded.len()) {
                            if state.in_backoff(Instant::now()) {
                                metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                                state.maybe_report_stderr(&metrics, timing);
                                continue;
                            }
                            if let FlushOutcome::ShutdownRequested { deadline } = flush_batch_with_shutdown(
                                &ingest_url,
                                &client,
                                &mut batch,
                                &mut state,
                                &metrics,
                                timing,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                batch.push(encoded);
                                break deadline;
                            }
                        }
                        batch.push(encoded);
                        if batch.is_full() && !state.in_backoff(Instant::now()) {
                            if let FlushOutcome::ShutdownRequested { deadline } = flush_batch_with_shutdown(
                                &ingest_url,
                                &client,
                                &mut batch,
                                &mut state,
                                &metrics,
                                timing,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                break deadline;
                            }
                        }
                    }
                    None => {
                        break Instant::now() + timing.shutdown_timeout;
                    }
                }
            }
            _ = sleep_until_opt(flush_deadline) => {
                if !batch.is_empty() && !state.in_backoff(Instant::now()) {
                    if let FlushOutcome::ShutdownRequested { deadline } = flush_batch_with_shutdown(
                        &ingest_url,
                        &client,
                        &mut batch,
                        &mut state,
                        &metrics,
                        timing,
                        &mut shutdown_rx,
                    )
                    .await
                    {
                        break deadline;
                    }
                }
            }
        }
    };

    drain_and_flush_on_shutdown(
        &ingest_url,
        &client,
        &mut rx,
        &mut batch,
        &mut state,
        &metrics,
        timing,
        shutdown_deadline,
    )
    .await;
}

fn next_flush_deadline(
    batch: &BatchBuffer,
    state: &ShipperState,
    timing: ShipperTiming,
) -> Option<Instant> {
    if batch.is_empty() {
        return None;
    }
    let timer_deadline = batch
        .started_at
        .map(|started| started + timing.flush_interval)?;
    match state.backoff_until {
        Some(backoff) => {
            if batch.is_full() {
                Some(backoff)
            } else {
                Some(timer_deadline.max(backoff))
            }
        }
        None => Some(timer_deadline),
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(target) => tokio::time::sleep_until(tokio::time::Instant::from_std(target)).await,
        None => std::future::pending::<()>().await,
    }
}

async fn drain_and_flush_on_shutdown(
    ingest_url: &str,
    client: &reqwest::Client,
    rx: &mut mpsc::Receiver<OpenObserveLogRecord>,
    batch: &mut BatchBuffer,
    state: &mut ShipperState,
    metrics: &ObservabilityMetrics,
    timing: ShipperTiming,
    shutdown_deadline: Instant,
) {
    rx.close();
    let mut pending_encoded: Option<Vec<u8>> = None;
    if Instant::now() < shutdown_deadline {
        let _ = tokio::time::timeout_at(
            tokio::time::Instant::from_std(shutdown_deadline),
            async {
                loop {
                    match rx.try_recv() {
                        Ok(rec) => {
                            let Ok(encoded) = serde_json::to_vec(&rec) else {
                                metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            if encoded.len() + 2 > MAX_BATCH_BYTES {
                                metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if batch.would_exceed(encoded.len()) {
                                if state.in_backoff(Instant::now()) {
                                    metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                pending_encoded = Some(encoded);
                                flush_batch_once(ingest_url, client, batch, state, metrics, timing)
                                    .await;
                                if let Some(ready) = pending_encoded.take() {
                                    batch.push(ready);
                                }
                            } else {
                                batch.push(encoded);
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !batch.is_empty() {
                    if state.in_backoff(Instant::now()) {
                        let count = batch.len() as u64;
                        let _ = batch.take_json_array();
                        metrics.dropped_records.fetch_add(count, Ordering::Relaxed);
                    } else {
                        flush_batch_once(ingest_url, client, batch, state, metrics, timing).await;
                    }
                }
            },
        )
        .await;
    }

    if pending_encoded.take().is_some() {
        metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
    if !batch.is_empty() {
        let count = batch.len() as u64;
        let _ = batch.take_json_array();
        metrics.dropped_records.fetch_add(count, Ordering::Relaxed);
    }
    while rx.try_recv().is_ok() {
        metrics.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
    state.maybe_report_stderr(metrics, timing);
}

async fn flush_batch_with_shutdown(
    ingest_url: &str,
    client: &reqwest::Client,
    batch: &mut BatchBuffer,
    state: &mut ShipperState,
    metrics: &ObservabilityMetrics,
    timing: ShipperTiming,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> FlushOutcome {
    if batch.is_empty() {
        return FlushOutcome::Completed;
    }
    let (body, count) = batch.take_json_array();
    let send_fut = send_and_handle_batch(
        ingest_url,
        client,
        body,
        count as u64,
        state,
        metrics,
        timing,
    );
    tokio::pin!(send_fut);

    tokio::select! {
        biased;
        _ = &mut *shutdown_rx => {
            let deadline = Instant::now() + timing.shutdown_timeout;
            tokio::select! {
                biased;
                _ = &mut send_fut => {}
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
            }
            FlushOutcome::ShutdownRequested { deadline }
        }
        _ = &mut send_fut => FlushOutcome::Completed,
    }
}

async fn flush_batch_once(
    ingest_url: &str,
    client: &reqwest::Client,
    batch: &mut BatchBuffer,
    state: &mut ShipperState,
    metrics: &ObservabilityMetrics,
    timing: ShipperTiming,
) {
    if batch.is_empty() {
        return;
    }
    let (body, count) = batch.take_json_array();
    send_and_handle_batch(
        ingest_url,
        client,
        body,
        count as u64,
        state,
        metrics,
        timing,
    )
    .await;
}

async fn send_and_handle_batch(
    ingest_url: &str,
    client: &reqwest::Client,
    body: Vec<u8>,
    count_u64: u64,
    state: &mut ShipperState,
    metrics: &ObservabilityMetrics,
    timing: ShipperTiming,
) {
    let mut guard = InFlightRecordGuard::new(metrics, count_u64);

    match client.post(ingest_url).body(body).send().await {
        Ok(mut resp) => {
            let status = resp.status();
            if status.is_success() {
                drain_bounded_body(&mut resp, MAX_SUCCESS_DRAIN_BYTES).await;
                guard.disarm();
                metrics.sent_batches.fetch_add(1, Ordering::Relaxed);
                metrics.sent_records.fetch_add(count_u64, Ordering::Relaxed);
                state.consecutive_failures = 0;
                state.backoff_until = None;
                return;
            }

            let snippet = read_error_snippet(&mut resp, MAX_ERROR_BODY_BYTES).await;
            guard.disarm();
            metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
            metrics.failed_records.fetch_add(count_u64, Ordering::Relaxed);
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);

            let backoff =
                compute_status_backoff(status.as_u16(), state.consecutive_failures, timing);
            state.backoff_until = Some(Instant::now() + backoff);
            state.last_error_summary = Some(if snippet.is_empty() {
                format!("HTTP {}", status.as_u16())
            } else {
                format!("HTTP {}: {}", status.as_u16(), sanitize_text(&snippet))
            });
            state.maybe_report_stderr(metrics, timing);
        }
        Err(err) => {
            guard.disarm();
            let clean_err = err.without_url();
            metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
            metrics.failed_records.fetch_add(count_u64, Ordering::Relaxed);
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);

            let backoff = compute_exponential_backoff(state.consecutive_failures, timing);
            state.backoff_until = Some(Instant::now() + backoff);
            state.last_error_summary = Some(sanitize_text(&clean_err.to_string()));
            state.maybe_report_stderr(metrics, timing);
        }
    }
}

async fn drain_bounded_body(resp: &mut reqwest::Response, max_bytes: usize) {
    let mut drained = 0usize;
    while drained < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                drained = drained.saturating_add(chunk.len());
            }
            Ok(None) | Err(_) => break,
        }
    }
}

async fn read_error_snippet(resp: &mut reqwest::Response, max_bytes: usize) -> String {
    let mut collected = Vec::new();
    while collected.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - collected.len();
                let take_len = chunk.len().min(remaining);
                collected.extend_from_slice(&chunk[..take_len]);
                if take_len < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_owned()
}

fn compute_status_backoff(status: u16, consecutive_failures: u32, timing: ShipperTiming) -> Duration {
    if status == 401 || status == 403 {
        return timing.auth_backoff;
    }
    if status == 429 || status >= 500 {
        return compute_exponential_backoff(consecutive_failures, timing);
    }
    compute_exponential_backoff(consecutive_failures, timing)
}

fn compute_exponential_backoff(consecutive_failures: u32, timing: ShipperTiming) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(10);
    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let raw_ms = timing
        .backoff_base
        .as_millis()
        .saturating_mul(u128::from(factor))
        .min(timing.backoff_max.as_millis());
    let jitter_pct: u128 = u128::from(rand::rng().random_range(80u8..=120u8));
    let jittered_ms = (raw_ms * jitter_pct / 100).min(timing.backoff_max.as_millis());
    Duration::from_millis(jittered_ms.max(1) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_test_config(endpoint: &str) -> OpenObserveConfig {
        OpenObserveConfig::validate_and_build(
            endpoint,
            "default",
            "surge-windows",
            "sa.default@sa.internal",
            Zeroizing::new("test-openobserve-secret-token-9999".to_owned()),
            "test",
            "debug",
            true,
        )
        .expect("valid test config")
    }

    #[test]
    fn config_disabled_skips_disk_reads_and_requires_explicit_values() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n",
        )
        .unwrap();
        let env_path = dir.path().join(".env");
        fs::write(
            &env_path,
            "OPENOBSERVE_ENABLED=true\nOPENOBSERVE_ENDPOINT=https://obs.example.com\nOPENOBSERVE_USERNAME=user\nOPENOBSERVE_TOKEN=tok\n",
        )
        .unwrap();

        // Sanity check: with OPENOBSERVE_ENABLED=true in .env and no override, workspace root .env IS discovered.
        assert!(
            OpenObserveConfig::load_with(|_| None, Some(dir.path()), true, false).is_some(),
            "expected workspace root .env to be discovered when enabled and not overridden"
        );

        let env = HashMap::from([("OPENOBSERVE_ENABLED", "false")]);
        assert!(OpenObserveConfig::load_with(
            |k| env.get(k).map(|v| (*v).to_owned()),
            Some(dir.path()),
            true,
            false
        )
        .is_none());

        for disabled in ["0", "NO", " False "] {
            let env = HashMap::from([("OPENOBSERVE_ENABLED", disabled)]);
            assert!(OpenObserveConfig::load_with(
                |k| env.get(k).map(|v| (*v).to_owned()),
                Some(dir.path()),
                true,
                false
            )
            .is_none());
        }

        // Missing credentials -> silent degrade to None
        let env_missing_token = HashMap::from([
            ("OPENOBSERVE_ENABLED", "true"),
            ("OPENOBSERVE_ENDPOINT", "https://obs.example.com"),
            ("OPENOBSERVE_USERNAME", "user"),
        ]);
        assert!(OpenObserveConfig::load_with(
            |k| env_missing_token.get(k).map(|v| (*v).to_owned()),
            None,
            false,
            false
        )
        .is_none());
    }

    #[test]
    fn config_defaults_off_when_openobserve_enabled_missing_empty_or_invalid() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".env"),
            "OPENOBSERVE_ENDPOINT=https://obs.example.com\nOPENOBSERVE_USERNAME=user\nOPENOBSERVE_TOKEN=tok\n",
        )
        .unwrap();

        // Missing OPENOBSERVE_ENABLED in both process env and .env -> defaults to None (off).
        assert!(
            OpenObserveConfig::load_with(|_| None, Some(dir.path()), true, false).is_none(),
            "expected config to default off when OPENOBSERVE_ENABLED is omitted"
        );

        // Empty, whitespace, or non-truthy values -> None.
        for disabled_or_invalid in ["", "   ", "maybe", "on", "2", "false", "0", "no"] {
            let env = HashMap::from([
                ("OPENOBSERVE_ENABLED", disabled_or_invalid),
                ("OPENOBSERVE_ENDPOINT", "https://obs.example.com"),
                ("OPENOBSERVE_USERNAME", "user"),
                ("OPENOBSERVE_TOKEN", "tok"),
            ]);
            assert!(
                OpenObserveConfig::load_with(
                    |k| env.get(k).map(|v| (*v).to_owned()),
                    None,
                    false,
                    false
                )
                .is_none(),
                "expected `{disabled_or_invalid}` to keep OpenObserve disabled"
            );
        }

        // Empty process env overrides `OPENOBSERVE_ENABLED=true` in `.env` and short-circuits before disk read.
        let dot_dir = tempfile::tempdir().unwrap();
        fs::write(dot_dir.path().join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        fs::write(
            dot_dir.path().join(".env"),
            "OPENOBSERVE_ENABLED=true\nOPENOBSERVE_ENDPOINT=https://obs.example.com\nOPENOBSERVE_USERNAME=user\nOPENOBSERVE_TOKEN=tok\n",
        )
        .unwrap();
        let empty_proc_override = HashMap::from([("OPENOBSERVE_ENABLED", "")]);
        assert!(OpenObserveConfig::load_with(
            |k| empty_proc_override.get(k).map(|v| (*v).to_owned()),
            Some(dot_dir.path()),
            true,
            false
        )
        .is_none());

        // Truthy values (case-insensitive, surrounding whitespace ignored) -> Some.
        for enabled in ["true", " TRUE ", "1", " 1 ", "yes", " Yes "] {
            let env = HashMap::from([
                ("OPENOBSERVE_ENABLED", enabled),
                ("OPENOBSERVE_ENDPOINT", "https://obs.example.com"),
                ("OPENOBSERVE_USERNAME", "user"),
                ("OPENOBSERVE_TOKEN", "tok"),
            ]);
            assert!(
                OpenObserveConfig::load_with(
                    |k| env.get(k).map(|v| (*v).to_owned()),
                    None,
                    false,
                    false
                )
                .is_some(),
                "expected `{enabled}` to enable OpenObserve config"
            );
        }
    }

    #[test]
    fn config_parses_dotenv_workspace_root_with_bom_crlf_export_and_comments() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("a").join("b").join("c");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n",
        )
        .unwrap();
        let dotenv_body = "\u{feff}# leading comment\r\n\
            export OPENOBSERVE_ENABLED=true\r\n\
            OPENOBSERVE_ENDPOINT = https://obs.example.com/ # trailing comment\r\n\
            OPENOBSERVE_ORG=my_org-1 # comment\r\n\
            OPENOBSERVE_STREAM=surge_stream\r\n\
            OPENOBSERVE_USERNAME='svc-account'\r\n\
            export OPENOBSERVE_TOKEN=\"tok#inside_quotes\" # outside comment\r\n\
            OPENOBSERVE_ENV=staging\r\n\
            OPENOBSERVE_LEVEL=debug\r\n";
        fs::write(root.path().join(".env"), dotenv_body).unwrap();

        let cfg = OpenObserveConfig::load_with(|_| None, Some(&nested), true, false)
            .expect("should discover workspace root .env");
        assert_eq!(
            cfg.ingest_url(),
            "https://obs.example.com/api/my_org-1/surge_stream/_json"
        );
        assert_eq!(cfg.org(), "my_org-1");
        assert_eq!(cfg.stream(), "surge_stream");
        assert_eq!(cfg.env(), "staging");
        assert_eq!(cfg.level(), "debug");
        assert_eq!(cfg.token.as_str(), "tok#inside_quotes");

        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("tok#inside_quotes"));
        assert!(!debug_str.contains(&*cfg.basic_b64));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn config_blocks_credential_mixing_when_process_env_overrides_endpoint() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".git")).unwrap();
        fs::write(
            root.path().join(".env"),
            "OPENOBSERVE_ENABLED=true\n\
             OPENOBSERVE_ENDPOINT=https://legit.example.com\n\
             OPENOBSERVE_USERNAME=user\n\
             OPENOBSERVE_TOKEN=secret-from-dotenv\n",
        )
        .unwrap();

        // Different endpoint in process env -> must NOT use USERNAME/TOKEN from .env
        let env_override = HashMap::from([(
            "OPENOBSERVE_ENDPOINT",
            "https://attacker.example.com",
        )]);
        assert!(OpenObserveConfig::load_with(
            |k| env_override.get(k).map(|v| (*v).to_owned()),
            Some(root.path()),
            true,
            false
        )
        .is_none());

        // Same endpoint in process env -> allowed
        let env_same = HashMap::from([("OPENOBSERVE_ENDPOINT", "https://legit.example.com/")]);
        let cfg = OpenObserveConfig::load_with(
            |k| env_same.get(k).map(|v| (*v).to_owned()),
            Some(root.path()),
            true,
            false,
        )
        .expect("matching endpoint should allow .env credentials");
        assert_eq!(cfg.token.as_str(), "secret-from-dotenv");
    }

    #[test]
    fn config_enforces_workspace_depth_6_and_env_file_size_and_release_mode() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(
            root.path().join(".env"),
            "OPENOBSERVE_ENABLED=true\nOPENOBSERVE_ENDPOINT=https://obs.example.com\nOPENOBSERVE_USERNAME=u\nOPENOBSERVE_TOKEN=t\n",
        )
        .unwrap();

        // Depth 6 succeeds
        let at_depth_6 = root.path().join("1/2/3/4/5/6");
        fs::create_dir_all(&at_depth_6).unwrap();
        assert!(
            OpenObserveConfig::load_with(|_| None, Some(&at_depth_6), true, false).is_some()
        );

        // Depth 7 (> 6) cannot find root
        let too_deep = at_depth_6.join("7");
        fs::create_dir_all(&too_deep).unwrap();
        assert!(
            OpenObserveConfig::load_with(|_| None, Some(&too_deep), true, false).is_none()
        );

        // Directory passed as OPENOBSERVE_ENV_FILE is rejected
        let dir_map = HashMap::from([
            ("OPENOBSERVE_ENABLED", "true"),
            ("OPENOBSERVE_ENV_FILE", root.path().to_str().unwrap()),
        ]);
        assert!(OpenObserveConfig::load_with(
            |k| dir_map.get(k).map(|v| (*v).to_owned()),
            None,
            false,
            false
        )
        .is_none());

        // Release mode (`allow_auto_discover = false`) does NOT scan cwd
        assert!(
            OpenObserveConfig::load_with(|_| None, Some(root.path()), false, false).is_none()
        );

        // Release mode WITH explicit absolute OPENOBSERVE_ENV_FILE works
        let env_path = root.path().join(".env");
        let env_map = HashMap::from([(
            "OPENOBSERVE_ENV_FILE",
            env_path.to_str().unwrap(),
        )]);
        assert!(OpenObserveConfig::load_with(
            |k| env_map.get(k).map(|v| (*v).to_owned()),
            None,
            false,
            false
        )
        .is_some());

        // Relative OPENOBSERVE_ENV_FILE is rejected
        let rel_map = HashMap::from([
            ("OPENOBSERVE_ENABLED", "true"),
            ("OPENOBSERVE_ENV_FILE", ".env"),
        ]);
        assert!(OpenObserveConfig::load_with(
            |k| rel_map.get(k).map(|v| (*v).to_owned()),
            Some(root.path()),
            true,
            false
        )
        .is_none());

        // Oversized > 64 KiB .env is rejected
        let big_file = root.path().join("big.env");
        {
            let mut f = File::create(&big_file).unwrap();
            writeln!(f, "OPENOBSERVE_ENABLED=true").unwrap();
            writeln!(f, "OPENOBSERVE_ENDPOINT=https://obs.example.com").unwrap();
            writeln!(f, "OPENOBSERVE_USERNAME=u").unwrap();
            writeln!(f, "OPENOBSERVE_TOKEN={}", "x".repeat(65 * 1024)).unwrap();
        }
        let big_map = HashMap::from([("OPENOBSERVE_ENV_FILE", big_file.to_str().unwrap())]);
        assert!(OpenObserveConfig::load_with(
            |k| big_map.get(k).map(|v| (*v).to_owned()),
            None,
            false,
            false
        )
        .is_none());
    }

    #[test]
    fn config_validates_urls_identifiers_and_credentials() {
        let tok = || Zeroizing::new("secret_token".to_owned());

        // Reject http in production mode
        assert!(OpenObserveConfig::validate_and_build(
            "http://127.0.0.1:5080",
            "default",
            "surge-windows",
            "user",
            tok(),
            "prod",
            "info",
            false
        )
        .is_none());

        // Allow loopback http in test helper
        assert!(OpenObserveConfig::validate_and_build(
            "http://[::1]:5080/",
            "default",
            "surge-windows",
            "user",
            tok(),
            "test",
            "info",
            true
        )
        .is_some());

        // Reject userinfo, query, fragment
        for bad_url in [
            "https://user:pass@obs.example.com",
            "https://obs.example.com?a=1",
            "https://obs.example.com#frag",
            "ftp://obs.example.com",
        ] {
            assert!(
                OpenObserveConfig::validate_and_build(
                    bad_url,
                    "default",
                    "surge-windows",
                    "user",
                    tok(),
                    "prod",
                    "info",
                    true
                )
                .is_none(),
                "expected {bad_url} to be rejected"
            );
        }

        // Reject bad org/stream/username/token
        assert!(OpenObserveConfig::validate_and_build(
            "https://obs.example.com",
            "bad/org",
            "surge-windows",
            "user",
            tok(),
            "prod",
            "info",
            false
        )
        .is_none());
        assert!(OpenObserveConfig::validate_and_build(
            "https://obs.example.com",
            "default",
            "bad stream",
            "user",
            tok(),
            "prod",
            "info",
            false
        )
        .is_none());
        assert!(OpenObserveConfig::validate_and_build(
            "https://obs.example.com",
            "default",
            "surge-windows",
            "bad:user",
            tok(),
            "prod",
            "info",
            false
        )
        .is_none());
        assert!(OpenObserveConfig::validate_and_build(
            "https://obs.example.com",
            "default",
            "surge-windows",
            "user",
            Zeroizing::new("bad\ntoken".to_owned()),
            "prod",
            "info",
            false
        )
        .is_none());
    }

    #[test]
    fn redacts_all_three_layers_and_truncates_utf8_safely() {
        let raw_token = "oo_super_secret_token_42";
        let raw_b64 = STANDARD.encode(format!("svc:{raw_token}"));
        let input = format!(
            "\x1b[31mError\x1b[0m calling https://alice:secret@sub.example.com:8443/T9br2zJCQ85q4hJZhz3f3/clash.yaml?token=xyz \
             with Authorization: Bearer abcdef12345 and Basic {raw_b64} and __Host-surge_session=sess123; \
             X-Update-Token: upd_tok, X-Surge-Csrf: csrf_val, X-Api-Key: api_val, \
             Cookie: a=1; b=2, Set-Cookie: s=1; HttpOnly, \
             hash=$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA, \
             password=hunter2 \"api_key\":\"key999\" token={raw_token} \
             -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhki\n-----END PRIVATE KEY-----"
        );
        let scrubbed = sanitize_text_with_secrets(&input, &[raw_token, &raw_b64]);
        for secret in [
            "\x1b[31m",
            "alice",
            "secret",
            "T9br2zJCQ85q4hJZhz3f3",
            "token=xyz",
            "abcdef12345",
            raw_token,
            raw_b64.as_str(),
            "sess123",
            "upd_tok",
            "csrf_val",
            "api_val",
            "a=1",
            "s=1",
            "$argon2id$",
            "hunter2",
            "key999",
            "MIIEvQIBADANBgkqhki",
        ] {
            assert!(!scrubbed.contains(secret), "leaked `{secret}` in `{scrubbed}`");
        }
        assert!(scrubbed.contains("https://sub.example.com:8443/***/clash.yaml?***"));

        // Safe phrases aren't mangled
        assert_eq!(sanitize_text_with_secrets("Basic check passed", &[]), "Basic check passed");

        // UTF-8 boundary safe truncation
        let emoji_text = "测试日志🚀".repeat(1000);
        let truncated = truncate_utf8(&emoji_text, MAX_MESSAGE_BYTES);
        assert!(truncated.len() <= MAX_MESSAGE_BYTES);
        assert!(truncated.ends_with("...[truncated]"));
    }

    #[test]
    fn redacts_bearer_and_proxy_authorization_headers_without_swallowing_diagnostics() {
        let bearer = sanitize_text_with_secrets("Authorization: Bearer abcdef12345 failed with 401", &[]);
        assert!(!bearer.contains("abcdef12345"));
        assert!(bearer.contains("Authorization: [REDACTED] failed with 401"));

        let proxy_auth = sanitize_text_with_secrets("Proxy-Authorization: Bearer proxy_tok_987", &[]);
        assert!(!proxy_auth.contains("proxy_tok_987"));
        assert!(proxy_auth.contains("Proxy-Authorization: [REDACTED]"));

        let digest_auth = sanitize_text_with_secrets(
            "Authorization: Digest username=\"Mufasa\", realm=\"test\", response=\"6629fae\" rejected",
            &[],
        );
        assert!(!digest_auth.contains("6629fae"));
        assert!(digest_auth.contains("Authorization: [REDACTED] rejected"));

        let diag = sanitize_text_with_secrets("authorization: invalid signature while verifying jwt", &[]);
        assert_eq!(diag, "authorization: invalid signature while verifying jwt");

        let custom_scheme = sanitize_text_with_secrets("Authorization: ApiKey sk_live_1234567890", &[]);
        assert!(!custom_scheme.contains("sk_live_1234567890"));
        assert_eq!(custom_scheme, "Authorization: [REDACTED]");

        let quoted_custom_scheme =
            sanitize_text_with_secrets("Authorization: \"ApiKey sk_live_1234567890\"", &[]);
        assert!(!quoted_custom_scheme.contains("sk_live_1234567890"));
        assert_eq!(quoted_custom_scheme, "Authorization: [REDACTED]");

        let invalid_diag = sanitize_text_with_secrets("Authorization: Invalid signature", &[]);
        assert_eq!(invalid_diag, "Authorization: Invalid signature");
    }

    #[test]
    fn redacts_rust_debug_some_and_unquoted_colon_secrets_without_mangling_prose() {
        let debug_some = sanitize_text_with_secrets(
            "Req { cookie: Some(\"sid=123\"), x_api_key: Some(\"sk_999\"), authorization: Some(\"my_secret\"), proxy_authorization: Some(\"raw_secret\") }",
            &[],
        );
        for leaked in ["sid=123", "sk_999", "my_secret", "raw_secret"] {
            assert!(!debug_some.contains(leaked), "leaked `{leaked}` in `{debug_some}`");
        }
        assert!(debug_some.contains("cookie: [REDACTED]"));
        assert!(debug_some.contains("x_api_key: [REDACTED]"));
        assert!(debug_some.contains("authorization: [REDACTED]"));
        assert!(debug_some.contains("proxy_authorization: [REDACTED]"));

        let unquoted = sanitize_text_with_secrets(
            "password: mysecretpass, api_key: MYSECRETKEY, token: abc-def-ghi, proxy_authorization: \"raw_q\"",
            &[],
        );
        for leaked in ["mysecretpass", "MYSECRETKEY", "abc-def-ghi", "raw_q"] {
            assert!(!unquoted.contains(leaked), "leaked `{leaked}` in `{unquoted}`");
        }
        assert!(unquoted.contains("password: [REDACTED]"));
        assert!(unquoted.contains("api_key: [REDACTED]"));
        assert!(unquoted.contains("token: [REDACTED]"));
        assert!(unquoted.contains("proxy_authorization: [REDACTED]"));

        assert_eq!(
            sanitize_text_with_secrets("token: Connection refused", &[]),
            "token: Connection refused"
        );
        assert_eq!(
            sanitize_text_with_secrets("password: missing", &[]),
            "password: missing"
        );
    }

    #[test]
    fn redacts_basic_credentials_and_preserves_basic_check_phrase() {
        let b64 = STANDARD.encode("admin:super_secret");
        let scrubbed = sanitize_text_with_secrets(&format!("Authorization: Basic {b64}"), &[]);
        assert!(!scrubbed.contains(&b64));
        assert_eq!(scrubbed, "Authorization: [REDACTED]");

        assert_eq!(
            sanitize_text_with_secrets("Basic check passed", &[]),
            "Basic check passed"
        );
        assert_eq!(
            sanitize_text_with_secrets("Authorization: Basic check", &[]),
            "Authorization: Basic check"
        );
    }

    #[test]
    fn redacts_rust_debug_struct_fields_and_preserves_counts() {
        let input = "AuthSetupRequest { bootstrap_token: \"boot123\", password: \"my_secret\", session_count: 5 }";
        let scrubbed = sanitize_text_with_secrets(input, &[]);
        assert!(!scrubbed.contains("boot123"));
        assert!(!scrubbed.contains("my_secret"));
        assert!(scrubbed.contains("bootstrap_token: [REDACTED]"));
        assert!(scrubbed.contains("password: [REDACTED]"));
        assert!(scrubbed.contains("session_count: 5"));

        let opt_input = "PeerDebug { preshared_key: Some(\"WG_PSK_99=\"), ca_p12: Some(\"MIIK_BLOB\") }";
        let opt_scrubbed = sanitize_text_with_secrets(opt_input, &[]);
        assert!(!opt_scrubbed.contains("WG_PSK_99="));
        assert!(!opt_scrubbed.contains("MIIK_BLOB"));
        assert!(opt_scrubbed.contains("preshared_key: [REDACTED]"));
        assert!(opt_scrubbed.contains("ca_p12: [REDACTED]"));
    }

    #[test]
    fn redacts_surge_preshared_and_ca_p12_secrets() {
        let input = "peer = (public-key=PUB_OK, preshared-key = WG_PSK_SECRET_01=, endpoint=1.2.3.4:51820) \
                     ca-p12 = MIIK_SECRET_P12 preshared=inline_psk_42";
        let scrubbed = sanitize_text_with_secrets(input, &[]);
        assert!(scrubbed.contains("PUB_OK"));
        assert!(!scrubbed.contains("WG_PSK_SECRET_01="));
        assert!(!scrubbed.contains("MIIK_SECRET_P12"));
        assert!(!scrubbed.contains("inline_psk_42"));
        assert!(scrubbed.contains("preshared-key=[REDACTED]"));
        assert!(scrubbed.contains("ca-p12=[REDACTED]"));
        assert!(scrubbed.contains("preshared=[REDACTED]"));
        assert!(is_sensitive_field_name("preshared"));
        assert!(is_sensitive_field_name("preshared-key"));
        assert!(is_sensitive_field_name("preshared_key"));
        assert!(is_sensitive_field_name("ca-p12"));
        assert!(is_sensitive_field_name("ca_p12"));
    }

    #[test]
    fn redacts_quoted_headers_and_cookies() {
        let input = "X-Api-Key: \"secret_api_99\", X-Update-Token: \"upd_tok_1\", Cookie: \"sid=123; theme=dark\", Set-Cookie: \"s=9; HttpOnly\"";
        let scrubbed = sanitize_text_with_secrets(input, &[]);
        assert!(!scrubbed.contains("secret_api_99"));
        assert!(!scrubbed.contains("upd_tok_1"));
        assert!(!scrubbed.contains("sid=123"));
        assert!(!scrubbed.contains("s=9"));
        assert!(scrubbed.contains("X-Api-Key: [REDACTED]"));
        assert!(scrubbed.contains("X-Update-Token: [REDACTED]"));
        assert!(scrubbed.contains("Cookie: [REDACTED]"));
        assert!(scrubbed.contains("Set-Cookie: [REDACTED]"));
    }

    #[test]
    fn redacts_unclosed_pem_private_key_block() {
        let input = "parse failed: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA123456truncated";
        let scrubbed = sanitize_text_with_secrets(input, &[]);
        assert!(!scrubbed.contains("MIIEowIBAAKCAQEA123456truncated"));
        assert_eq!(scrubbed, "parse failed: [REDACTED]");
    }

    #[test]
    fn redacts_socks5h_url_credentials_and_query() {
        let input = "dial socks5h://alice:s3cr3t@proxy.example.com:1080/sub/T9br2zJCQ85q4hJZhz3f3?token=abc failed";
        let scrubbed = sanitize_text_with_secrets(input, &[]);
        assert!(!scrubbed.contains("alice"));
        assert!(!scrubbed.contains("s3cr3t"));
        assert!(!scrubbed.contains("T9br2zJCQ85q4hJZhz3f3"));
        assert!(!scrubbed.contains("token=abc"));
        assert_eq!(
            scrubbed,
            "dial socks5h://proxy.example.com:1080/sub/***?*** failed"
        );
    }

    #[test]
    fn register_runtime_secrets_enforces_min_length_8() {
        register_runtime_secrets("short1", "also7ch");
        let phrase = "short1 also7ch stayed intact";
        assert_eq!(sanitize_text(phrase), phrase);

        register_runtime_secrets("valid_runtime_secret_16", "dmFsaWRfc2VjcmV0XzE2");
        let redacted = sanitize_text("leaked valid_runtime_secret_16 here");
        assert!(!redacted.contains("valid_runtime_secret_16"));
        assert_eq!(redacted, "leaked [REDACTED] here");
    }

    #[test]
    fn sanitize_identifier_text_drops_empty_and_truncates_to_128_chars() {
        assert_eq!(sanitize_identifier_text(""), None);
        assert_eq!(sanitize_identifier_text("  \"\"  "), None);
        assert_eq!(sanitize_identifier_text("\n\t"), None);
        let long = "x".repeat(200);
        let cleaned = sanitize_identifier_text(&long).unwrap();
        assert_eq!(cleaned.len(), 128);
    }

    #[test]
    fn openobserve_level_warn_preserves_http_request_span_context() {
        let (tx, mut rx) = mpsc::channel(32);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(std::io::sink)
            .with_filter(EnvFilter::new("error"));
        let oo_layer = OpenObserveLayer::new(
            tx,
            "surge-webd",
            "production",
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(true)),
        )
        .with_filter(OpenObserveFilter::from_level("warn"));
        let subscriber = tracing_subscriber::Registry::default()
            .with(fmt_layer)
            .with(oo_layer);
        assert_eq!(subscriber.max_level_hint(), None);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(
                target: "surge_server::webd::router",
                "http_request",
                trace_id = "0123456789abcdef",
                request_id = "req-fedcba9876543210"
            );
            let _guard = span.enter();

            tracing::info!(target: "surge_server::webd::router", "filtered info event");

            let empty_inner = tracing::info_span!(
                target: "surge_server::webd::router",
                "empty_inner",
                trace_id = ""
            );
            let _inner_guard = empty_inner.enter();
            tracing::error!(target: "surge_server::webd::router", "handler error inside http_request");
        });

        let rec = rx.try_recv().expect("error event should be captured under warn");
        assert_eq!(rec.level, "error");
        assert_eq!(rec.log_type, "exception");
        assert_eq!(rec.trace_id.as_deref(), Some("0123456789abcdef"));
        assert_eq!(rec.request_id.as_deref(), Some("req-fedcba9876543210"));
        assert!(rx.try_recv().is_err(), "info event should be filtered out under warn");
    }

    #[test]
    fn visitor_schema_types_and_span_propagation_work() {
        let (tx, mut rx) = mpsc::channel(32);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let layer = OpenObserveLayer::new(
            tx,
            "surge-webd",
            "production",
            metrics,
            Arc::new(AtomicBool::new(true)),
        );
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        let outer = tracing::info_span!(
            target: "surge_server::webd::router",
            "outer",
            trace_id = "0123456789abcdef",
            request_id = "req-1111222233334444"
        );
        let _outer_guard = outer.enter();

        let inner = tracing::info_span!(
            target: "surge_server::webd::router",
            "inner",
            request_id = "req-override"
        );
        {
            let _inner_guard = inner.enter();
            let err = std::io::Error::new(std::io::ErrorKind::TimedOut, "token=my_secret_123");
            tracing::info!(
                target: "surge_server::webd::router",
                log_type = "access",
                http_method = "GET",
                http_path = "/api/v1/status",
                http_status = 200,
                latency_ms = 12,
                client_ip = "127.0.0.1",
                password = "secret_password",
                err = &err as &dyn std::error::Error,
                ok = true,
                ratio = 1.5_f64,
                "HTTP request completed"
            );
        }

        // Ignored targets must be skipped
        tracing::info!(target: "reqwest::connect", "should be ignored");
        tracing::info!(target: "surge_engine::observability", "should also be ignored");

        // Trace level maps to debug, error level defaults to exception
        tracing::trace!(target: "surge_engine::runtime", "trace line");
        tracing::error!(target: "surge_engine::runtime", log_type = "invalid_type", "boom");

        let rec1 = rx.try_recv().expect("access event");
        assert_eq!(rec1.level, "info");
        assert_eq!(rec1.log_type, "access");
        assert_eq!(rec1.service, "surge-webd");
        assert_eq!(rec1.env, "production");
        assert_eq!(rec1.trace_id.as_deref(), Some("0123456789abcdef"));
        assert_eq!(rec1.request_id.as_deref(), Some("req-override"));
        assert_eq!(rec1.http_method.as_deref(), Some("GET"));
        assert_eq!(rec1.http_path.as_deref(), Some("/api/v1/status"));
        assert_eq!(rec1.http_status, Some(200));
        assert_eq!(rec1.latency_ms, Some(12));
        assert_eq!(rec1.client_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(rec1.message, "HTTP request completed");
        let fields_val: serde_json::Value =
            serde_json::from_str(rec1.fields_json.as_deref().unwrap()).unwrap();
        assert_eq!(fields_val["password"], "[REDACTED]");
        assert_eq!(fields_val["err"], "token=[REDACTED]");
        assert_eq!(fields_val["ok"], true);

        let rec2 = rx.try_recv().expect("trace event");
        assert_eq!(rec2.level, "debug");
        assert_eq!(rec2.log_type, "runtime");

        let rec3 = rx.try_recv().expect("error event");
        assert_eq!(rec3.level, "error");
        assert_eq!(rec3.log_type, "exception");

        assert!(rx.try_recv().is_err(), "ignored targets should not enqueue");
    }

    #[test]
    fn try_init_failure_does_not_spawn_shipper_thread() {
        let cfg = make_test_config("http://127.0.0.1:59999");
        let guard = init_observability_internal("surge-test", Some(cfg), false, |_, _| Err(()));
        assert!(guard.inner.lock().is_none());
        assert!(!guard.is_configured());
        assert!(!guard.is_enabled());
    }

    #[test]
    fn backoff_math_follows_exponential_jitter_and_auth_rules() {
        let timing = ShipperTiming::default();
        assert_eq!(compute_status_backoff(401, 1, timing), Duration::from_secs(300));
        assert_eq!(compute_status_backoff(403, 5, timing), Duration::from_secs(300));

        for _ in 0..20 {
            let b1 = compute_status_backoff(500, 1, timing);
            assert!(b1 >= Duration::from_millis(1600) && b1 <= Duration::from_millis(2400));
            let b6 = compute_status_backoff(429, 6, timing);
            assert!(b6 >= Duration::from_secs(48) && b6 <= Duration::from_secs(60));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shipper_batches_backs_off_and_flushes_on_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let received_batches = Arc::new(parking_lot::Mutex::new(Vec::<Vec<OpenObserveLogRecord>>::new()));
        let auth_headers = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let request_count = Arc::new(AtomicU64::new(0));

        let batches_srv = Arc::clone(&received_batches);
        let auth_srv = Arc::clone(&auth_headers);
        let count_srv = Arc::clone(&request_count);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let batches_srv = Arc::clone(&batches_srv);
                let auth_srv = Arc::clone(&auth_srv);
                let count_srv = Arc::clone(&count_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if let Some(auth) = head.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    }) {
                        auth_srv.lock().push(auth);
                    }
                    while buf.len() - header_end < content_len {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = &buf[header_end..header_end + content_len];
                    let seq = count_srv.fetch_add(1, Ordering::SeqCst);
                    if seq == 0 {
                        let _ = stream
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\noops")
                            .await;
                    } else {
                        if let Ok(records) = serde_json::from_slice::<Vec<OpenObserveLogRecord>>(body)
                        {
                            batches_srv.lock().push(records);
                        }
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    }
                });
            }
        });

        let cfg = make_test_config(&format!("http://{addr}"));
        let client = cfg.build_http_client().unwrap();
        let expected_auth = cfg.basic_auth_header.as_str().to_owned();
        let (tx, rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let timing = ShipperTiming {
            flush_interval: Duration::from_millis(80),
            shutdown_timeout: Duration::from_millis(1200),
            backoff_base: Duration::from_millis(120),
            backoff_max: Duration::from_millis(500),
            auth_backoff: Duration::from_secs(300),
            stderr_report_interval: Duration::from_secs(60),
        };
        let enabled = Arc::new(AtomicBool::new(true));
        let guard = spawn_shipper_thread(
            cfg,
            client,
            rx,
            Arc::clone(&metrics),
            Arc::clone(&enabled),
            timing,
        );
        let layer = OpenObserveLayer::new(tx, "surge-desktop", "test", Arc::clone(&metrics), enabled);
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            // Send 50 events -> triggers immediate batch 1 (hits 500 and gets dropped)
            for idx in 0..50 {
                tracing::info!(target: "surge_engine::runtime", idx = idx, "batch-1-item");
            }
        });

        // Wait for failed batch 1 to complete + backoff to expire
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert_eq!(metrics.failed_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.failed_records.load(Ordering::Relaxed), 50);

        // Emit 3 events -> flushed via timer -> HTTP 200
        tracing::dispatcher::with_default(&dispatch, || {
            for idx in 0..3 {
                tracing::info!(target: "surge_engine::runtime", idx = idx, "batch-2-item");
            }
        });
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert_eq!(metrics.sent_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.sent_records.load(Ordering::Relaxed), 3);

        // Emit 2 more events and immediately call flush_and_shutdown() twice (idempotent)
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::warn!(target: "surge_engine::runtime", "final-item-1");
            tracing::error!(target: "surge_engine::runtime", "final-item-2");
        });
        guard.flush_and_shutdown();
        guard.flush_and_shutdown();

        assert_eq!(metrics.sent_batches.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.sent_records.load(Ordering::Relaxed), 5);
        assert!(auth_headers.lock().iter().all(|h| h == &expected_auth));
        let batches = received_batches.lock();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 3);
        assert_eq!(batches[1].len(), 2);
        assert_eq!(batches[1][0].level, "warn");
        assert_eq!(batches[1][1].level, "error");
        assert_eq!(batches[1][1].log_type, "exception");

        srv_task.abort();
    }

    #[test]
    fn batch_buffer_splits_on_50_records_or_256_kib() {
        let mut buf = BatchBuffer::new();
        let big_item = vec![b'a'; 10 * 1024];
        let mut splits = 0usize;
        for _ in 0..30 {
            if buf.would_exceed(big_item.len()) {
                let (json_bytes, count) = buf.take_json_array();
                assert!(json_bytes.len() <= MAX_BATCH_BYTES);
                assert!(count > 0);
                splits += 1;
            }
            buf.push(big_item.clone());
        }
        assert!(splits >= 1);
        let (tail, _) = buf.take_json_array();
        assert!(tail.len() <= MAX_BATCH_BYTES);
    }

    #[test]
    fn span_on_record_updates_context_and_full_channel_drops_non_blocking() {
        let (tx, mut rx) = mpsc::channel(2);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let layer = OpenObserveLayer::new(
            tx,
            "surge-webd",
            "test",
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(true)),
        );
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(
                target: "surge_server::webd::router",
                "req",
                trace_id = tracing::field::Empty,
                request_id = tracing::field::Empty
            );
            let _enter = span.enter();
            span.record("trace_id", "aaaa1111bbbb2222");
            span.record("request_id", "req-cccc3333dddd4444");

            for idx in 0..5 {
                tracing::info!(target: "surge_server::webd::router", idx = idx, "msg");
            }
        });

        let rec = rx.try_recv().unwrap();
        assert_eq!(rec.trace_id.as_deref(), Some("aaaa1111bbbb2222"));
        assert_eq!(rec.request_id.as_deref(), Some("req-cccc3333dddd4444"));
        let _ = rx.try_recv().unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(metrics.dropped_records.load(Ordering::Relaxed), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shipper_401_triggers_long_backoff_and_drops_pending_on_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_srv = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nunauthorized")
                        .await;
                });
            }
        });

        let cfg = make_test_config(&format!("http://{addr}"));
        let client = cfg.build_http_client().unwrap();
        let (tx, rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let timing = ShipperTiming {
            flush_interval: Duration::from_millis(50),
            shutdown_timeout: Duration::from_millis(1200),
            backoff_base: Duration::from_millis(100),
            backoff_max: Duration::from_millis(500),
            auth_backoff: Duration::from_secs(300),
            stderr_report_interval: Duration::from_secs(60),
        };
        let enabled = Arc::new(AtomicBool::new(true));
        let guard = spawn_shipper_thread(
            cfg,
            client,
            rx,
            Arc::clone(&metrics),
            Arc::clone(&enabled),
            timing,
        );
        let layer = OpenObserveLayer::new(tx, "surge-desktop", "test", Arc::clone(&metrics), enabled);
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "auth-fail-1");
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(metrics.failed_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.failed_records.load(Ordering::Relaxed), 1);

        // Emit another record while in 300s backoff; shutdown should drop it immediately without hitting server again
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "dropped-in-backoff");
        });
        let start = Instant::now();
        guard.flush_and_shutdown();
        assert!(start.elapsed() < Duration::from_millis(800));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.dropped_records.load(Ordering::Relaxed), 1);

        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shipper_blackhole_endpoint_aborts_in_flight_flush_within_shutdown_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request_received = Arc::new(tokio::sync::Notify::new());
        let request_received_srv = Arc::clone(&request_received);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let notify = Arc::clone(&request_received_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    notify.notify_one();
                    // Hold connection open for 10s without responding (far exceeding 5s REQUEST_TIMEOUT).
                    tokio::time::sleep(Duration::from_secs(10)).await;
                });
            }
        });

        let cfg = make_test_config(&format!("http://{addr}"));
        let client = cfg.build_http_client().unwrap();
        let (tx, rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let timing = ShipperTiming {
            flush_interval: Duration::from_millis(40),
            shutdown_timeout: Duration::from_millis(1200),
            backoff_base: Duration::from_millis(100),
            backoff_max: Duration::from_millis(500),
            auth_backoff: Duration::from_secs(300),
            stderr_report_interval: Duration::from_secs(60),
        };
        let enabled = Arc::new(AtomicBool::new(true));
        let guard = spawn_shipper_thread(
            cfg,
            client,
            rx,
            Arc::clone(&metrics),
            Arc::clone(&enabled),
            timing,
        );
        let layer = OpenObserveLayer::new(tx.clone(), "surge-desktop", "test", Arc::clone(&metrics), enabled);
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "blackhole-in-flight-item");
        });

        // Wait until the shipper has sent the HTTP request and is blocked waiting for a response.
        tokio::time::timeout(Duration::from_secs(2), request_received.notified())
            .await
            .expect("shipper should hit blackhole server");

        // Enqueue another item while in-flight request is stalled, then trigger shutdown
        // (keeping `dispatch` / `tx` alive, matching global subscriber lifetime).
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "queued-during-blackhole");
        });

        let started = Instant::now();
        guard.flush_and_shutdown();
        let elapsed = started.elapsed();

        drop(dispatch);
        drop(tx);

        assert!(
            elapsed < Duration::from_millis(1800),
            "flush_and_shutdown took {:?}, expected < 1.8s",
            elapsed
        );
        assert_eq!(metrics.failed_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.failed_records.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.sent_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.dropped_records.load(Ordering::Relaxed), 1);

        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shipper_drains_2xx_response_body_and_reuses_keep_alive_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_connections = Arc::new(AtomicU64::new(0));
        let handled_requests = Arc::new(AtomicU64::new(0));
        let conns_srv = Arc::clone(&accepted_connections);
        let reqs_srv = Arc::clone(&handled_requests);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let reqs_srv = Arc::clone(&reqs_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                            let n = stream.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break None;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let Some(header_end) = header_end else {
                            return;
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let content_len = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() - header_end < content_len {
                            let n = stream.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        buf.drain(..header_end + content_len);
                        reqs_srv.fetch_add(1, Ordering::SeqCst);
                        let resp_body = br#"{"code":200}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            resp_body.len()
                        );
                        if stream.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        if stream.write_all(resp_body).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let cfg = make_test_config(&format!("http://{addr}"));
        let client = cfg.build_http_client().unwrap();
        let (tx, rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let metrics = Arc::new(ObservabilityMetrics::default());
        let timing = ShipperTiming {
            flush_interval: Duration::from_millis(40),
            shutdown_timeout: Duration::from_millis(1200),
            backoff_base: Duration::from_millis(100),
            backoff_max: Duration::from_millis(500),
            auth_backoff: Duration::from_secs(300),
            stderr_report_interval: Duration::from_secs(60),
        };
        let enabled = Arc::new(AtomicBool::new(true));
        let guard = spawn_shipper_thread(
            cfg,
            client,
            rx,
            Arc::clone(&metrics),
            Arc::clone(&enabled),
            timing,
        );
        let layer = OpenObserveLayer::new(tx, "surge-desktop", "test", Arc::clone(&metrics), enabled);
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "batch-1");
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "batch-2");
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        guard.flush_and_shutdown();

        assert_eq!(metrics.sent_batches.load(Ordering::Relaxed), 2);
        assert_eq!(handled_requests.load(Ordering::SeqCst), 2);
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 1);

        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn init_observability_with_config_defaults_disabled_and_hot_toggles() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received_records = Arc::new(parking_lot::Mutex::new(Vec::<OpenObserveLogRecord>::new()));
        let batch_notify = Arc::new(tokio::sync::Notify::new());
        let records_srv = Arc::clone(&received_records);
        let notify_srv = Arc::clone(&batch_notify);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let records_srv = Arc::clone(&records_srv);
                let notify_srv = Arc::clone(&notify_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                            let n = stream.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break None;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let Some(header_end) = header_end else {
                            return;
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let content_len = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() - header_end < content_len {
                            let n = stream.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        if let Ok(records) = serde_json::from_slice::<Vec<OpenObserveLogRecord>>(
                            &buf[header_end..header_end + content_len],
                        ) {
                            records_srv.lock().extend(records);
                            notify_srv.notify_waiters();
                        }
                        buf.drain(..header_end + content_len);
                        if stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });

        let cfg = make_test_config(&format!("http://{addr}"));
        let dispatch_slot = std::cell::RefCell::new(None);
        let guard = init_observability_internal("surge-test", Some(cfg), false, |parts, level| {
            if let Some(parts) = parts {
                let subscriber = tracing_subscriber::Registry::default().with(
                    parts
                        .into_layer()
                        .with_filter(OpenObserveFilter::from_level(level)),
                );
                *dispatch_slot.borrow_mut() = Some(tracing::Dispatch::new(subscriber));
            }
            Ok(())
        });
        let dispatch = dispatch_slot
            .into_inner()
            .expect("local subscriber dispatch should be constructed");
        assert!(guard.is_configured());
        assert!(!guard.is_enabled());

        // Disabled initially: events must not be queued or shipped.
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(
                target: "surge_engine::runtime",
                "hot-toggle-disabled-before"
            );
        });
        assert_eq!(guard.metrics().sent_records.load(Ordering::Relaxed), 0);

        // Hot-enable at runtime: events immediately start shipping.
        guard.set_enabled(true);
        assert!(guard.is_enabled());
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "hot-toggle-enabled");
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if received_records
                    .lock()
                    .iter()
                    .any(|r| r.message == "hot-toggle-enabled")
                {
                    break;
                }
                batch_notify.notified().await;
            }
        })
        .await
        .expect("enabled event should be shipped after set_enabled(true)");

        // Hot-disable at runtime: subsequent events stop shipping, and flush_and_shutdown still terminates cleanly.
        guard.set_enabled(false);
        assert!(!guard.is_enabled());
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(
                target: "surge_engine::runtime",
                "hot-toggle-disabled-after"
            );
        });
        guard.flush_and_shutdown();
        assert!(guard.inner.lock().is_none());

        let messages: Vec<String> = received_records
            .lock()
            .iter()
            .map(|r| r.message.clone())
            .collect();
        assert!(messages.iter().any(|m| m == "hot-toggle-enabled"));
        assert!(!messages.iter().any(|m| m == "hot-toggle-disabled-before"));
        assert!(!messages.iter().any(|m| m == "hot-toggle-disabled-after"));

        srv_task.abort();
    }

    #[test]
    fn flush_and_shutdown_stops_shipper_when_disabled() {
        let cfg = make_test_config("http://127.0.0.1:59999");
        let mut captured_dispatch: Option<tracing::Dispatch> = None;
        let guard = init_observability_internal("surge-test", Some(cfg), false, |parts, level| {
            let parts = parts.expect("parts expected when config is Some");
            let oo_filter = OpenObserveFilter::from_level(level);
            let subscriber =
                tracing_subscriber::Registry::default().with(parts.into_layer().with_filter(oo_filter));
            captured_dispatch = Some(tracing::Dispatch::new(subscriber));
            Ok(())
        });

        assert!(guard.is_configured());
        assert!(!guard.is_enabled());
        let dispatch = captured_dispatch.expect("dispatch captured");
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!(target: "surge_engine::runtime", "never-enqueued");
        });
        assert_eq!(guard.metrics().snapshot(), (0, 0, 0, 0, 0));

        guard.flush_and_shutdown();
        assert!(guard.inner.lock().is_none());
    }

    #[test]
    #[ignore = "requires local .env and reachable OpenObserve endpoint"]
    fn live_dotenv_ingest_smoke() {
        let cfg = OpenObserveConfig::from_env()
            .expect("local .env must configure OpenObserve for live smoke test");
        let guard = init_observability_with_config("surge-windows-verify", Some(cfg));
        guard.set_enabled(true);
        let span = tracing::info_span!(
            target: "surge_engine::runtime",
            "http_request",
            trace_id = "verifytrace00000001",
            request_id = "req-verify00000001"
        );
        let _entered = span.enter();
        tracing::info!(
            target: "surge_engine::runtime",
            log_type = "runtime",
            "OpenObserve Rust shipper live verification info event"
        );
        tracing::error!(
            target: "surge_engine::runtime",
            log_type = "exception",
            "OpenObserve Rust shipper live verification exception event"
        );
        drop(_entered);

        guard.flush_and_shutdown();
        let metrics = guard.metrics();
        assert!(
            metrics.sent_batches.load(Ordering::Relaxed) >= 1,
            "expected at least 1 sent batch"
        );
        assert!(
            metrics.sent_records.load(Ordering::Relaxed) >= 2,
            "expected at least 2 sent records"
        );
        assert_eq!(metrics.failed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.failed_records.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.dropped_records.load(Ordering::Relaxed), 0);
    }
}
