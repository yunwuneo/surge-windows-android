mod body;
mod rewrite;

use self::{
    body::{full, read_prefix, script_body, track_body, BodyError, Capture, MeteredIo, ProxyBody},
    rewrite::{
        apply_header_rewrites, apply_map_local, apply_url_rewrite, compile_header_rules,
        compile_rules, HeaderRule, UrlAction,
    },
};
use crate::{
    events::{
        is_sensitive_header, mask_header_value, HttpHeaderSummary, HttpInspectionInfo,
        HttpPipelineStep, HttpPipelineStepKind as StepKind, HttpPipelineStepOutcome as Outcome,
        MitmEventSink, MitmRequestEvent, RawHeaderEntry,
    },
    socks5::{Socks5Server, Socks5Target, Socks5UpstreamDialer, UpstreamDialError},
    tls::UpstreamTlsConnector,
};
use anyhow::Result;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{
    header,
    uri::{Authority, PathAndQuery},
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body::Body;
use http_body_util::BodyExt;
use hyper::{body::Incoming, client::conn::http1, upgrade::OnUpgrade};
use hyper_util::rt::TokioIo;
use regex::Regex;
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use surge_conf::{
    DiagnosticSeverity, MapLocalEntry, MitmConfig, MitmHostnameMatcher, ParseDiagnostic,
    ScriptEntry, ScriptKind, SurgeConfig, UrlRewriteEntry,
};
use tokio::{
    io::{self, AsyncRead, AsyncWrite},
    sync::watch,
    time::timeout,
};
use url::Url;

pub(crate) const MAX_BODY_SIZE: usize = 4 * 1024 * 1024;
const DEFAULT_BODY_SIZE: usize = 512 * 1024;
const DEFAULT_SCRIPT_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

pub type ScriptFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

#[derive(Clone)]
pub struct ScriptRequest {
    pub request_id: String,
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

#[derive(Clone)]
pub struct ScriptResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

#[derive(Default)]
pub struct ScriptRequestResult {
    pub method: Option<Method>,
    pub url: Option<String>,
    pub headers: Option<HeaderMap>,
    pub body: Option<Bytes>,
    pub response: Option<Response<Bytes>>,
    pub script_log_id: Option<String>,
}

#[derive(Default)]
pub struct ScriptResponseResult {
    pub status: Option<StatusCode>,
    pub headers: Option<HeaderMap>,
    pub body: Option<Bytes>,
    pub script_log_id: Option<String>,
}

pub trait ScriptExecutor: Send + Sync + 'static {
    fn execute_http_request<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
    ) -> ScriptFuture<'a, ScriptRequestResult>;

    fn execute_http_response<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
        response: ScriptResponse,
    ) -> ScriptFuture<'a, ScriptResponseResult>;
}

#[derive(Default)]
pub struct NoopScriptExecutor;

impl ScriptExecutor for NoopScriptExecutor {
    fn execute_http_request<'a>(
        &'a self,
        _: &'a ScriptEntry,
        _: ScriptRequest,
    ) -> ScriptFuture<'a, ScriptRequestResult> {
        Box::pin(async { Ok(ScriptRequestResult::default()) })
    }

    fn execute_http_response<'a>(
        &'a self,
        _: &'a ScriptEntry,
        _: ScriptRequest,
        _: ScriptResponse,
    ) -> ScriptFuture<'a, ScriptResponseResult> {
        Box::pin(async { Ok(ScriptResponseResult::default()) })
    }
}

struct CompiledRule<T> {
    pattern: Regex,
    entry: T,
}

pub struct CompiledMitmPlan {
    pub(crate) mitm: MitmConfig,
    pub(crate) matcher: MitmHostnameMatcher,
    pub diagnostics: Vec<ParseDiagnostic>,
    urls: Vec<CompiledRule<UrlRewriteEntry>>,
    headers: Vec<HeaderRule>,
    maps: Vec<CompiledRule<MapLocalEntry>>,
    request_scripts: Vec<CompiledRule<ScriptEntry>>,
    response_scripts: Vec<CompiledRule<ScriptEntry>>,
    upstream_tls: UpstreamTlsConnector,
}

impl CompiledMitmPlan {
    pub fn new(config: &SurgeConfig) -> Result<Self> {
        let mut diagnostics = Vec::new();
        let urls = compile_rules(
            &config.url_rewrites,
            "URL Rewrite",
            |rule| (&rule.pattern, rule.line_number),
            &mut diagnostics,
        );
        let headers = compile_header_rules(&config.header_rewrites, &mut diagnostics);
        let maps = compile_rules(
            &config.map_locals,
            "Map Local",
            |rule| (&rule.pattern, rule.line_number),
            &mut diagnostics,
        );
        let mut request_scripts = Vec::new();
        let mut response_scripts = Vec::new();
        for script in config.scripts.iter().filter(|script| script.enabled) {
            let list = match script.effective_kind() {
                ScriptKind::HttpRequest => &mut request_scripts,
                ScriptKind::HttpResponse => &mut response_scripts,
                _ => continue,
            };
            match script
                .pattern
                .as_deref()
                .filter(|pattern| !pattern.is_empty())
                .and_then(|pattern| Regex::new(pattern).ok())
            {
                Some(pattern) => list.push(CompiledRule {
                    pattern,
                    entry: script.clone(),
                }),
                None => diagnostics.push(ParseDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    line_number: script.line_number,
                    section: "Script".to_string(),
                    message: "无效或缺失的 HTTP 脚本正则表达式".to_string(),
                }),
            }
        }
        let mitm = MitmConfig {
            ca_p12: None,
            ca_passphrase: None,
            ..config.mitm.clone()
        };
        let matcher = MitmHostnameMatcher::new(&mitm.hostnames, mitm.tcp_connection);
        let upstream_tls = UpstreamTlsConnector::new(mitm.skip_server_cert_verify)?;
        Ok(Self {
            mitm,
            matcher,
            diagnostics,
            urls,
            headers,
            maps,
            request_scripts,
            response_scripts,
            upstream_tls,
        })
    }

    pub fn mitm(&self) -> &MitmConfig {
        &self.mitm
    }

    pub fn matcher(&self) -> &MitmHostnameMatcher {
        &self.matcher
    }

    pub fn has_http_handlers(&self) -> bool {
        !(self.urls.is_empty()
            && self.headers.is_empty()
            && self.maps.is_empty()
            && self.request_scripts.is_empty()
            && self.response_scripts.is_empty())
    }
}

pub(crate) struct ConnectionContext {
    pub target: Socks5Target,
    pub effective_host: String,
    pub encrypted: bool,
    pub started_at: DateTime<Utc>,
    pub server: Arc<Socks5Server>,
    pub dialer: Socks5UpstreamDialer,
    pub scripts: Arc<dyn ScriptExecutor>,
    pub events: Arc<dyn MitmEventSink>,
    pub capture_enabled: Arc<AtomicBool>,
    pub stop: watch::Receiver<()>,
}

type HeaderChanges = HashMap<HeaderName, StepKind>;

struct Exchange {
    event: MitmRequestEvent,
    started: Instant,
    request_changes: HeaderChanges,
    response_changes: HeaderChanges,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    request_capture: Option<Capture>,
    response_capture: Option<Capture>,
    upstream_sse: bool,
    sink: Arc<dyn MitmEventSink>,
}

impl Exchange {
    fn new(request: &Request<Incoming>, connection: &ConnectionContext) -> Self {
        let protocol_version = match request.version() {
            Version::HTTP_09 => "HTTP/0.9",
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_2 => "HTTP/2",
            _ => "HTTP/1.1",
        };
        let headers = request.headers();
        let capture_enabled = connection.capture_enabled.load(Ordering::Relaxed);
        Self {
            event: MitmRequestEvent {
                request_id: format!("mitm-{}", NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)),
                orig_host: connection.target.host.clone(),
                orig_port: connection.target.port,
                request_started_at: Utc::now(),
                conn_started_at: connection.started_at,
                upstream_local_port: None,
                policy_rejected: false,
                upload_bytes: 0,
                download_bytes: 0,
                duration_ms: 0,
                http: HttpInspectionInfo {
                    mitm_decrypted: connection.encrypted,
                    protocol_version: protocol_version.to_string(),
                    method: request.method().to_string(),
                    request_content_type: header_text(headers, header::CONTENT_TYPE),
                    request_content_encoding: content_encoding(headers),
                    request_body_size: body_size_hint(headers, request.body()),
                    ..HttpInspectionInfo::default()
                },
                raw_request_headers: Vec::new(),
                raw_response_headers: Vec::new(),
                captured_request_body: None,
                captured_response_body: None,
            },
            started: Instant::now(),
            request_changes: HashMap::new(),
            response_changes: HashMap::new(),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            request_capture: (capture_enabled && !is_sse(headers)).then(Capture::default),
            response_capture: capture_enabled.then(Capture::default),
            upstream_sse: false,
            sink: Arc::clone(&connection.events),
        }
    }

    fn step(&mut self, mut step: HttpPipelineStep) {
        // Script-supplied content is kept out of the default telemetry snapshot.
        step.script_log_id = step.script_log_id.filter(|id| {
            id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        });
        let http = &mut self.event.http;
        match step.kind {
            StepKind::MapLocal => http.has_map_local = true,
            StepKind::HeaderRewrite | StepKind::UrlRewrite => http.has_rewrite = true,
            StepKind::Script => {
                http.has_script = true;
                http.script_failed |= matches!(step.outcome, Outcome::Timeout | Outcome::Error);
            }
        }
        http.pipeline.push(step);
    }

    fn request_headers(&mut self, headers: &HeaderMap) {
        (
            self.event.http.request_headers,
            self.event.raw_request_headers,
        ) = summarize(headers, &self.request_changes);
    }

    fn response_headers(&mut self, response: &Response<ProxyBody>) {
        let status = response.status();
        self.event.http.status_code = Some(status.as_u16());
        self.event.http.status_text = status.canonical_reason().map(str::to_string);
        let headers = response.headers();
        self.event.http.content_type = header_text(headers, header::CONTENT_TYPE);
        self.event.http.response_content_encoding = content_encoding(headers);
        self.event.http.response_body_size =
            if self.event.http.method == Method::HEAD.as_str() || status_disallows_body(status) {
                Some(0)
            } else {
                body_size_hint(headers, response.body())
            };
        if self.upstream_sse || is_sse(headers) {
            self.response_capture = None;
        }
        (
            self.event.http.response_headers,
            self.event.raw_response_headers,
        ) = summarize(response.headers(), &self.response_changes);
    }

    fn complete(mut self) {
        let upload = self.upload.load(Ordering::Relaxed);
        let download = self.download.load(Ordering::Relaxed);
        let http = &mut self.event.http;
        http.request_body_size = Some(http.request_body_size.unwrap_or(0).max(upload));
        http.response_body_size = Some(http.response_body_size.unwrap_or(0).max(download));
        if let Some(capture) = &self.request_capture {
            self.event.captured_request_body = capture.lock().take(
                http.request_body_size.unwrap_or_default(),
                &http.request_content_type,
                &http.request_content_encoding,
            );
            http.has_captured_request_body = self.event.captured_request_body.is_some();
        }
        if let Some(capture) = &self.response_capture {
            self.event.captured_response_body = capture.lock().take(
                http.response_body_size.unwrap_or_default(),
                &http.content_type,
                &http.response_content_encoding,
            );
            http.has_captured_response_body = self.event.captured_response_body.is_some();
        }
        self.publish();
    }

    fn publish(mut self) {
        self.event.upload_bytes = self.upload.load(Ordering::Relaxed);
        self.event.download_bytes = self.download.load(Ordering::Relaxed);
        self.event.duration_ms = elapsed_ms(self.started);
        self.sink.on_request_event(self.event);
    }
}

fn header_text(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers.get(name)?.to_str().ok().map(str::to_owned)
}

fn content_encoding(headers: &HeaderMap) -> Option<String> {
    let values: Vec<_> = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

fn body_size_hint(headers: &HeaderMap, body: &impl Body) -> Option<u64> {
    body.size_hint().exact().or_else(|| {
        headers
            .get(header::CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .parse()
            .ok()
    })
}

fn summarize(
    headers: &HeaderMap,
    changes: &HeaderChanges,
) -> (Vec<HttpHeaderSummary>, Vec<RawHeaderEntry>) {
    let mut summaries = Vec::with_capacity(headers.len());
    let mut raw = Vec::with_capacity(headers.len());
    for (index, (name, value)) in headers.iter().enumerate() {
        let name_str = name.as_str();
        let value_str = String::from_utf8_lossy(value.as_bytes());
        let secret = value.is_sensitive() || is_sensitive_header(name_str);
        let masked = if is_sensitive_header(name_str) {
            mask_header_value(name_str, &value_str)
        } else if value.is_sensitive() {
            "••••••••".to_string()
        } else if matches!(name_str, "location" | "referer" | "content-location") {
            sanitize_reference(&value_str)
        } else {
            value_str.to_string()
        };
        summaries.push(HttpHeaderSummary {
            index,
            name: name_str.to_string(),
            value: masked,
            sensitive: secret,
            value_length: value.as_bytes().len(),
            modified_by: changes.get(name).copied(),
        });
        raw.push(RawHeaderEntry {
            name: name_str.to_string(),
            value: value_str.into_owned(),
        });
    }
    (summaries, raw)
}

fn sanitize_reference(value: &str) -> String {
    if let Ok(url) = Url::parse(value) {
        return sanitize_url(&url);
    }
    if value.starts_with("//") {
        return Url::parse(&format!("http:{value}"))
            .map(|url| sanitize_url(&url).trim_start_matches("http:").to_string())
            .unwrap_or_default();
    }
    value
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_string()
}

pub(crate) fn sanitize_url(url: &Url) -> String {
    let mut sanitized = url.clone();
    let _ = sanitized.set_password(None);
    let _ = sanitized.set_username("");
    sanitized.set_query(None);
    sanitized.set_fragment(None);
    sanitized.into()
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

pub(crate) async fn serve_request(
    request: Request<Incoming>,
    context: Arc<ConnectionContext>,
    plan: Arc<CompiledMitmPlan>,
) -> Response<ProxyBody> {
    let mut exchange = Exchange::new(&request, &context);
    exchange.request_headers(request.headers());
    let downstream_version = request.version();
    let (mut response, upgraded) =
        match process_request(request, &context, &plan, &mut exchange).await {
            Ok(result) => result,
            Err(status) => (response(status, Bytes::new()), None),
        };
    if downstream_version == Version::HTTP_2 {
        strip_hop_headers(response.headers_mut(), false);
    }
    exchange.response_headers(&response);
    if let Some((client, origin)) = upgraded {
        let mut stop = context.stop.clone();
        tokio::spawn(async move {
            let tunnel = async {
                if let Ok((client, origin)) = tokio::try_join!(client, origin) {
                    let mut client = MeteredIo(TokioIo::new(client), &exchange.upload);
                    let mut origin = MeteredIo(TokioIo::new(origin), &exchange.download);
                    let _ = io::copy_bidirectional(&mut client, &mut origin).await;
                }
            };
            tokio::select! {
                _ = stop.changed() => {},
                _ = tunnel => {},
            }
            // Upgrade traffic contributes to connection counters, separate from HTTP body sizes.
            exchange.publish();
        });
        return response;
    }
    let bytes = Arc::clone(&exchange.download);
    let capture = exchange.response_capture.clone();
    response.map(|body| track_body(body, bytes, capture, Some(Box::new(|| exchange.complete()))))
}

type PipelineResult = Result<(Response<ProxyBody>, Option<(OnUpgrade, OnUpgrade)>), StatusCode>;

async fn process_request(
    mut request: Request<Incoming>,
    context: &ConnectionContext,
    plan: &CompiledMitmPlan,
    exchange: &mut Exchange,
) -> PipelineResult {
    let mut url = request_url(&request, context).ok_or(StatusCode::BAD_REQUEST)?;
    let initial_url = url.clone();
    exchange.event.http.sanitized_url = sanitize_url(&url);
    exchange.event.http.sanitized_path = url.path().to_string();
    let run_pipeline = plan.mitm.enable
        && url.host_str().is_some_and(|host| {
            let port = context.target.port;
            if context.encrypted {
                plan.matcher.matches(&context.effective_host, port)
                    && plan.matcher.matches(host, port)
            } else {
                // The HTTP authority supplies the hostname even when SOCKS received an IP.
                plan.matcher.allows_plaintext(host, port)
            }
        });
    let client_upgrade = (request.version() == Version::HTTP_11 && is_websocket(request.headers()))
        .then(|| hyper::upgrade::on(&mut request));
    let (parts, body) = request.into_parts();
    let body = body
        .map_err(|err| Box::new(err) as BodyError)
        .boxed_unsync();
    let mut request = Request::from_parts(
        parts,
        track_body(
            body,
            Arc::clone(&exchange.upload),
            exchange.request_capture.clone(),
            None,
        ),
    );
    let mut remote_script_origin_changed = false;
    if run_pipeline {
        if let Some(mapped) = apply_map_local(plan, &url, exchange) {
            return Ok((mapped, None));
        }
        let wire_encodings = encodings(request.headers());
        apply_header_rewrites(plan, &url, request.headers_mut(), false, exchange);
        match apply_url_rewrite(plan, &url, &context.server, exchange) {
            Some(UrlAction::Respond(response)) => {
                exchange.request_headers(request.headers());
                return Ok((response, None));
            }
            Some(UrlAction::Rewrite(updated, uri, authority)) => {
                *request.uri_mut() = uri;
                request.headers_mut().insert(header::HOST, authority);
                exchange
                    .request_changes
                    .insert(header::HOST, StepKind::UrlRewrite);
                url = updated;
            }
            None => {}
        }
        let terminal;
        (request, url, terminal, remote_script_origin_changed) = run_request_scripts(
            request,
            url,
            plan,
            &*context.scripts,
            &context.server,
            exchange,
            wire_encodings,
        )
        .await?;
        exchange.event.http.rewritten_url = (url != initial_url).then(|| sanitize_url(&url));
        if let Some(mut response) = terminal {
            exchange.request_headers(request.headers());
            normalize_response_framing(&mut response, false, None);
            return Ok((response, None));
        }
        if plan.response_scripts.iter().any(|rule| {
            rule.entry.requires_body
                && !rule.entry.binary_body_mode
                && rule.pattern.is_match(url.as_str())
        }) {
            remove_zstd(request.headers_mut());
        }
    }
    let (_, authority) = url_route(&url).ok_or(StatusCode::BAD_REQUEST)?;
    if request.uri().authority().is_some() || request.uri().path_and_query().is_none() {
        let path = request
            .uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"));
        *request.uri_mut() = Uri::from(path);
    }
    request
        .headers_mut()
        .entry(header::HOST)
        .or_insert(authority);
    exchange.request_headers(request.headers());
    let websocket = client_upgrade.is_some() && is_websocket(request.headers());
    strip_hop_headers(request.headers_mut(), websocket);
    request.headers_mut().remove(header::PROXY_AUTHORIZATION);
    *request.version_mut() = Version::HTTP_11;
    let origin_changed = initial_url.origin() != url.origin();
    let require_public_ip = origin_changed && remote_script_origin_changed;
    let request_metadata = ScriptRequest {
        request_id: exchange.event.request_id.clone(),
        method: request.method().clone(),
        url: url.clone(),
        headers: request.headers().clone(),
        body: None,
    };
    let mut response = dial_and_forward(
        request,
        &url,
        origin_changed,
        require_public_ip,
        context,
        plan,
        exchange,
    )
    .await?;
    exchange.event.http.timing_ttfb_ms = Some(elapsed_ms(exchange.started));
    let upgraded = if websocket
        && response.status() == StatusCode::SWITCHING_PROTOCOLS
        && is_websocket(response.headers())
    {
        client_upgrade.map(|client| (client, hyper::upgrade::on(&mut response)))
    } else {
        None
    };
    let sse = is_sse(response.headers());
    exchange.upstream_sse = sse;
    let (parts, body) = response.into_parts();
    let body = body
        .map_err(|err| Box::new(err) as BodyError)
        .boxed_unsync();
    let mut response = Response::from_parts(parts, body);
    strip_hop_headers(response.headers_mut(), upgraded.is_some());
    if run_pipeline {
        let wire_encodings = encodings(response.headers());
        let head_length = head_content_length(&request_metadata.method, response.headers());
        apply_header_rewrites(plan, &url, response.headers_mut(), true, exchange);
        if !exchange.response_changes.is_empty() {
            normalize_response_framing(&mut response, upgraded.is_some(), head_length);
        }
        if upgraded.is_none() {
            response = run_response_scripts(
                response,
                request_metadata,
                plan,
                &*context.scripts,
                exchange,
                sse,
                wire_encodings,
            )
            .await?;
        }
    }
    Ok((response, upgraded))
}

fn request_url(request: &Request<Incoming>, context: &ConnectionContext) -> Option<Url> {
    let scheme = if context.encrypted { "https" } else { "http" };
    let fallback =
        if context.effective_host.contains(':') && !context.effective_host.starts_with('[') {
            format!("[{}]:{}", context.effective_host, context.target.port)
        } else {
            format!("{}:{}", context.effective_host, context.target.port)
        };
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return None;
    }
    let host = match host {
        Some(host) => Some(host.to_str().ok()?.parse::<Authority>().ok()?),
        None => None,
    };
    let uri_authority = request.uri().authority();
    let default_port = if context.encrypted { 443 } else { 80 };
    let normalized_port = |authority: &Authority| {
        if authority.as_str().contains('@') {
            return None;
        }
        authority
            .port_u16()
            .or_else(|| (authority.as_str() == authority.host()).then_some(default_port))
    };
    if let (Some(uri), Some(host)) = (uri_authority, &host) {
        if !uri.host().eq_ignore_ascii_case(host.host())
            || normalized_port(uri)? != normalized_port(host)?
        {
            return None;
        }
    }
    let authority = if context.encrypted {
        uri_authority.cloned().or(host)
    } else {
        host.or_else(|| uri_authority.cloned())
    }
    .or_else(|| fallback.parse().ok())?;
    if authority.as_str().contains('@') {
        return None;
    }
    let path = request
        .uri()
        .path_and_query()
        .map(PathAndQuery::as_str)
        .filter(|path| path.starts_with('/'))
        .unwrap_or("/");
    Url::parse(&format!("{scheme}://{authority}{path}")).ok()
}

fn rewrite_url(base: &Url, value: &str) -> Option<(Url, Uri, HeaderValue)> {
    let mut url = base.join(value).ok()?;
    url.set_fragment(None);
    let (uri, authority) = url_route(&url)?;
    Some((url, uri, authority))
}

fn is_remote_script(script: &ScriptEntry) -> bool {
    Url::parse(&script.script_path).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

fn script_rewrite_permitted(script: &ScriptEntry, from: &Url, to: &Url) -> bool {
    if !is_remote_script(script) || from.origin() == to.origin() {
        return true;
    }
    match to.host() {
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host.contains('.') && !host.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => crate::script::is_public_http_ip(ip.into()),
        Some(url::Host::Ipv6(ip)) => crate::script::is_public_http_ip(ip.into()),
        None => false,
    }
}

fn url_route(url: &Url) -> Option<(Uri, HeaderValue)> {
    if !matches!(url.scheme(), "http" | "https")
        || url.username() != ""
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return None;
    }
    let authority = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str()?),
        None => url.host_str()?.to_string(),
    };
    let mut path = url.path().to_string();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    Some((path.parse().ok()?, HeaderValue::from_str(&authority).ok()?))
}

async fn dial_and_forward(
    request: Request<ProxyBody>,
    url: &Url,
    origin_changed: bool,
    require_public_ip: bool,
    context: &ConnectionContext,
    plan: &CompiledMitmPlan,
    exchange: &mut Exchange,
) -> Result<Response<Incoming>, StatusCode> {
    let (host, port) = if origin_changed {
        (
            url.host_str().ok_or(StatusCode::BAD_REQUEST)?,
            url.port_or_known_default().ok_or(StatusCode::BAD_REQUEST)?,
        )
    } else {
        (context.target.host.as_str(), context.target.port)
    };
    if context
        .server
        .is_blocked_target(host, port, origin_changed, require_public_ip)
        .await
    {
        exchange.event.policy_rejected = true;
        return Err(StatusCode::FORBIDDEN);
    }
    let (stream, local_address) = match context.dialer.connect(host, port).await {
        Ok(connection) => connection,
        Err(UpstreamDialError::PolicyRejected) => {
            exchange.event.policy_rejected = true;
            return Err(StatusCode::FORBIDDEN);
        }
        Err(_) => return Err(StatusCode::BAD_GATEWAY),
    };
    exchange.event.upstream_local_port = Some(local_address.port());
    let stop = context.stop.clone();
    let response = if url.scheme() == "https" {
        let tls_host = if origin_changed {
            host
        } else {
            &context.effective_host
        };
        let tls = plan
            .upstream_tls
            .connect(stream, tls_host)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        forward(tls, request, stop).await
    } else {
        forward(stream, request, stop).await
    };
    response.map_err(|_| StatusCode::BAD_GATEWAY)
}

async fn forward(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<ProxyBody>,
    mut stop: watch::Receiver<()>,
) -> Result<Response<Incoming>> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        tokio::select! {
            _ = stop.changed() => {},
            _ = connection.with_upgrades() => {},
        }
    });
    Ok(sender.send_request(request).await?)
}

fn is_websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && connection_tokens(headers).any(|token| token.eq_ignore_ascii_case("upgrade"))
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(',').map(str::trim))
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap, upgrade: bool) {
    let named: Vec<_> = connection_tokens(headers)
        .filter_map(|token| HeaderName::try_from(token).ok())
        .collect();
    for name in named {
        if !upgrade || name != header::UPGRADE {
            headers.remove(name);
        }
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::TRANSFER_ENCODING,
        header::TE,
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(header::UPGRADE);
    }
}

fn head_content_length(method: &Method, headers: &HeaderMap) -> Option<HeaderValue> {
    (method == Method::HEAD)
        .then(|| headers.get(header::CONTENT_LENGTH).cloned())
        .flatten()
}

fn status_disallows_body(status: StatusCode) -> bool {
    status.is_informational() || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

fn normalize_response_framing(
    response: &mut Response<ProxyBody>,
    upgrade: bool,
    head_length: Option<HeaderValue>,
) {
    strip_hop_headers(response.headers_mut(), upgrade);
    for name in [
        header::TRAILER,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
    ] {
        response.headers_mut().remove(name);
    }
    response.headers_mut().remove(header::CONTENT_LENGTH);
    if status_disallows_body(response.status()) {
        *response.body_mut() = full(Bytes::new());
    } else if let Some(length) =
        head_length.or_else(|| response.body().size_hint().exact().map(HeaderValue::from))
    {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length);
    }
}

fn remove_zstd(headers: &mut HeaderMap) {
    let mut accepted = Vec::new();
    let mut wildcard = false;
    for value in headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for token in value
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            let encoding = token.split(';').next().unwrap_or_default().trim();
            if !encoding.eq_ignore_ascii_case("zstd") {
                wildcard |= encoding == "*";
                accepted.push(token);
            }
        }
    }
    if wildcard {
        accepted.push("zstd;q=0");
    }
    if accepted.is_empty() {
        accepted.push("identity");
    }
    if let Ok(value) = HeaderValue::from_str(&accepted.join(", ")) {
        headers.insert(header::ACCEPT_ENCODING, value);
    }
}

fn response(status: StatusCode, bytes: impl Into<Bytes>) -> Response<ProxyBody> {
    let mut response = Response::new(full(bytes));
    *response.status_mut() = status;
    response
}

fn is_sse(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/event-stream"))
}

fn encodings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| {
            value
                .to_str()
                .unwrap_or("invalid")
                .split(',')
                .map(|encoding| encoding.trim().to_ascii_lowercase())
        })
        .collect()
}

fn script_limit(script: &ScriptEntry) -> usize {
    script
        .max_size
        .unwrap_or(DEFAULT_BODY_SIZE)
        .min(MAX_BODY_SIZE)
}

fn script_timeout(script: &ScriptEntry) -> Duration {
    Duration::from_secs(script.timeout_secs.unwrap_or(DEFAULT_SCRIPT_TIMEOUT.as_secs()).clamp(1, 30))
        // Give executors with an internal deadline time to publish their failure record.
        + Duration::from_millis(250)
}

fn script_failure(error: &anyhow::Error) -> (Outcome, &'static str, Option<String>) {
    if error.is::<crate::script::QuickJsDisabled>() {
        return (Outcome::Error, "QuickJS feature is disabled", None);
    }
    let failure = error.downcast_ref::<crate::script::ScriptRunFailure>();
    let id = failure.map(|failure| failure.log_id.clone());
    if failure.is_some_and(|failure| failure.timed_out) {
        (Outcome::Timeout, "Script timed out", id)
    } else {
        (Outcome::Error, "Script execution failed", id)
    }
}

fn script_step(
    exchange: &mut Exchange,
    script: &ScriptEntry,
    phase: &str,
    started: Instant,
    outcome: Outcome,
    summary: &str,
    log_id: Option<String>,
) {
    exchange.step(HttpPipelineStep {
        kind: StepKind::Script,
        phase: phase.to_string(),
        name: script.name.clone(),
        line_number: script.line_number,
        source: script.source.clone(),
        outcome,
        duration_ms: elapsed_ms(started),
        summary: summary.to_string(),
        script_log_id: log_id,
    });
}

fn replace_body(headers: &mut HeaderMap, length: usize, changes: &mut HeaderChanges) {
    for name in [
        header::CONTENT_ENCODING,
        header::TRANSFER_ENCODING,
        header::TRAILER,
    ] {
        headers.remove(name);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    changes.insert(header::CONTENT_LENGTH, StepKind::Script);
}

fn replace_script_headers(
    headers: &mut HeaderMap,
    replacement: HeaderMap,
    changes: &mut HeaderChanges,
) {
    for name in replacement.keys() {
        if !headers
            .get_all(name)
            .iter()
            .eq(replacement.get_all(name).iter())
        {
            changes.insert(name.clone(), StepKind::Script);
        }
    }
    *headers = replacement;
}

async fn view_body(
    script: &ScriptEntry,
    view: Option<&Bytes>,
    wire_encodings: &[String],
) -> Result<Option<Bytes>, (Outcome, &'static str)> {
    if !script.requires_body {
        return Ok(None);
    }
    let view = view.ok_or((
        Outcome::MatchedNoop,
        "Body unavailable or exceeds the size limit",
    ))?;
    match script_body(
        view,
        wire_encodings,
        script_limit(script),
        script.binary_body_mode,
    )
    .await
    {
        Ok(body) => Ok(Some(body)),
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => {
            Err((Outcome::MatchedNoop, "Body exceeds the size limit"))
        }
        Err(_) => Err((Outcome::Error, "Body decoding failed")),
    }
}

async fn run_request_scripts(
    request: Request<ProxyBody>,
    mut url: Url,
    plan: &CompiledMitmPlan,
    executor: &dyn ScriptExecutor,
    server: &Socks5Server,
    exchange: &mut Exchange,
    mut wire_encodings: Vec<String>,
) -> Result<(Request<ProxyBody>, Url, Option<Response<ProxyBody>>, bool), StatusCode> {
    let (mut parts, mut body) = request.into_parts();
    let mut view = None;
    let mut read_body = false;
    let mut remote_script_origin_changed = false;
    for (index, rule) in plan.request_scripts.iter().enumerate() {
        if !rule.pattern.is_match(url.as_str()) {
            continue;
        }
        let script = &rule.entry;
        let started = Instant::now();
        if script.requires_body && !read_body {
            // Later scripts may match a rewritten URL, so keep enough data for their limits.
            let limit = plan.request_scripts[index..]
                .iter()
                .filter(|rule| rule.entry.requires_body)
                .map(|rule| script_limit(&rule.entry))
                .max()
                .unwrap_or(0);
            (body, view) = read_prefix(body, limit)
                .await
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            read_body = true;
        }
        let input = match view_body(script, view.as_ref(), &wire_encodings).await {
            Ok(input) => input,
            Err((outcome, summary)) => {
                script_step(exchange, script, "request", started, outcome, summary, None);
                continue;
            }
        };
        let input = ScriptRequest {
            request_id: exchange.event.request_id.clone(),
            method: parts.method.clone(),
            url: url.clone(),
            headers: parts.headers.clone(),
            body: input,
        };
        let result = timeout(
            script_timeout(script),
            executor.execute_http_request(script, input),
        )
        .await;
        let ScriptRequestResult {
            method,
            url: updated_url,
            headers,
            body: replacement,
            response: terminal,
            script_log_id,
        } = match result {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                let (outcome, summary, log_id) = script_failure(&error);
                script_step(
                    exchange, script, "request", started, outcome, summary, log_id,
                );
                continue;
            }
            Err(_) => {
                script_step(
                    exchange,
                    script,
                    "request",
                    started,
                    Outcome::Timeout,
                    "Script timed out",
                    None,
                );
                continue;
            }
        };
        let route = if let Some(updated) = updated_url {
            let Some(route) = rewrite_url(&url, &updated).filter(|(target, ..)| {
                if !script_rewrite_permitted(script, &url, target) {
                    return false;
                }
                if target.origin() != url.origin() {
                    let port = target.port_or_known_default().unwrap_or(80);
                    let host = target.host_str().unwrap_or("");
                    if server.is_blocked_port(port) || server.is_blocked_host_literal(host) {
                        return false;
                    }
                }
                true
            }) else {
                script_step(
                    exchange,
                    script,
                    "request",
                    started,
                    Outcome::Error,
                    "Invalid or blocked script URL",
                    script_log_id,
                );
                continue;
            };
            Some(route)
        } else {
            None
        };
        let changed = method.is_some()
            || route.is_some()
            || headers.is_some()
            || replacement.is_some()
            || terminal.is_some();
        if let Some(method) = method {
            parts.method = method;
        }
        if let Some(headers) = headers {
            replace_script_headers(&mut parts.headers, headers, &mut exchange.request_changes);
        }
        if let Some((updated, uri, host)) = route {
            if is_remote_script(script) && updated.origin() != url.origin() {
                remote_script_origin_changed = true;
            }
            url = updated;
            parts.uri = uri;
            parts.headers.insert(header::HOST, host);
            exchange
                .request_changes
                .insert(header::HOST, StepKind::Script);
        }
        if let Some(bytes) = replacement {
            replace_body(
                &mut parts.headers,
                bytes.len(),
                &mut exchange.request_changes,
            );
            wire_encodings.clear();
            body = full(bytes.clone());
            view = Some(bytes);
            read_body = true;
        }
        let outcome = if changed {
            Outcome::Applied
        } else {
            Outcome::MatchedNoop
        };
        script_step(
            exchange,
            script,
            "request",
            started,
            outcome,
            "Request script finished",
            script_log_id,
        );
        if let Some(response) = terminal {
            return Ok((
                Request::from_parts(parts, body),
                url,
                Some(response.map(full)),
                remote_script_origin_changed,
            ));
        }
    }
    Ok((
        Request::from_parts(parts, body),
        url,
        None,
        remote_script_origin_changed,
    ))
}

async fn run_response_scripts(
    response: Response<ProxyBody>,
    request: ScriptRequest,
    plan: &CompiledMitmPlan,
    executor: &dyn ScriptExecutor,
    exchange: &mut Exchange,
    was_sse: bool,
    mut wire_encodings: Vec<String>,
) -> Result<Response<ProxyBody>, StatusCode> {
    let (mut parts, mut body) = response.into_parts();
    let matching: Vec<_> = plan
        .response_scripts
        .iter()
        .filter(|rule| rule.pattern.is_match(request.url.as_str()))
        .map(|rule| &rule.entry)
        .collect();
    let event_stream = was_sse || is_sse(&parts.headers);
    let streaming = event_stream
        || matches!(
            parts.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
        || request.method == Method::HEAD;
    let limit = matching
        .iter()
        .filter(|script| script.requires_body)
        .map(|script| script_limit(script))
        .max();
    let mut view = None;
    if let Some(limit) = limit.filter(|_| !streaming) {
        (body, view) = read_prefix(body, limit)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
    }
    let mut modified = false;
    let mut head_length = head_content_length(&request.method, &parts.headers);
    for script in matching {
        let started = Instant::now();
        if event_stream {
            script_step(
                exchange,
                script,
                "response",
                started,
                Outcome::MatchedNoop,
                "Event stream passes through",
                None,
            );
            continue;
        }
        let input = match view_body(
            script,
            if streaming { None } else { view.as_ref() },
            &wire_encodings,
        )
        .await
        {
            Ok(input) => input,
            Err((outcome, summary)) => {
                script_step(
                    exchange, script, "response", started, outcome, summary, None,
                );
                continue;
            }
        };
        let input = ScriptResponse {
            status: parts.status,
            headers: parts.headers.clone(),
            body: input,
        };
        match timeout(
            script_timeout(script),
            executor.execute_http_response(script, request.clone(), input),
        )
        .await
        {
            Ok(Ok(result)) => {
                let changed =
                    result.status.is_some() || result.headers.is_some() || result.body.is_some();
                modified |= changed;
                if let Some(status) = result.status {
                    parts.status = status;
                }
                if let Some(headers) = result.headers {
                    replace_script_headers(
                        &mut parts.headers,
                        headers,
                        &mut exchange.response_changes,
                    );
                }
                if let Some(bytes) = result.body {
                    replace_body(
                        &mut parts.headers,
                        bytes.len(),
                        &mut exchange.response_changes,
                    );
                    wire_encodings.clear();
                    body = full(bytes.clone());
                    view = Some(bytes);
                    head_length = None;
                }
                if changed && status_disallows_body(parts.status) {
                    parts.headers.remove(header::CONTENT_LENGTH);
                    body = full(Bytes::new());
                    view = None;
                    head_length = None;
                }
                let outcome = if changed {
                    Outcome::Applied
                } else {
                    Outcome::MatchedNoop
                };
                script_step(
                    exchange,
                    script,
                    "response",
                    started,
                    outcome,
                    "Response script finished",
                    result.script_log_id,
                );
            }
            Ok(Err(error)) => {
                let (outcome, summary, log_id) = script_failure(&error);
                script_step(
                    exchange, script, "response", started, outcome, summary, log_id,
                );
            }
            Err(_) => script_step(
                exchange,
                script,
                "response",
                started,
                Outcome::Timeout,
                "Script timed out",
                None,
            ),
        }
    }
    let mut response = Response::from_parts(parts, body);
    if modified {
        normalize_response_framing(&mut response, false, head_length);
    }
    Ok(response)
}

#[cfg(test)]
mod script_rewrite_tests {
    use super::*;

    #[test]
    fn remote_scripts_block_cross_origin_private_literals_and_keep_local_script_compatibility() {
        let source = Url::parse("https://example.test/").unwrap();
        let remote = ScriptEntry {
            script_path: "https://script.test/request.js".into(),
            ..Default::default()
        };
        for url in [
            "http://LOCALHOST./",
            "http://child.localhost/",
            "http://127.1/",
            "http://[::ffff:10.0.0.1]/",
            "http://169.254.0.2/",
            "http://[::]/",
            "https://192.168.1.10/",
        ] {
            let destination = Url::parse(url).unwrap();
            assert!(
                !script_rewrite_permitted(&remote, &source, &destination),
                "{url}"
            );
            assert!(script_rewrite_permitted(
                &ScriptEntry::default(),
                &source,
                &destination
            ));
        }
        assert!(script_rewrite_permitted(
            &remote,
            &source,
            &Url::parse("https://8.8.8.8/").unwrap()
        ));
    }
}
