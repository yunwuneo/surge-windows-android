use super::{
    http_client::{self, HttpCall, HttpReply, MAX_HTTP_BODY},
    QuickJsLimits, ScriptNotificationSink, ScriptRunFailure,
};
use crate::{
    events::is_sensitive_header,
    pipeline::sanitize_url,
    store::{
        PersistentStore, ScriptHookKind, ScriptLogEntry, ScriptLogStore, ScriptNotificationRecord,
        ScriptRunOutcome, MAX_LOG_TEXT,
    },
    tls::UpstreamTlsConnector,
    ScriptExecutor, ScriptFuture, ScriptRequest, ScriptRequestResult, ScriptResponse,
    ScriptResponseResult, Socks5UpstreamDialer,
};
use anyhow::Result;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use parking_lot::{Mutex, RwLock};
use rquickjs::{
    prelude::{Coerced, Opt, Rest},
    AsyncContext, AsyncRuntime, Ctx, Function, Object, TypedArray, Value,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use surge_conf::ScriptEntry;
use tokio::sync::Semaphore;

static NEXT_LOG_ID: AtomicU64 = AtomicU64::new(1);
const MAX_SCRIPT_HEADERS: usize = 64 * 1024;

pub struct QuickJsExecutor {
    sources: Arc<RwLock<BTreeMap<String, String>>>,
    persistent: Arc<PersistentStore>,
    logs: Arc<ScriptLogStore>,
    notifications: Option<Arc<dyn ScriptNotificationSink>>,
    dialer: Socks5UpstreamDialer,
    tls: UpstreamTlsConnector,
    blocked_ips: RwLock<Vec<IpAddr>>,
    blocked_ports: RwLock<Vec<u16>>,
    default_timeout_secs: u64,
    max_timeout_secs: u64,
    memory_limit_bytes: usize,
    max_stack_bytes: usize,
    max_http_calls: usize,
    slots: Arc<Semaphore>,
}

impl QuickJsExecutor {
    pub fn new(
        sources: BTreeMap<String, String>,
        persistent: Arc<PersistentStore>,
        logs: Arc<ScriptLogStore>,
        notifications: Option<Arc<dyn ScriptNotificationSink>>,
        dialer: Socks5UpstreamDialer,
        blocked_ports: Vec<u16>,
    ) -> Result<Self> {
        Self::new_with_limits(
            sources,
            persistent,
            logs,
            notifications,
            dialer,
            QuickJsLimits {
                blocked_ports,
                ..QuickJsLimits::default()
            },
        )
    }

    pub fn new_with_limits(
        sources: BTreeMap<String, String>,
        persistent: Arc<PersistentStore>,
        logs: Arc<ScriptLogStore>,
        notifications: Option<Arc<dyn ScriptNotificationSink>>,
        dialer: Socks5UpstreamDialer,
        limits: QuickJsLimits,
    ) -> Result<Self> {
        let max_timeout_secs = limits.max_timeout_secs.max(1);
        let default_timeout_secs = limits.default_timeout_secs.clamp(1, max_timeout_secs);
        Ok(Self {
            sources: Arc::new(RwLock::new(sources)),
            persistent,
            logs,
            notifications,
            dialer,
            tls: UpstreamTlsConnector::new(false)?,
            blocked_ips: RwLock::new(limits.blocked_ips),
            blocked_ports: RwLock::new(limits.blocked_ports),
            default_timeout_secs,
            max_timeout_secs,
            memory_limit_bytes: limits.memory_limit_bytes.max(1024 * 1024),
            max_stack_bytes: limits.max_stack_bytes.max(128 * 1024),
            max_http_calls: limits.max_http_calls,
            slots: Arc::new(Semaphore::new(limits.max_concurrency.max(1))),
        })
    }

    pub fn update_sources(&self, sources: BTreeMap<String, String>) {
        *self.sources.write() = sources;
    }

    pub fn block_control_port(&self, port: u16) {
        let mut ports = self.blocked_ports.write();
        if !ports.contains(&port) {
            ports.push(port);
        }
    }

    pub fn set_blocked_ports(&self, ports: Vec<u16>) {
        *self.blocked_ports.write() = ports;
    }

    pub fn block_ip(&self, ip: IpAddr) {
        let canonical = ip.to_canonical();
        let mut ips = self.blocked_ips.write();
        if !ips.contains(&canonical) {
            ips.push(canonical);
        }
    }

    pub fn set_blocked_ips(&self, ips: Vec<IpAddr>) {
        *self.blocked_ips.write() = ips.into_iter().map(|ip| ip.to_canonical()).collect();
    }

    async fn execute(
        &self,
        script: &ScriptEntry,
        request: ScriptRequest,
        response: Option<ScriptResponse>,
    ) -> Result<(ScriptOutput, String)> {
        let start = Instant::now();
        let timestamp = Utc::now();
        let deadline = start
            + Duration::from_secs(
                script
                    .timeout_secs
                    .unwrap_or(self.default_timeout_secs)
                    .clamp(1, self.max_timeout_secs),
            );
        let id = format!("script-{}", NEXT_LOG_ID.fetch_add(1, Ordering::Relaxed));
        let request_id = request.request_id.clone();
        let sanitized_url = sanitize_url(&request.url);
        let hook = if response.is_some() {
            ScriptHookKind::HttpResponse
        } else {
            ScriptHookKind::HttpRequest
        };
        let mut initial = LogCapture::default();
        for headers in
            std::iter::once(&request.headers).chain(response.as_ref().map(|r| &r.headers))
        {
            initial.remember_headers(headers);
        }
        initial.remember_query_tokens(&request.url);
        let capture = Arc::new(Mutex::new(initial));
        let result = async {
            let permit = self
                .slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RunError::Engine)?;
            let source = self
                .sources
                .read()
                .get(&script.script_path)
                .cloned()
                .ok_or(RunError::MissingSource)?;
            let script = script.clone();
            let worker = Sandbox {
                capture: capture.clone(),
                persistent: self.persistent.clone(),
                dialer: self.dialer.clone(),
                tls: self.tls.clone(),
                blocked_ips: self.blocked_ips.read().clone(),
                blocked_ports: self.blocked_ports.read().clone(),
                memory_limit_bytes: self.memory_limit_bytes,
                max_stack_bytes: self.max_stack_bytes,
                max_http_calls: self.max_http_calls,
                deadline,
                timestamp,
            };
            let handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                handle.block_on(worker.run(script, request, response, source))
            })
            .await
            .map_err(|_| RunError::Engine)?
        };
        let result = tokio::select! {
            biased;
            result = result => result,
            _ = tokio::time::sleep_until(deadline.into()) => Err(RunError::Timeout),
        };
        let mut capture = std::mem::take(&mut *capture.lock());
        let mut entry = ScriptLogEntry {
            id: id.clone(),
            timestamp,
            script_name: script.name.clone(),
            hook,
            outcome: match &result {
                Ok(_) => ScriptRunOutcome::Ok,
                Err(RunError::Timeout) => ScriptRunOutcome::Timeout,
                Err(_) => ScriptRunOutcome::Error,
            },
            duration_ms: start.elapsed().as_millis() as u64,
            request_id: Some(request_id),
            sanitized_url: Some(sanitized_url),
            modified: result.as_ref().is_ok_and(ScriptOutput::modified),
            modification_summary: result
                .as_ref()
                .ok()
                .and_then(ScriptOutput::summary)
                .map(str::to_owned),
            console_lines: std::mem::take(&mut capture.console),
            notifications: std::mem::take(&mut capture.notifications),
            error_message: result.as_ref().err().map(|error| error.to_string()),
        };
        if capture.suppress {
            entry.console_lines.clear();
            entry.notifications.clear();
        }
        entry.redact_and_limit(&capture.secrets);
        let notifications = entry.notifications.clone();
        let name = entry.script_name.clone();
        let (revision, error_count) = self.logs.push(entry);
        if let Some(sink) = &self.notifications {
            sink.on_script_logs_updated(revision, error_count);
            for notification in notifications {
                sink.on_script_notification(&name, &notification, timestamp);
            }
        }
        result.map(|output| (output, id.clone())).map_err(|error| {
            ScriptRunFailure {
                log_id: id,
                timed_out: matches!(error, RunError::Timeout),
            }
            .into()
        })
    }
}

impl ScriptExecutor for QuickJsExecutor {
    fn execute_http_request<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
    ) -> ScriptFuture<'a, ScriptRequestResult> {
        Box::pin(async move {
            let (output, id) = self.execute(script, request, None).await?;
            Ok(ScriptRequestResult {
                method: output.method,
                url: output.url,
                headers: output.headers,
                body: output.body,
                response: output.response,
                script_log_id: Some(id),
            })
        })
    }

    fn execute_http_response<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
        response: ScriptResponse,
    ) -> ScriptFuture<'a, ScriptResponseResult> {
        Box::pin(async move {
            let (output, id) = self.execute(script, request, Some(response)).await?;
            Ok(ScriptResponseResult {
                status: output.status,
                headers: output.headers,
                body: output.body,
                script_log_id: Some(id),
            })
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum RunError {
    #[error("Script exceeded its time limit")]
    Timeout,
    #[error("Script source is unavailable")]
    MissingSource,
    #[error("Script finished without calling $done()")]
    MissingDone,
    #[error("Script failed to run, exceeded its resource limit, or returned invalid data")]
    JavaScript,
    #[error("Script sandbox could not start")]
    Engine,
}

#[derive(Default)]
struct ScriptOutput {
    method: Option<Method>,
    url: Option<String>,
    status: Option<StatusCode>,
    headers: Option<HeaderMap>,
    body: Option<Bytes>,
    response: Option<Response<Bytes>>,
}

impl ScriptOutput {
    fn modified(&self) -> bool {
        self.summary().is_some()
    }

    fn summary(&self) -> Option<&'static str> {
        if self.response.is_some() {
            Some("Synthetic response")
        } else if self.method.is_some()
            || self.url.is_some()
            || self.status.is_some()
            || self.headers.is_some()
            || self.body.is_some()
        {
            Some("HTTP message updated")
        } else {
            None
        }
    }
}

#[derive(Default)]
struct LogCapture {
    console: Vec<String>,
    notifications: Vec<ScriptNotificationRecord>,
    secrets: Vec<String>,
    captured: usize,
    suppress: bool,
}

impl LogCapture {
    fn remember(&mut self, value: &str) {
        if value.is_empty() || self.suppress || self.secrets.iter().any(|secret| secret == value) {
            return;
        }
        if self.secrets.len() >= 64 || value.len() > MAX_LOG_TEXT {
            self.suppress = true;
        } else {
            self.secrets.push(value.to_owned());
        }
    }

    fn record(&mut self, value: String) -> String {
        if value.len() > MAX_LOG_TEXT.saturating_sub(self.captured) {
            return String::new();
        }
        self.captured += value.len();
        value
    }

    fn remember_headers(&mut self, headers: &HeaderMap) {
        for (name, value) in headers {
            if !is_sensitive_header(name.as_str()) {
                continue;
            }
            let Ok(value) = value.to_str() else { continue };
            self.remember(value);
            match name.as_str() {
                "authorization" | "proxy-authorization" => {
                    if let Some((_, credential)) = value.split_once(char::is_whitespace) {
                        self.remember(credential.trim());
                    }
                }
                "cookie" | "set-cookie" => {
                    let max = if name == http::header::SET_COOKIE {
                        1
                    } else {
                        usize::MAX
                    };
                    for part in value.split(';').take(max) {
                        if let Some((_, cookie)) = part.split_once('=') {
                            self.remember(cookie.trim().trim_matches('"'));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn remember_query_tokens(&mut self, url: &url::Url) {
        for (key, value) in url.query_pairs() {
            let key = key.to_ascii_lowercase();
            if [
                "token",
                "auth",
                "secret",
                "key",
                "password",
                "signature",
                "credential",
            ]
            .iter()
            .any(|part| key.contains(part))
            {
                self.remember(&value);
            }
        }
    }
}

struct Sandbox {
    capture: Arc<Mutex<LogCapture>>,
    persistent: Arc<PersistentStore>,
    dialer: Socks5UpstreamDialer,
    tls: UpstreamTlsConnector,
    blocked_ips: Vec<IpAddr>,
    blocked_ports: Vec<u16>,
    memory_limit_bytes: usize,
    max_stack_bytes: usize,
    max_http_calls: usize,
    deadline: Instant,
    timestamp: DateTime<Utc>,
}

impl Sandbox {
    async fn run(
        self,
        script: ScriptEntry,
        request: ScriptRequest,
        response: Option<ScriptResponse>,
        source: String,
    ) -> std::result::Result<ScriptOutput, RunError> {
        let runtime = AsyncRuntime::new().map_err(|_| RunError::Engine)?;
        runtime.set_memory_limit(self.memory_limit_bytes).await;
        runtime.set_max_stack_size(self.max_stack_bytes).await;
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let deadline = self.deadline;
        runtime
            .set_interrupt_handler(Some(Box::new(move || {
                Instant::now() >= deadline || stop.load(Ordering::Relaxed)
            })))
            .await;
        let context = AsyncContext::full(&runtime)
            .await
            .map_err(|_| RunError::Engine)?;
        context
            .async_with(async |ctx| {
                self.run_context(ctx, &script, &request, response.as_ref(), &source, done)
                    .await
            })
            .await
            .map_err(|_| {
                if Instant::now() >= deadline {
                    RunError::Timeout
                } else {
                    RunError::JavaScript
                }
            })?
    }

    async fn run_context<'js>(
        &self,
        ctx: Ctx<'js>,
        script: &ScriptEntry,
        request: &ScriptRequest,
        response: Option<&ScriptResponse>,
        source: &str,
        done: Arc<AtomicBool>,
    ) -> std::result::Result<ScriptOutput, RunError> {
        let output = Rc::new(RefCell::new(None));
        let calls = Rc::new(RefCell::new((0usize, VecDeque::new())));
        self.install(
            &ctx,
            script,
            request,
            response,
            output.clone(),
            done,
            calls.clone(),
        )
        .map_err(|_| RunError::JavaScript)?;
        let mut result = ctx.eval::<(), _>(source);
        loop {
            if let Some(output) = output.borrow_mut().take() {
                return output.map_err(|_| RunError::JavaScript);
            }
            if Instant::now() >= self.deadline {
                return Err(RunError::Timeout);
            }
            result.map_err(|_| RunError::JavaScript)?;
            let jobs = ctx.drain_jobs();
            if output.borrow().is_some() {
                result = Ok(());
                continue;
            }
            if Instant::now() >= self.deadline {
                return Err(RunError::Timeout);
            }
            jobs.map_err(|_| RunError::JavaScript)?;
            let call = calls.borrow_mut().1.pop_front();
            let Some((call, callback)) = call else {
                return Err(RunError::MissingDone);
            };
            self.capture.lock().remember_query_tokens(&call.url);
            let limit = self.deadline.min(Instant::now() + call.timeout);
            let reply = tokio::time::timeout_at(
                limit.into(),
                http_client::fetch(
                    call,
                    &self.dialer,
                    &self.tls,
                    &self.blocked_ips,
                    &self.blocked_ports,
                ),
            )
            .await;
            result = match reply {
                Ok(Ok(reply)) => {
                    self.capture.lock().remember_headers(&reply.headers);
                    callback_success(&ctx, &callback, reply)
                }
                Ok(Err(_)) => {
                    callback_error(&ctx, &callback, "HTTP client request failed or was blocked")
                }
                Err(_) => callback_error(&ctx, &callback, "HTTP client request timed out"),
            };
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install<'js>(
        &self,
        ctx: &Ctx<'js>,
        script: &ScriptEntry,
        request: &ScriptRequest,
        response: Option<&ScriptResponse>,
        output: Rc<RefCell<Option<rquickjs::Result<ScriptOutput>>>>,
        done: Arc<AtomicBool>,
        calls: HttpQueue<'js>,
    ) -> rquickjs::Result<()> {
        let globals = ctx.globals();
        // A script has no other agent to signal an atomic wait in its isolated runtime.
        globals.remove("Atomics")?;
        globals.remove("SharedArrayBuffer")?;
        let request_object = message_object(
            ctx,
            &request.headers,
            request.body.as_ref(),
            script.binary_body_mode,
        )?;
        request_object.set("id", request.request_id.as_str())?;
        request_object.set("url", request.url.as_str())?;
        request_object.set("method", request.method.as_str())?;
        globals.set("$request", request_object)?;
        let response_hook = response.is_some();
        if let Some(response) = response {
            let object = message_object(
                ctx,
                &response.headers,
                response.body.as_ref(),
                script.binary_body_mode,
            )?;
            object.set("status", response.status.as_u16())?;
            globals.set("$response", object)?;
        }
        globals.set(
            "$done",
            Function::new(ctx.clone(), move |value: Opt<Value<'js>>| {
                // Reserve the first invocation even if a getter re-enters $done during conversion.
                if let Ok(mut slot) = output.try_borrow_mut() {
                    if !done.load(Ordering::Relaxed) {
                        *slot = Some(parse_output(value.0, response_hook));
                        done.store(true, Ordering::Relaxed);
                    }
                }
            })?,
        )?;
        globals.set("$argument", script.argument.as_deref().unwrap_or(""))?;
        let metadata = Object::new(ctx.clone())?;
        metadata.set("name", script.name.as_str())?;
        metadata.set(
            "type",
            if response_hook {
                "http-response"
            } else {
                "http-request"
            },
        )?;
        metadata.set("startTime", self.timestamp.timestamp_millis())?;
        globals.set("$script", metadata)?;
        let env = Object::new(ctx.clone())?;
        env.set(
            "system",
            if cfg!(target_os = "android") {
                "Android"
            } else if cfg!(target_os = "linux") {
                "Linux"
            } else {
                "Windows"
            },
        )?;
        env.set("surge-version", "5.0.0")?;
        env.set("surge-build", "surge-windows")?;
        env.set("language", "zh-Hans")?;
        globals.set("$environment", env)?;

        let store = Object::new(ctx.clone())?;
        let capture = self.capture.clone();
        let persistent = self.persistent.clone();
        store.set(
            "read",
            Function::new(ctx.clone(), move |key: Coerced<String>| {
                let value = persistent.read(&key.0);
                if let Some(value) = &value {
                    capture.lock().remember(value);
                }
                value
            })?,
        )?;
        let capture = self.capture.clone();
        let persistent = self.persistent.clone();
        store.set(
            "write",
            Function::new(
                ctx.clone(),
                move |value: Coerced<String>, key: Coerced<String>| {
                    capture.lock().remember(&value.0);
                    persistent.write(&value.0, &key.0)
                },
            )?,
        )?;
        globals.set("$persistentStore", store)?;

        let capture = self.capture.clone();
        let notification = Object::new(ctx.clone())?;
        notification.set(
            "post",
            Function::new(
                ctx.clone(),
                move |title: Coerced<String>,
                      subtitle: Opt<Option<Coerced<String>>>,
                      body: Opt<Coerced<String>>| {
                    let mut log = capture.lock();
                    let title = log.record(title.0);
                    let subtitle = subtitle.0.flatten().map(|s| log.record(s.0));
                    let body = body.0.map(|s| log.record(s.0)).unwrap_or_default();
                    if !title.is_empty()
                        || !body.is_empty()
                        || subtitle.as_ref().is_some_and(|s| !s.is_empty())
                    {
                        log.notifications.push(ScriptNotificationRecord {
                            title,
                            subtitle,
                            body,
                        });
                    }
                },
            )?,
        )?;
        globals.set("$notification", notification)?;

        let console = Object::new(ctx.clone())?;
        for name in ["log", "info", "warn", "error"] {
            let capture = self.capture.clone();
            console.set(
                name,
                Function::new(
                    ctx.clone(),
                    move |args: Rest<Coerced<rquickjs::String<'js>>>| {
                        let mut line = String::new();
                        for arg in args.0 {
                            let text = arg.0.to_cstring()?.validate()?;
                            if line.len() + text.len() >= MAX_LOG_TEXT {
                                return Ok(());
                            }
                            if !line.is_empty() {
                                line.push(' ');
                            }
                            line.push_str(text.as_str());
                        }
                        let mut log = capture.lock();
                        let line = log.record(line);
                        if !line.is_empty() {
                            log.console.push(line);
                        }
                        Ok::<_, rquickjs::Error>(())
                    },
                )?,
            )?;
        }
        globals.set("console", console)?;
        install_http_client(ctx, calls, self.max_http_calls)
    }
}

type HttpQueue<'js> = Rc<RefCell<(usize, VecDeque<(HttpCall, Function<'js>)>)>>;

fn install_http_client<'js>(
    ctx: &Ctx<'js>,
    calls: HttpQueue<'js>,
    max_http_calls: usize,
) -> rquickjs::Result<()> {
    let client = Object::new(ctx.clone())?;
    for (name, method) in [
        ("get", Method::GET),
        ("post", Method::POST),
        ("put", Method::PUT),
        ("delete", Method::DELETE),
        ("head", Method::HEAD),
        ("options", Method::OPTIONS),
        ("patch", Method::PATCH),
    ] {
        let queue = calls.clone();
        client.set(
            name,
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, options: Value<'js>, callback: Function<'js>| {
                    let allowed = {
                        let mut queue = queue.borrow_mut();
                        let allowed = queue.0 < max_http_calls;
                        queue.0 = queue.0.saturating_add(1);
                        allowed
                    };
                    if !allowed {
                        return callback_error(&ctx, &callback, "HTTP client call limit reached");
                    }
                    match parse_call(options, method.clone()) {
                        Ok(call) => {
                            queue.borrow_mut().1.push_back((call, callback));
                            Ok(())
                        }
                        Err(_) => callback_error(&ctx, &callback, "Invalid HTTP client options"),
                    }
                },
            )?,
        )?;
    }
    ctx.globals().set("$httpClient", client)
}

fn parse_call(value: Value<'_>, method: Method) -> rquickjs::Result<HttpCall> {
    let (url, headers, body, timeout) = if let Some(object) = value.as_object() {
        let timeout: Option<f64> = object.get("timeout")?;
        let timeout = timeout
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(30.0);
        (
            object.get::<_, String>("url")?,
            read_headers(object.get("headers")?)?.unwrap_or_default(),
            read_body(object.get("body")?)?.unwrap_or_default(),
            timeout,
        )
    } else {
        let url = value.as_string().ok_or_else(invalid_value)?.to_string()?;
        (url, HeaderMap::new(), Bytes::new(), 30.0)
    };
    if body.len() > MAX_HTTP_BODY {
        return Err(invalid_value());
    }
    Ok(HttpCall {
        method,
        url: url::Url::parse(&url).map_err(|_| invalid_value())?,
        headers,
        body,
        timeout: Duration::from_secs_f64(timeout.clamp(0.001, 30.0)),
    })
}

fn callback_success<'js>(
    ctx: &Ctx<'js>,
    callback: &Function<'js>,
    reply: HttpReply,
) -> rquickjs::Result<()> {
    let response = Object::new(ctx.clone())?;
    response.set("status", reply.status)?;
    response.set("statusCode", reply.status)?;
    response.set("headers", headers_object(ctx, &reply.headers)?)?;
    callback.call((
        Value::new_null(ctx.clone()),
        response,
        String::from_utf8_lossy(&reply.body).as_ref(),
    ))
}

fn callback_error<'js>(
    ctx: &Ctx<'js>,
    callback: &Function<'js>,
    message: &str,
) -> rquickjs::Result<()> {
    callback.call((
        message,
        Value::new_null(ctx.clone()),
        Value::new_null(ctx.clone()),
    ))
}

fn message_object<'js>(
    ctx: &Ctx<'js>,
    headers: &HeaderMap,
    body: Option<&Bytes>,
    binary: bool,
) -> rquickjs::Result<Object<'js>> {
    let object = Object::new(ctx.clone())?;
    object.set("headers", headers_object(ctx, headers)?)?;
    if let Some(body) = body {
        if binary {
            object.set(
                "bodyBytes",
                TypedArray::<u8>::new_copy(ctx.clone(), body.as_ref())?,
            )?;
        } else {
            object.set("body", String::from_utf8_lossy(body).as_ref())?;
        }
    }
    Ok(object)
}

fn headers_object<'js>(ctx: &Ctx<'js>, headers: &HeaderMap) -> rquickjs::Result<Object<'js>> {
    let object = Object::new(ctx.clone())?;
    object.set_prototype(None)?;
    for name in headers.keys() {
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        if values.len() == 1 {
            object.set(name.as_str(), &values[0])?;
        } else {
            object.set(name.as_str(), values)?;
        }
    }
    Ok(object)
}

fn parse_output(value: Option<Value<'_>>, response_hook: bool) -> rquickjs::Result<ScriptOutput> {
    let Some(value) = value.filter(|v| !v.is_undefined() && !v.is_null()) else {
        return Ok(ScriptOutput::default());
    };
    let object = value.as_object().ok_or_else(invalid_value)?;
    if !response_hook {
        let response: Option<Object<'_>> = object.get("response")?;
        if let Some(response) = response {
            let status = read_status(response.get("status")?)?.unwrap_or(StatusCode::OK);
            let mut message = Response::new(read_message_body(&response)?.unwrap_or_default());
            *message.status_mut() = status;
            *message.headers_mut() = read_headers(response.get("headers")?)?.unwrap_or_default();
            return Ok(ScriptOutput {
                response: Some(message),
                ..ScriptOutput::default()
            });
        }
    }
    let mut output = ScriptOutput {
        headers: read_headers(object.get("headers")?)?,
        body: read_message_body(object)?,
        ..ScriptOutput::default()
    };
    if response_hook {
        output.status = read_status(object.get("status")?)?;
    } else {
        output.url = object.get("url")?;
        let method: Option<String> = object.get("method")?;
        output.method = method
            .map(|value| value.parse().map_err(|_| invalid_value()))
            .transpose()?;
    }
    Ok(output)
}

fn read_message_body(object: &Object<'_>) -> rquickjs::Result<Option<Bytes>> {
    let body = read_body(object.get("bodyBytes")?)?;
    if body.is_some() {
        Ok(body)
    } else {
        read_body(object.get("body")?)
    }
}

fn read_body(value: Value<'_>) -> rquickjs::Result<Option<Bytes>> {
    if value.is_null() || value.is_undefined() {
        return Ok(None);
    }
    if let Some(text) = value.as_string() {
        let text = text.clone().to_cstring()?.validate()?;
        if text.len() > crate::pipeline::MAX_BODY_SIZE {
            return Err(invalid_value());
        }
        return Ok(Some(Bytes::copy_from_slice(text.as_bytes())));
    }
    let array = TypedArray::<u8>::from_value(value)?;
    // The copied slice never survives a call back into the JS runtime.
    unsafe { array.as_bytes() }
        .filter(|bytes| bytes.len() <= crate::pipeline::MAX_BODY_SIZE)
        .map(Bytes::copy_from_slice)
        .map(Some)
        .ok_or_else(invalid_value)
}

fn read_headers(value: Option<Object<'_>>) -> rquickjs::Result<Option<HeaderMap>> {
    let Some(object) = value else { return Ok(None) };
    let mut headers = HeaderMap::new();
    let mut size = 0;
    for item in object.props::<String, Value<'_>>() {
        let (name, value) = item?;
        let name = HeaderName::try_from(name).map_err(|_| invalid_value())?;
        let mut append = |value: &str| {
            size += name.as_str().len() + value.len() + 4;
            if size > MAX_SCRIPT_HEADERS {
                return Err(invalid_value());
            }
            let value = HeaderValue::from_str(value).map_err(|_| invalid_value())?;
            headers
                .try_append(name.clone(), value)
                .map_err(|_| invalid_value())?;
            Ok::<_, rquickjs::Error>(())
        };
        if let Some(array) = value.as_array() {
            for value in array.iter::<Coerced<rquickjs::String<'_>>>() {
                let value = value?.0.to_cstring()?.validate()?;
                append(value.as_str())?;
            }
        } else if let Some(value) = value.as_string() {
            append(value.clone().to_cstring()?.validate()?.as_str())?;
        } else {
            return Err(invalid_value());
        }
    }
    Ok(Some(headers))
}

fn read_status(value: Value<'_>) -> rquickjs::Result<Option<StatusCode>> {
    if value.is_null() || value.is_undefined() {
        return Ok(None);
    }
    let code = if let Some(code) = value.as_int() {
        u16::try_from(code).map_err(|_| invalid_value())?
    } else if let Some(text) = value.as_string() {
        let text = text.to_string()?;
        let mut words = text.split_ascii_whitespace();
        let first = words.next().ok_or_else(invalid_value)?;
        let code = if first.starts_with("HTTP/") {
            words.next().ok_or_else(invalid_value)?
        } else {
            first
        };
        code.parse().map_err(|_| invalid_value())?
    } else {
        return Err(invalid_value());
    };
    if !(200..=599).contains(&code) {
        return Err(invalid_value());
    }
    StatusCode::from_u16(code)
        .map(Some)
        .map_err(|_| invalid_value())
}

fn invalid_value() -> rquickjs::Error {
    rquickjs::Error::new_from_js("value", "valid HTTP message")
}
