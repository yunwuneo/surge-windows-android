pub mod ca;
pub mod events;
pub mod pipeline;
pub mod script;
pub mod socks5;
pub mod store;
pub mod tls;

pub use ca::{CaInfo, CaManager};
pub use events::{
    CapturedBodyData, HttpHeaderSummary, HttpInspectionInfo, HttpPipelineStep,
    HttpPipelineStepKind, HttpPipelineStepOutcome, MitmEventSink, MitmRequestEvent, RawHeaderEntry,
    MAX_CAPTURED_BODY_BYTES,
};
pub use pipeline::{
    CompiledMitmPlan, NoopScriptExecutor, ScriptExecutor, ScriptFuture, ScriptRequest,
    ScriptRequestResult, ScriptResponse, ScriptResponseResult,
};
pub use script::{
    is_public_http_ip, is_public_http_ip_excluding, QuickJsExecutor, QuickJsLimits,
    ScriptNotificationSink,
};
pub use socks5::{MitmCredentials, Socks5UpstreamDialer, UpstreamDialError};
pub use store::{
    PersistentStore, PersistentStoreEntrySummary, ScriptHookKind, ScriptLogEntry, ScriptLogStore,
    ScriptLogsSnapshot, ScriptNotificationRecord, ScriptRunOutcome,
};

use anyhow::{ensure, Result};
use chrono::Utc;
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use parking_lot::RwLock;
use pipeline::{serve_request, ConnectionContext};
use socks5::{send_reply, Socks5Server};
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tls::{probe_protocol, DetectedProtocol, HANDSHAKE_TIMEOUT};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tokio_rustls::LazyConfigAcceptor;

pub struct MitmEngineOptions {
    pub plan: Arc<CompiledMitmPlan>,
    pub ca: Arc<CaManager>,
    pub listen_credentials: MitmCredentials,
    pub upstream_socks5_addr: SocketAddr,
    pub upstream_credentials: MitmCredentials,
    pub blocked_loop_ports: Vec<u16>,
    pub blocked_ips: Vec<IpAddr>,
    pub enforce_ssrf_guard: bool,
    pub script_executor: Arc<dyn ScriptExecutor>,
    pub event_sink: Arc<dyn MitmEventSink>,
}

struct SharedEngine {
    plan: RwLock<Arc<CompiledMitmPlan>>,
    ca: Arc<CaManager>,
    server: Arc<Socks5Server>,
    dialer: Socks5UpstreamDialer,
    scripts: Arc<dyn ScriptExecutor>,
    events: Arc<dyn MitmEventSink>,
    traffic: Arc<MitmTrafficCounters>,
    capture_enabled: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct MitmTrafficCounters {
    upload: AtomicU64,
    download: AtomicU64,
}

impl MitmTrafficCounters {
    pub fn total(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }
}

struct CountedClient {
    stream: TcpStream,
    traffic: Arc<MitmTrafficCounters>,
}

impl AsyncRead for CountedClient {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.traffic
                .upload
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        result
    }
}

impl AsyncWrite for CountedClient {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            self.traffic.download.fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub struct MitmEngineHandle {
    shared: Arc<SharedEngine>,
    stop: watch::Sender<()>,
    listener: Option<JoinHandle<()>>,
}

#[derive(Clone)]
pub struct MitmControlHandle {
    shared: Arc<SharedEngine>,
}

impl MitmControlHandle {
    pub fn set_extra_blocked_endpoints(&self, ports: Vec<u16>, ips: Vec<IpAddr>) {
        self.shared.server.set_extra_blocked_endpoints(ports, ips);
    }

    pub fn update_plan(&self, plan: Arc<CompiledMitmPlan>) {
        *self.shared.plan.write() = plan;
    }
}

impl MitmEngineHandle {
    pub async fn start(options: MitmEngineOptions) -> Result<Self> {
        let mut blocked_ports = options.blocked_loop_ports;
        let upstream_ip = options.upstream_socks5_addr.ip().to_canonical();
        let upstream_is_local = upstream_ip.is_loopback() || upstream_ip.is_unspecified();
        if upstream_is_local {
            blocked_ports.push(options.upstream_socks5_addr.port());
        }
        let server = Socks5Server::bind(
            options.listen_credentials,
            blocked_ports,
            options.blocked_ips,
            options.enforce_ssrf_guard,
        )
        .await?;
        ensure!(
            !(upstream_is_local
                && options.upstream_socks5_addr.port() == server.listen_addr().port()),
            "MITM upstream would connect to its own listener"
        );
        let dialer =
            Socks5UpstreamDialer::new(options.upstream_socks5_addr, options.upstream_credentials)?;
        let ca = Arc::clone(&options.ca);
        tokio::task::spawn_blocking(move || ca.ensure_or_load()).await??;
        let shared = Arc::new(SharedEngine {
            plan: RwLock::new(options.plan),
            ca: options.ca,
            server: Arc::new(server),
            dialer,
            scripts: options.script_executor,
            events: options.event_sink,
            traffic: Arc::new(MitmTrafficCounters::default()),
            capture_enabled: Arc::new(AtomicBool::new(false)),
        });
        let (stop, stopped) = watch::channel(());
        let listener = tokio::spawn(run_listener(Arc::clone(&shared), stopped));
        Ok(Self {
            shared,
            stop,
            listener: Some(listener),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.shared.server.listen_addr()
    }

    pub fn dns_lookup_count(&self) -> u64 {
        self.shared.server.dns_lookup_count()
    }

    pub fn traffic_counters(&self) -> Arc<MitmTrafficCounters> {
        Arc::clone(&self.shared.traffic)
    }
    pub fn set_capture_enabled(&self, enabled: bool) {
        self.shared
            .capture_enabled
            .store(enabled, Ordering::Relaxed);
    }

    pub fn update_plan(&self, plan: Arc<CompiledMitmPlan>) {
        *self.shared.plan.write() = plan;
    }

    pub fn set_extra_blocked_endpoints(&self, ports: Vec<u16>, ips: Vec<IpAddr>) {
        self.shared.server.set_extra_blocked_endpoints(ports, ips);
    }

    pub fn control_handle(&self) -> MitmControlHandle {
        MitmControlHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn clear_leaf_cache(&self) {
        self.shared.ca.clear_leaf_cache();
    }

    pub async fn shutdown(mut self) {
        self.stop.send_replace(());
        if let Some(listener) = self.listener.take() {
            let _ = listener.await;
        }
    }
}

impl Drop for MitmEngineHandle {
    fn drop(&mut self) {
        self.stop.send_replace(());
    }
}

async fn run_listener(shared: Arc<SharedEngine>, mut stop: watch::Receiver<()>) {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = sessions.join_next(), if !sessions.is_empty() => {},
            accepted = shared.server.accept() => match accepted {
                Ok(stream) => {
                    let shared = Arc::clone(&shared);
                    let stopped = stop.clone();
                    sessions.spawn(async move {
                        let mut stop = stopped.clone();
                        tokio::select! {
                            _ = stop.changed() => {},
                            result = serve_connection(stream, shared, stopped) => {
                                if result.is_err() {
                                    tracing::trace!("MITM connection ended before completing protocol handling");
                                }
                            }
                        }
                    });
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }
    sessions.shutdown().await;
}

async fn serve_connection(
    mut stream: TcpStream,
    shared: Arc<SharedEngine>,
    stop: watch::Receiver<()>,
) -> Result<()> {
    let started_at = Utc::now();
    let target = shared.server.negotiate(&mut stream).await?;
    // Clients wait for the SOCKS success reply before sending a ClientHello or HTTP request.
    send_reply(&mut stream, 0).await?;
    let probe = probe_protocol(&stream).await?;
    let stream = CountedClient {
        stream,
        traffic: Arc::clone(&shared.traffic),
    };
    let plan = Arc::clone(&shared.plan.read());
    let mut context = ConnectionContext {
        effective_host: target.host.clone(),
        target,
        encrypted: false,
        started_at,
        server: Arc::clone(&shared.server),
        dialer: shared.dialer.clone(),
        scripts: Arc::clone(&shared.scripts),
        events: Arc::clone(&shared.events),
        capture_enabled: Arc::clone(&shared.capture_enabled),
        stop,
    };
    match probe {
        DetectedProtocol::Tls { server_name } if plan.mitm.enable => {
            if let Some(name) = server_name {
                context.effective_host = name;
            }
            if !plan
                .matcher
                .matches(&context.effective_host, context.target.port)
            {
                return relay_raw(stream, &context).await;
            }
            let handshake = async {
                let hello =
                    LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
                let host = context.effective_host.clone();
                let ca = Arc::clone(&shared.ca);
                let h2 = plan.mitm.h2;
                let config =
                    tokio::task::spawn_blocking(move || ca.get_or_issue_leaf(&host, h2)).await??;
                Ok::<_, anyhow::Error>(hello.into_stream(config).await?)
            };
            let tls = timeout(HANDSHAKE_TIMEOUT, handshake).await??;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            context.encrypted = true;
            serve_http(tls, shared, Arc::new(context), h2).await
        }
        DetectedProtocol::Http1 if plan.mitm.enable => {
            serve_http(stream, shared, Arc::new(context), false).await
        }
        _ => relay_raw(stream, &context).await,
    }
}

async fn relay_raw(mut stream: CountedClient, context: &ConnectionContext) -> Result<()> {
    let (mut upstream, _) = context
        .dialer
        .connect(&context.target.host, context.target.port)
        .await?;
    io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

async fn serve_http(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    shared: Arc<SharedEngine>,
    context: Arc<ConnectionContext>,
    h2: bool,
) -> Result<()> {
    let service = service_fn(move |request| {
        let context = Arc::clone(&context);
        let plan = Arc::clone(&shared.plan.read());
        async move { Ok::<_, Infallible>(serve_request(request, context, plan).await) }
    });
    if h2 {
        auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(anyhow::Error::msg)?;
    } else {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
    }
    Ok(())
}
