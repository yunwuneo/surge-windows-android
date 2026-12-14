use bytes::Bytes;
use futures_util::{stream, SinkExt, StreamExt};
use http::{header, Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{body::Incoming, client::conn, service::service_fn, upgrade};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use surge_conf::{parse_surge_conf, ScriptEntry};
use surge_mitm::{
    socks5::Socks5Server, CaManager, CompiledMitmPlan, HttpPipelineStepKind,
    HttpPipelineStepOutcome, MitmCredentials, MitmEngineHandle, MitmEngineOptions, MitmEventSink,
    MitmRequestEvent, PersistentStore, QuickJsExecutor, ScriptExecutor, ScriptFuture,
    ScriptLogStore, ScriptRequest, ScriptRequestResult, ScriptResponse, ScriptResponseResult,
    Socks5UpstreamDialer, UpstreamDialError, MAX_CAPTURED_BODY_BYTES,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Notify},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{client::TlsStream, LazyConfigAcceptor, TlsConnector};
use tokio_tungstenite::{
    tungstenite::{handshake::derive_accept_key, protocol::Role, Message},
    WebSocketStream,
};
use zeroize::Zeroizing;

type TestBody = UnsyncBoxBody<Bytes, Infallible>;
const PROFILE: &str = r#"
[MITM]
hostname=*.test, -excluded.test
h2=true
skip-server-cert-verify=true
[Map Local]
/local data-type=text data="local payload" status-code=202 header="X-Mapped: here|Set-Cookie: mapped-secret=1"
/inline data-type=base64 data=aW5saW5l
/image data-type=tiny-gif
/raw data-type=text data="must not intercept excluded SNI"
/plaintext data-type=text data=local
[Header Rewrite]
/old header-add X-Request one two
/old header-replace X-Replace changed
/old header-del X-Delete
http-response /new header-replace-regex X-Origin "^([a-z]+)$" "$1suffix"
http-response /new header-add X-Response "final response"
http-response /h2 header-add Connection "X-Hop, keep-alive"
http-response /h2 header-add X-Hop removed
http-response /h2 header-add Keep-Alive timeout=3
http-response /sse header-add Content-Length 1
[URL Rewrite]
/local - reject
/go/(\w+) /destination/$1foo 302
/temporary /redirect 307
/deny$ reject
/dict reject-dict
/array reject-array
/img reject-img
/blank reject-200
/old https://rewritten.test/new header
[Script]
request = type=http-request, pattern=/upload$, script-path=request.js, requires-body=true, max-size=30
terminal = type=http-request, pattern=/terminal$, script-path=terminal.js
compressed = type=http-response, pattern=/compressed$, script-path=compressed.js, requires-body=true, max-size=1024
brotli = type=http-response, pattern=/brotli$, script-path=brotli.js, requires-body=true, max-size=1024
oversize = type=http-response, pattern=/large$, script-path=large.js, requires-body=true, max-size=4194304
bomb = type=http-response, pattern=/bomb$, script-path=bomb.js, requires-body=true, max-size=256
sse = type=http-response, pattern=/sse$, script-path=sse.js, requires-body=true
sse-header-only = type=http-response, pattern=/sse$, script-path=sse-header-only.js
empty = type=http-response, pattern=/empty$, script-path=empty.js, requires-body=true
"#;

struct Sink(mpsc::UnboundedSender<MitmRequestEvent>);

impl MitmEventSink for Sink {
    fn on_request_event(&self, event: MitmRequestEvent) {
        let _ = self.0.send(event);
    }
}

struct Scripts;

impl ScriptExecutor for Scripts {
    fn execute_http_request<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
    ) -> ScriptFuture<'a, ScriptRequestResult> {
        Box::pin(async move {
            match script.name.as_str() {
                "request" => {
                    assert_eq!(request.body.unwrap(), "incoming body");
                    Ok(ScriptRequestResult {
                        body: Some(Bytes::from_static(b"new body")),
                        script_log_id: Some("upload-1".into()),
                        ..ScriptRequestResult::default()
                    })
                }
                "terminal" => {
                    let response = Response::builder()
                        .status(201)
                        .body(Bytes::from_static(b"script terminal"))
                        .unwrap();
                    Ok(ScriptRequestResult {
                        response: Some(response),
                        ..ScriptRequestResult::default()
                    })
                }
                name => panic!("Unexpected request script {name}"),
            }
        })
    }

    fn execute_http_response<'a>(
        &'a self,
        script: &'a ScriptEntry,
        request: ScriptRequest,
        response: ScriptResponse,
    ) -> ScriptFuture<'a, ScriptResponseResult> {
        Box::pin(async move {
            if script.name == "sse-header-only" {
                return Ok(ScriptResponseResult {
                    status: Some(StatusCode::NO_CONTENT),
                    body: Some(Bytes::from_static(b"replacement")),
                    ..ScriptResponseResult::default()
                });
            }
            assert!(matches!(script.name.as_str(), "compressed" | "brotli"));
            assert_eq!(response.body.unwrap(), "compressed payload");
            assert_eq!(request.headers[header::ACCEPT_ENCODING], "br, gzip");
            Ok(ScriptResponseResult {
                body: Some(Bytes::from_static(b"decoded replacement")),
                ..ScriptResponseResult::default()
            })
        })
    }
}

struct Fixture {
    engine: MitmEngineHandle,
    events: mpsc::UnboundedReceiver<MitmRequestEvent>,
    inwards: MitmCredentials,
    upstream_sources: Arc<Mutex<Vec<(String, u16)>>>,
    upstream_sni: Arc<Mutex<Vec<String>>>,
    proxy_root: Arc<CaManager>,
    origin_root: Arc<CaManager>,
    release_sse: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
    _root_dir: TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_scripts(None).await
    }

    async fn with_scripts(sources: Option<BTreeMap<String, String>>) -> Self {
        let root_dir = tempfile::tempdir().unwrap();
        let proxy_root = Arc::new(CaManager::new(root_dir.path().join("proxy")));
        let origin_root = Arc::new(CaManager::new(root_dir.path().join("origin")));
        origin_root.ensure_or_load().unwrap();
        let release_sse = Arc::new(Notify::new());
        let upstream_sni = Arc::new(Mutex::new(Vec::new()));
        let (https, https_task) = start_origin(
            Some(Arc::clone(&origin_root)),
            Arc::clone(&release_sse),
            Arc::clone(&upstream_sni),
        )
        .await;
        let (http, http_task) =
            start_origin(None, Arc::clone(&release_sse), Arc::clone(&upstream_sni)).await;
        let upstream = MitmCredentials::generate().unwrap();
        let (upstream_addr, upstream_sources, upstream_task) =
            start_upstream(upstream.clone(), https, http).await;
        let (sink, events) = mpsc::unbounded_channel();
        let inwards = MitmCredentials::generate().unwrap();
        let script_executor: Arc<dyn ScriptExecutor> = if let Some(sources) = sources {
            Arc::new(
                QuickJsExecutor::new(
                    sources,
                    Arc::new(PersistentStore::open(root_dir.path()).unwrap()),
                    Arc::new(ScriptLogStore::default()),
                    None,
                    Socks5UpstreamDialer::new(upstream_addr, upstream.clone()).unwrap(),
                    vec![upstream_addr.port()],
                )
                .unwrap(),
            )
        } else {
            Arc::new(Scripts)
        };
        let engine = MitmEngineHandle::start(MitmEngineOptions {
            plan: plan(PROFILE),
            ca: Arc::clone(&proxy_root),
            listen_credentials: inwards.clone(),
            upstream_socks5_addr: upstream_addr,
            upstream_credentials: upstream,
            blocked_loop_ports: vec![9999],
            blocked_ips: Vec::new(),
            enforce_ssrf_guard: false,
            script_executor,
            event_sink: Arc::new(Sink(sink)),
        })
        .await
        .unwrap();
        Self {
            engine,
            events,
            inwards,
            upstream_sources,
            upstream_sni,
            proxy_root,
            origin_root,
            release_sse,
            tasks: vec![https_task, http_task, upstream_task],
            _root_dir: root_dir,
        }
    }

    fn dialer(&self) -> Socks5UpstreamDialer {
        Socks5UpstreamDialer::new(self.engine.listen_addr(), self.inwards.clone()).unwrap()
    }

    async fn tls(&self, sni: &str, trust_origin: bool, h2: bool) -> TlsStream<TcpStream> {
        let (stream, _) = self.dialer().connect("inspect.test", 443).await.unwrap();
        let mut roots = RootCertStore::empty();
        let ca = if trust_origin {
            &self.origin_root
        } else {
            &self.proxy_root
        };
        roots.add(ca.cert_der().unwrap()).unwrap();
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![if h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(sni.to_string()).unwrap(), stream)
            .await
            .unwrap()
    }

    async fn get(&self, path: &str) -> Response<Incoming> {
        let stream = self.tls("inspect.test", false, false).await;
        send_h1(
            stream,
            Request::builder()
                .uri(path)
                .header(header::HOST, "inspect.test")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
    }

    async fn get_plain(&self, uri: &str, host: &str) -> Response<Incoming> {
        let (stream, _) = self.dialer().connect("inspect.test", 80).await.unwrap();
        send_h1(
            stream,
            Request::builder()
                .uri(uri)
                .header(header::HOST, host)
                .body(Bytes::new())
                .unwrap(),
        )
        .await
    }

    async fn event(&mut self, path: &str) -> MitmRequestEvent {
        timeout(Duration::from_secs(2), async {
            loop {
                let event = self.events.recv().await.unwrap();
                if event.http.sanitized_path == path {
                    return event;
                }
            }
        })
        .await
        .unwrap()
    }

    async fn shut_down(self) {
        let address = self.engine.listen_addr();
        self.engine.shutdown().await;
        assert!(TcpStream::connect(address).await.is_err());
        for task in self.tasks {
            task.abort();
        }
    }
}

#[cfg(feature = "quickjs")]
#[tokio::test]
async fn quickjs_edits_decoded_https_response_and_fails_open_on_timeout() {
    let mut test = Fixture::with_scripts(Some(BTreeMap::from([
        (
            "compressed.js".into(),
            r#"
            if ($response.body !== 'compressed payload') throw Error('not decoded');
            $done({ status: 202, body: 'altered by QuickJS' });
        "#
            .into(),
        ),
        ("request.js".into(), "while(true) {}".into()),
    ])))
    .await;
    let edited = test.get("/compressed").await;
    assert_eq!(edited.status(), StatusCode::ACCEPTED);
    assert!(!edited.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(edited.headers()[header::CONTENT_LENGTH], "18");
    assert_eq!(
        edited.into_body().collect().await.unwrap().to_bytes(),
        "altered by QuickJS"
    );
    let event = test.event("/compressed").await;
    assert!(event.http.mitm_decrypted);
    assert_eq!(
        event.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::Applied
    );
    assert!(event.http.pipeline[0].script_log_id.is_some());

    test.engine.update_plan(plan(
        &PROFILE.replace("max-size=30", "max-size=30, timeout=1"),
    ));
    let response = test.get("/upload").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes())
            .contains("/upload")
    );
    let event = test.event("/upload").await;
    assert_eq!(
        event.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::Timeout
    );
    assert!(event.http.pipeline[0].script_log_id.is_some());
    test.shut_down().await;
}

#[cfg(not(feature = "quickjs"))]
#[tokio::test]
async fn disabled_quickjs_reports_unavailability_and_forwards_the_response() {
    let mut test = Fixture::with_scripts(Some(BTreeMap::from([(
        "compressed.js".into(),
        "$done({ status: 202, body: 'altered by QuickJS' });".into(),
    )])))
    .await;
    let response = test.get("/compressed").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    let event = test.event("/compressed").await;
    let script = &event.http.pipeline[0];
    assert_eq!(script.outcome, HttpPipelineStepOutcome::Error);
    assert_eq!(script.summary, "QuickJS feature is disabled");
    assert!(script.script_log_id.is_none());
    test.shut_down().await;
}

fn plan(profile: &str) -> Arc<CompiledMitmPlan> {
    let config = parse_surge_conf(profile);
    assert!(config.diagnostics.is_empty(), "{:?}", config.diagnostics);
    let plan = CompiledMitmPlan::new(&config).unwrap();
    assert!(plan.diagnostics.is_empty(), "{:?}", plan.diagnostics);
    Arc::new(plan)
}

fn full(body: impl Into<Bytes>) -> TestBody {
    Full::new(body.into()).boxed_unsync()
}

async fn send_h1(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Bytes>,
) -> Response<Incoming> {
    let (mut client, connection) = conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    client.send_request(request.map(full)).await.unwrap()
}

async fn start_upstream(
    credentials: MitmCredentials,
    https: SocketAddr,
    http: SocketAddr,
) -> (SocketAddr, Arc<Mutex<Vec<(String, u16)>>>, JoinHandle<()>) {
    let server = Arc::new(
        Socks5Server::bind(credentials, [], [], false)
            .await
            .unwrap(),
    );
    let address = server.listen_addr();
    let connections = Arc::new(Mutex::new(Vec::new()));
    let sources = Arc::clone(&connections);
    let task = tokio::spawn(async move {
        while let Ok(mut stream) = server.accept().await {
            let server = Arc::clone(&server);
            let sources = Arc::clone(&sources);
            tokio::spawn(async move {
                let target = server.negotiate(&mut stream).await.unwrap();
                if target.host == "policy.test" {
                    stream
                        .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    return;
                }
                if target.host == "disconnect.test" {
                    return;
                }
                let port = stream.peer_addr().unwrap().port();
                sources.lock().push((target.host, port));
                let mut origin = TcpStream::connect(if target.port == 443 { https } else { http })
                    .await
                    .unwrap();
                stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
            });
        }
    });
    (address, connections, task)
}

async fn start_origin(
    ca: Option<Arc<CaManager>>,
    release_sse: Arc<Notify>,
    server_names: Arc<Mutex<Vec<String>>>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ca = ca.clone();
            let release = Arc::clone(&release_sse);
            let server_names = Arc::clone(&server_names);
            tokio::spawn(async move {
                if let Some(ca) = ca {
                    let Ok(hello) =
                        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await
                    else {
                        return;
                    };
                    let host = hello
                        .client_hello()
                        .server_name()
                        .unwrap_or("inspect.test")
                        .to_owned();
                    server_names.lock().push(host.clone());
                    let config = ca.get_or_issue_leaf(&host, false).unwrap();
                    if let Ok(tls) = hello.into_stream(config).await {
                        serve_origin(tls, release).await;
                    }
                } else {
                    serve_origin(stream, release).await;
                }
            });
        }
    });
    (address, task)
}

async fn serve_origin(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    release: Arc<Notify>,
) {
    let service = service_fn(move |request| origin_response(request, Arc::clone(&release)));
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

async fn origin_response(
    mut request: Request<Incoming>,
    release: Arc<Notify>,
) -> Result<Response<TestBody>, Infallible> {
    let response = match request.uri().path() {
        "/large" => {
            let chunks = stream::iter(
                (0..80u8).map(|index| Ok(Frame::data(Bytes::from(vec![index; 64 * 1024])))),
            );
            Response::new(StreamBody::new(chunks).boxed_unsync())
        }
        "/buffered" => {
            let chunks = stream::iter([Ok(Frame::data(Bytes::from_static(b"buffered")))]);
            Response::new(StreamBody::new(chunks).boxed_unsync())
        }
        "/sse" => {
            let first = stream::iter([Ok(Frame::data(Bytes::from_static(b"data: first\n\n")))]);
            let next = stream::once(async move {
                release.notified().await;
                Ok(Frame::data(Bytes::from_static(b"data: second\n\n")))
            });
            Response::builder()
                .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                .body(StreamBody::new(first.chain(next)).boxed_unsync())
                .unwrap()
        }
        "/compressed" | "/bomb" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            if request.uri().path() == "/bomb" {
                encoder.write_all(&[b'x'; 4096]).unwrap();
            } else {
                encoder.write_all(b"compressed payload").unwrap();
            }
            Response::builder()
                .header(header::CONTENT_ENCODING, "gzip")
                .body(full(encoder.finish().unwrap()))
                .unwrap()
        }
        "/brotli" => {
            let mut encoded = Vec::new();
            brotli::CompressorWriter::new(&mut encoded, 4096, 3, 20)
                .write_all(b"compressed payload")
                .unwrap();
            Response::builder()
                .header(header::CONTENT_ENCODING, "br")
                .body(full(encoded))
                .unwrap()
        }
        "/empty" => Response::builder()
            .status(204)
            .body(full(Bytes::new()))
            .unwrap(),
        "/raw" => Response::new(full("raw origin")),
        "/socket" => {
            let key = derive_accept_key(request.headers()["sec-websocket-key"].as_bytes());
            let upgraded = upgrade::on(&mut request);
            tokio::spawn(async move {
                let upgraded = upgraded.await.unwrap();
                let mut socket =
                    WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                        .await;
                socket.send(Message::text("origin greeting")).await.unwrap();
                let message = socket.next().await.unwrap().unwrap();
                socket.send(message).await.unwrap();
                let _ = socket.close(None).await;
            });
            Response::builder()
                .status(101)
                .header(header::UPGRADE, "websocket")
                .header(header::CONNECTION, "Upgrade")
                .header("sec-websocket-accept", key)
                .body(full(Bytes::new()))
                .unwrap()
        }
        _ => {
            let (parts, body) = request.into_parts();
            let val = |name| {
                parts
                    .headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
            };
            let body = body.collect().await.unwrap().to_bytes();
            let result = format!(
                "{}|{}|{}|{}|{}|{}",
                val("host"),
                parts.uri.path(),
                val("x-request"),
                val("x-replace"),
                val("x-delete"),
                String::from_utf8_lossy(&body)
            );
            Response::builder()
                .header("X-Origin", "alpha")
                .header(header::SET_COOKIE, "origin-secret=1")
                .body(full(result))
                .unwrap()
        }
    };
    Ok(response)
}

#[tokio::test]
async fn file_map_skips_an_existing_local_file_and_forwards_the_request() {
    let mut test = Fixture::new().await;
    let file = test._root_dir.path().join("map-fixture.txt");
    std::fs::write(&file, "private file contents").unwrap();
    let path = file.to_string_lossy().replace('\\', "/");
    let profile = format!("{PROFILE}\n[Map Local]\n/mapped-file data-type=file data=\"{path}\"");
    let config = parse_surge_conf(&profile);
    assert_eq!(config.diagnostics.len(), 1);
    assert_eq!(config.diagnostics[0].section, "Map Local");
    test.engine
        .update_plan(Arc::new(CompiledMitmPlan::new(&config).unwrap()));

    let response = test.get("/mapped-file").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "inspect.test|/mapped-file||||"
    );
    let event = test.event("/mapped-file").await;
    assert!(event.upstream_local_port.is_some());
    assert_eq!(
        event.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::MatchedNoop
    );
    test.shut_down().await;
}

#[tokio::test]
async fn intercepts_https_and_http_with_ordered_rules_scripts_and_redacted_events() {
    let mut test = Fixture::new().await;
    let mapped = test.get("/local?token=local-secret").await;
    assert_eq!(mapped.status(), StatusCode::ACCEPTED);
    assert_eq!(mapped.headers()["x-mapped"], "here");
    assert_eq!(
        mapped.into_body().collect().await.unwrap().to_bytes(),
        "local payload"
    );
    let event = test.event("/local").await;
    assert!(event.http.mitm_decrypted && event.http.has_map_local);
    assert_eq!(event.http.pipeline.len(), 1);
    assert_eq!(event.http.pipeline[0].kind, HttpPipelineStepKind::MapLocal);
    assert_eq!(event.download_bytes, 13);
    assert!(event.upstream_local_port.is_none());
    assert!(test.upstream_sources.lock().is_empty());

    let redirected = test.get("/go/a").await;
    assert_eq!(redirected.status(), StatusCode::FOUND);
    assert_eq!(redirected.headers()[header::LOCATION], "/destination/afoo");
    assert_eq!(
        test.get("/temporary").await.status(),
        StatusCode::TEMPORARY_REDIRECT
    );
    assert_eq!(test.get("/deny").await.status(), StatusCode::FORBIDDEN);
    for (path, expected) in [
        ("/dict", "{}"),
        ("/array", "[]"),
        ("/blank", ""),
        ("/inline", "inline"),
    ] {
        let response = test.get(path).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            expected
        );
    }
    for path in ["/img", "/image"] {
        let response = test.get(path).await;
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/gif");
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .starts_with(b"GIF89a\x01\x00\x01\x00"));
    }

    let stream = test.tls("inspect.test", false, false).await;
    let rewritten = send_h1(
        stream,
        Request::builder()
            .uri("/old?secret=query-secret")
            .header(header::HOST, "inspect.test")
            .header(header::AUTHORIZATION, "Bearer client-secret")
            .header("X-Api-Key", "api-secret")
            .header("X-Replace", "old")
            .header("X-Delete", "delete this")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(rewritten.headers()["x-origin"], "alphasuffix");
    assert_eq!(rewritten.headers()["x-response"], "final response");
    assert_eq!(
        rewritten.into_body().collect().await.unwrap().to_bytes(),
        "rewritten.test|/new|one two|changed||"
    );
    let event = test.event("/old").await;
    assert_eq!(
        event.http.rewritten_url.as_deref(),
        Some("https://rewritten.test/new")
    );
    assert_eq!(event.http.sanitized_url, "https://inspect.test/old");
    assert!(event.http.has_rewrite);
    assert_eq!(
        event
            .http
            .pipeline
            .iter()
            .map(|step| step.kind)
            .collect::<Vec<_>>(),
        [
            HttpPipelineStepKind::HeaderRewrite,
            HttpPipelineStepKind::HeaderRewrite,
            HttpPipelineStepKind::HeaderRewrite,
            HttpPipelineStepKind::UrlRewrite,
            HttpPipelineStepKind::HeaderRewrite,
            HttpPipelineStepKind::HeaderRewrite,
        ]
    );
    assert!(test.upstream_sources.lock().contains(&(
        "rewritten.test".to_string(),
        event.upstream_local_port.unwrap()
    )));
    let authorization = event
        .http
        .request_headers
        .iter()
        .find(|head| head.name == "authorization")
        .unwrap();
    assert!(authorization.sensitive);
    assert_eq!(authorization.value, "Bearer ••••••••");
    assert_eq!(
        event.raw_request_headers[authorization.index].value,
        "Bearer client-secret"
    );
    assert_eq!(
        event
            .http
            .response_headers
            .iter()
            .find(|head| head.name == "x-origin")
            .unwrap()
            .modified_by,
        Some(HttpPipelineStepKind::HeaderRewrite)
    );
    let snapshot = serde_json::to_string(&event).unwrap();
    for forbidden in [
        "query-secret",
        "client-secret",
        "api-secret",
        "origin-secret",
        "rawRequestHeaders",
        "rawResponseHeaders",
    ] {
        assert!(!snapshot.contains(forbidden));
    }

    let stream = test.tls("inspect.test", false, false).await;
    let post = send_h1(
        stream,
        Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header(header::HOST, "inspect.test")
            .body(Bytes::from_static(b"incoming body"))
            .unwrap(),
    )
    .await;
    assert!(post
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .ends_with(b"|new body"));
    let event = test.event("/upload").await;
    assert_eq!(event.upload_bytes, 13);
    assert_eq!(
        event.http.pipeline[0].script_log_id.as_deref(),
        Some("upload-1")
    );
    let terminal = test.get("/terminal").await;
    assert_eq!(terminal.status(), StatusCode::CREATED);
    assert_eq!(
        terminal.into_body().collect().await.unwrap().to_bytes(),
        "script terminal"
    );
    assert!(test.event("/terminal").await.upstream_local_port.is_none());

    let (plain, _) = test.dialer().connect("192.0.2.1", 80).await.unwrap();
    let mapped = send_h1(
        plain,
        Request::builder()
            .uri("/plaintext")
            .header(header::HOST, "inspect.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(
        mapped.into_body().collect().await.unwrap().to_bytes(),
        "local"
    );
    assert!(!test.event("/plaintext").await.http.mitm_decrypted);
    test.shut_down().await;
}

#[tokio::test]
async fn toggles_capture_for_new_http2_requests_on_the_same_connection() {
    let mut test = Fixture::new().await;
    let stream = test.tls("inspect.test", false, true).await;
    let (mut client, connection) =
        conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    for enabled in [false, true, false] {
        test.engine.set_capture_enabled(enabled);
        let body = Bytes::from(vec![b'q'; MAX_CAPTURED_BODY_BYTES + 5]);
        let response = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("https://inspect.test/capture")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .header(header::CONTENT_ENCODING, "identity")
                    .body(full(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let returned = response.into_body().collect().await.unwrap().to_bytes();
        assert!(returned.ends_with(&body));
        let event = test.event("/capture").await;
        let json = serde_json::to_value(&event).unwrap();
        assert!(json.get("capturedRequestBody").is_none());
        assert!(json.get("capturedResponseBody").is_none());
        assert_eq!(event.http.protocol_version, "HTTP/2");
        assert_eq!(event.http.request_body_size, Some(body.len() as u64));
        assert_eq!(
            event.http.request_content_type.as_deref(),
            Some("text/plain")
        );
        assert_eq!(
            event.http.request_content_encoding.as_deref(),
            Some("identity")
        );
        assert_eq!(event.http.response_body_size, Some(returned.len() as u64));
        assert_eq!(event.http.has_captured_request_body, enabled);
        assert_eq!(event.http.has_captured_response_body, enabled);
        assert!(event.http.timing_ttfb_ms.is_some());
        if enabled {
            let request = event.captured_request_body.unwrap();
            assert_eq!(request.bytes, &body[..MAX_CAPTURED_BODY_BYTES]);
            assert!(request.truncated);
            let response = event.captured_response_body.unwrap();
            assert_eq!(response.bytes, &returned[..MAX_CAPTURED_BODY_BYTES]);
            assert!(response.truncated);
        }
    }
    test.shut_down().await;
}

#[tokio::test]
async fn streams_websocket_sse_oversized_and_encoded_bodies() {
    let mut test = Fixture::new().await;
    let stream = test.tls("inspect.test", false, false).await;
    let (mut socket, response) =
        tokio_tungstenite::client_async("wss://inspect.test/socket", stream)
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("origin greeting")
    );
    socket.send(Message::text("client echo")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("client echo")
    );
    assert!(matches!(
        socket.next().await.unwrap().unwrap(),
        Message::Close(_)
    ));
    drop(socket);
    let event = test.event("/socket").await;
    assert_eq!(event.http.status_code, Some(101));
    assert!(event.upload_bytes > 0 && event.download_bytes > 0);

    test.engine.set_capture_enabled(true);
    let body = test
        .get("/large")
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(body.len(), 5 * 1024 * 1024);
    for (index, chunk) in body.chunks_exact(64 * 1024).enumerate() {
        assert!(chunk.iter().all(|byte| usize::from(*byte) == index));
    }
    let event = test.event("/large").await;
    assert_eq!(event.download_bytes as usize, body.len());
    assert_eq!(event.http.response_body_size, Some(body.len() as u64));
    assert!(event.http.has_captured_response_body);
    assert!(event.http.timing_ttfb_ms.is_some());
    let captured = event.captured_response_body.unwrap();
    assert_eq!(captured.bytes, &body[..MAX_CAPTURED_BODY_BYTES]);
    assert!(captured.truncated);
    assert_eq!(captured.total_bytes, body.len() as u64);
    assert_eq!(
        event.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::MatchedNoop
    );

    for path in ["/compressed", "/brotli"] {
        let stream = test.tls("inspect.test", false, false).await;
        let decoded = send_h1(
            stream,
            Request::builder()
                .uri(path)
                .header(header::HOST, "inspect.test")
                .header(header::ACCEPT_ENCODING, "br, zstd; q=1.0, gzip")
                .body(Bytes::new())
                .unwrap(),
        )
        .await;
        assert!(decoded.headers().get(header::CONTENT_ENCODING).is_none());
        assert!(decoded.headers().get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(decoded.headers()[header::CONTENT_LENGTH], "19");
        assert_eq!(
            decoded.into_body().collect().await.unwrap().to_bytes(),
            "decoded replacement"
        );
        assert_eq!(
            test.event(path).await.http.pipeline[0].outcome,
            HttpPipelineStepOutcome::Applied
        );
    }

    let bomb = test.get("/bomb").await;
    assert_eq!(bomb.headers()[header::CONTENT_ENCODING], "gzip");
    let bomb = bomb.into_body().collect().await.unwrap().to_bytes();
    assert!(bomb.len() < 256);
    assert_eq!(
        test.event("/bomb").await.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::MatchedNoop
    );

    let sse = timeout(Duration::from_secs(2), test.get("/sse"))
        .await
        .unwrap();
    assert_eq!(sse.status(), StatusCode::OK);
    assert!(!sse.headers().contains_key(header::CONTENT_LENGTH));
    let mut sse = sse.into_body();
    let event = timeout(Duration::from_secs(2), sse.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(event.into_data().unwrap(), "data: first\n\n");
    test.release_sse.notify_one();
    assert_eq!(sse.collect().await.unwrap().to_bytes(), "data: second\n\n");
    let event = test.event("/sse").await;
    assert!(!event.http.has_captured_response_body);
    assert!(event.captured_response_body.is_none());
    assert_eq!(
        event.http.response_body_size,
        Some(b"data: first\n\ndata: second\n\n".len() as u64)
    );
    let steps = event.http.pipeline;
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0].outcome, HttpPipelineStepOutcome::Applied);
    assert_eq!(steps[2].name, "sse-header-only");
    assert!(steps[1..]
        .iter()
        .all(|step| step.outcome == HttpPipelineStepOutcome::MatchedNoop));

    let empty = test.get("/empty").await;
    assert_eq!(empty.status(), StatusCode::NO_CONTENT);
    assert!(empty
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
    assert_eq!(
        test.event("/empty").await.http.pipeline[0].outcome,
        HttpPipelineStepOutcome::MatchedNoop
    );
    test.shut_down().await;
}

#[tokio::test]
async fn plaintext_rewrites_and_maps_without_mitm_includes() {
    let mut test = Fixture::new().await;
    let rules = r#"
[URL Rewrite]
/go$ /destination 302
[Map Local]
/raw$ data-type=text data=local
"#;
    test.engine.update_plan(plan(rules));
    let rewritten = test.get_plain("/go", "rewrite.test").await;
    assert_eq!(rewritten.status(), StatusCode::FOUND);
    assert_eq!(rewritten.headers()[header::LOCATION], "/destination");
    rewritten.into_body().collect().await.unwrap();
    assert!(test.event("/go").await.http.has_rewrite);

    let mapped = test.get_plain("/raw", "rewrite.test").await;
    assert_eq!(
        mapped.into_body().collect().await.unwrap().to_bytes(),
        "local"
    );
    let event = test.event("/raw").await;
    assert!(!event.http.mitm_decrypted && event.http.has_map_local);

    test.engine
        .update_plan(plan(&format!("[MITM]\nhostname=-excluded.test\n{rules}")));
    let untouched = test.get_plain("/raw", "excluded.test").await;
    assert_eq!(
        untouched.into_body().collect().await.unwrap().to_bytes(),
        "raw origin"
    );
    assert!(test.event("/raw").await.http.pipeline.is_empty());
    let untouched = test.get_plain("/go", "excluded.test").await;
    assert_eq!(untouched.status(), StatusCode::OK);
    untouched.into_body().collect().await.unwrap();
    assert!(test.event("/go").await.http.pipeline.is_empty());
    test.shut_down().await;
}

#[tokio::test]
async fn rejects_conflicting_authorities_and_uses_client_sni_until_an_origin_rewrite() {
    let test = Fixture::new().await;
    for (uri, host) in [
        ("http://inspect.test/raw", "different.test"),
        ("http://inspect.test:81/raw", "inspect.test"),
    ] {
        assert_eq!(
            test.get_plain(uri, host).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert!(test.upstream_sources.lock().is_empty());
    let acceptable = test
        .get_plain("http://INSPECT.test:80/plaintext", "inspect.test")
        .await;
    assert_eq!(
        acceptable.into_body().collect().await.unwrap().to_bytes(),
        "local"
    );

    let stream = test.tls("inspect.test", false, false).await;
    let alias = send_h1(
        stream,
        Request::builder()
            .uri("/origin")
            .header(header::HOST, "alias.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(
        alias.into_body().collect().await.unwrap().to_bytes(),
        "alias.test|/origin||||"
    );
    let changed = test.get("/old").await;
    changed.into_body().collect().await.unwrap();
    assert_eq!(
        &*test.upstream_sni.lock(),
        &["inspect.test", "rewritten.test"]
    );

    let stream = test.tls("inspect.test", false, true).await;
    let (mut h2, connection) = conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    for (host, status) in [
        ("inspect.test:443", StatusCode::ACCEPTED),
        ("different.test", StatusCode::BAD_REQUEST),
    ] {
        let response = h2
            .send_request(
                Request::builder()
                    .uri("https://INSPECT.test/local")
                    .header(header::HOST, host)
                    .body(full(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.into_body().collect().await.unwrap();
    }
    test.shut_down().await;
}

#[tokio::test]
async fn normalizes_transformed_response_framing_for_http1_and_http2() {
    const HEADERS: &str = r#"{'Connection': 'X-Hop', 'X-Hop': 'remove', 'Transfer-Encoding': 'bogus', 'Content-Length': '999', 'Trailer': 'X-Trailer'}"#;
    let test = Fixture::with_scripts(Some(BTreeMap::from([
        ("terminal.js".into(), format!(
            "$done({{response: {{status: $request.url.endsWith('/terminal-empty') ? 304 : 201, headers: {HEADERS}, body: 'script'}}}});"
        )),
        ("modify.js".into(), format!(
            "$done({{status: $request.url.endsWith('/modify-empty') ? 204 : 200, headers: {HEADERS}, body: 'edited'}});"
        )),
        ("buffered.js".into(), format!(
            "if ($response.body !== 'buffered') throw Error('missing body'); $done({{headers: {HEADERS}}});"
        )),
    ]))).await;
    test.engine.update_plan(plan(r#"
[MITM]
hostname=inspect.test
skip-server-cert-verify=true
h2=true
[Map Local]
/map$ data-type=text data=mapped header="Connection: X-Hop|X-Hop: remove|Transfer-Encoding: bogus|Content-Length: 999|Trailer: X-Trailer"
/map-empty$ data-type=text data=mapped status-code=204 header="Content-Length: 999"
[Header Rewrite]
http-response /framed$ header-add Connection X-Hop
http-response /framed$ header-add X-Hop remove
http-response /framed$ header-add Transfer-Encoding bogus
http-response /framed$ header-replace Content-Length 999
[Script]
terminal = type=http-request, pattern=/terminal(-empty)?$, script-path=terminal.js
modify = type=http-response, pattern=/modify(-empty)?$, script-path=modify.js
buffered = type=http-response, pattern=/buffered$, script-path=buffered.js, requires-body=true
"#));
    let stream = test.tls("inspect.test", false, true).await;
    let (mut h2, connection) = conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);

    for (path, status, expected_body) in [
        ("/map", StatusCode::OK, Some("mapped")),
        ("/map-empty", StatusCode::NO_CONTENT, None),
        ("/framed", StatusCode::OK, Some("inspect.test|/framed||||")),
        ("/buffered", StatusCode::OK, Some("buffered")),
        #[cfg(feature = "quickjs")]
        ("/terminal", StatusCode::CREATED, Some("script")),
        #[cfg(feature = "quickjs")]
        ("/terminal-empty", StatusCode::NOT_MODIFIED, None),
        #[cfg(feature = "quickjs")]
        ("/modify", StatusCode::OK, Some("edited")),
        #[cfg(feature = "quickjs")]
        ("/modify-empty", StatusCode::NO_CONTENT, None),
    ] {
        let responses = [
            test.get(path).await,
            h2.send_request(
                Request::builder()
                    .uri(format!("https://inspect.test{path}"))
                    .body(full(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap(),
        ];
        for response in responses {
            assert_eq!(response.status(), status, "{path}");
            for name in ["connection", "x-hop", "transfer-encoding", "trailer"] {
                assert!(!response.headers().contains_key(name), "{path}: {name}");
            }
            let length = response
                .headers()
                .get(header::CONTENT_LENGTH)
                .map(|value| value.to_str().unwrap().parse::<usize>().unwrap());
            assert_eq!(length, expected_body.map(str::len), "{path}");
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected_body.unwrap_or_default(),
                "{path}"
            );
        }
    }
    test.shut_down().await;
}

#[tokio::test]
async fn enforces_socks5_policy_tls_trust_sni_exclusions_and_http2_hop_headers() {
    let mut test = Fixture::new().await;
    let stream = test.tls("excluded.test", true, false).await;
    let raw = send_h1(
        stream,
        Request::builder()
            .uri("/raw")
            .header(header::HOST, "excluded.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(
        raw.into_body().collect().await.unwrap().to_bytes(),
        "raw origin"
    );
    assert!(test.events.try_recv().is_err());

    let (stream, _) = test.dialer().connect("inspect.test", 80).await.unwrap();
    let plain_excluded = send_h1(
        stream,
        Request::builder()
            .uri("http://excluded.test/raw")
            .header(header::HOST, "excluded.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(
        plain_excluded
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
        "raw origin"
    );
    assert!(test.event("/raw").await.http.pipeline.is_empty());

    let mut bad = test.inwards.clone();
    bad.password = Zeroizing::new("wrong password".to_string());
    let bad = Socks5UpstreamDialer::new(test.engine.listen_addr(), bad).unwrap();
    assert!(matches!(
        bad.connect("inspect.test", 443).await,
        Err(UpstreamDialError::AuthenticationFailed)
    ));
    assert!(matches!(
        test.dialer().connect("inspect.test", 9999).await,
        Err(UpstreamDialError::PolicyRejected)
    ));
    assert!(matches!(
        test.dialer()
            .connect("inspect.test", test.engine.listen_addr().port())
            .await,
        Err(UpstreamDialError::PolicyRejected)
    ));

    for host in ["policy.test", "disconnect.test"] {
        let (stream, _) = test.dialer().connect(host, 80).await.unwrap();
        let denied = send_h1(
            stream,
            Request::builder()
                .uri("/policy")
                .header(header::HOST, host)
                .body(Bytes::new())
                .unwrap(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(test.event("/policy").await.policy_rejected);
    }

    let tls = test.tls("inspect.test", false, true).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut h2, connection) = conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    let h2 = h2
        .send_request(
            Request::builder()
                .uri("https://inspect.test/h2")
                .body(full(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2.version(), Version::HTTP_2);
    for name in [
        "connection",
        "x-hop",
        "keep-alive",
        "upgrade",
        "transfer-encoding",
    ] {
        assert!(!h2.headers().contains_key(name));
    }
    h2.into_body().collect().await.unwrap();
    assert_eq!(test.event("/h2").await.http.protocol_version, "HTTP/2");

    test.engine.update_plan(plan(&PROFILE.replace(
        "skip-server-cert-verify=true",
        "skip-server-cert-verify=false",
    )));
    assert_eq!(test.get("/origin").await.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(test.get("/local").await.status(), StatusCode::ACCEPTED);
    test.shut_down().await;
}

#[tokio::test]
async fn mitm_ssrf_guard_blocks_header_rewrite_and_hot_updates_blocked_endpoints() {
    let root_dir = tempfile::tempdir().unwrap();
    let proxy_root = Arc::new(CaManager::new(root_dir.path().join("proxy")));
    let origin_root = Arc::new(CaManager::new(root_dir.path().join("origin")));
    origin_root.ensure_or_load().unwrap();
    let release_sse = Arc::new(Notify::new());
    let upstream_sni = Arc::new(Mutex::new(Vec::new()));
    let (https, https_task) = start_origin(
        Some(Arc::clone(&origin_root)),
        Arc::clone(&release_sse),
        Arc::clone(&upstream_sni),
    )
    .await;
    let (http, http_task) =
        start_origin(None, Arc::clone(&release_sse), Arc::clone(&upstream_sni)).await;
    let credentials = MitmCredentials::generate().unwrap();
    let (upstream, _, upstream_task) = start_upstream(credentials.clone(), https, http).await;
    let inwards = MitmCredentials::generate().unwrap();

    let ssrf_profile = r#"
[MITM]
enable = true
hostname = inspect.test
skip-server-cert-verify = true

[URL Rewrite]
^https://inspect\.test/ssrf-loopback$ http://127.0.0.1:8443/api/v1/status header
^https://inspect\.test/ssrf-meta$ http://169.254.169.254/latest/meta-data/ header
^https://inspect\.test/ssrf-hostip$ http://203.0.113.55:443/panel header
"#;

    let (sink, mut rx) = mpsc::unbounded_channel();
    let engine = MitmEngineHandle::start(MitmEngineOptions {
        plan: plan(ssrf_profile),
        ca: Arc::clone(&proxy_root),
        listen_credentials: inwards.clone(),
        upstream_socks5_addr: upstream,
        upstream_credentials: credentials,
        blocked_loop_ports: vec![9999],
        blocked_ips: vec!["203.0.113.55".parse().unwrap()],
        enforce_ssrf_guard: true,
        script_executor: Arc::new(Scripts),
        event_sink: Arc::new(Sink(sink)),
    })
    .await
    .unwrap();
    let dialer = Socks5UpstreamDialer::new(engine.listen_addr(), inwards).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(proxy_root.cert_der().unwrap()).unwrap();
    let mut tls_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_cfg = Arc::new(tls_cfg);

    // Header URL rewrites targeting loopback, cloud metadata, or host blocked IP must return 403!
    for path in ["/ssrf-loopback", "/ssrf-meta", "/ssrf-hostip"] {
        let (stream, _) = dialer.connect("inspect.test", 443).await.unwrap();
        let tls = TlsConnector::from(Arc::clone(&tls_cfg))
            .connect(ServerName::try_from("inspect.test").unwrap(), stream)
            .await
            .unwrap();
        let resp = send_h1(
            tls,
            Request::builder()
                .uri(path)
                .header(header::HOST, "inspect.test")
                .body(Bytes::new())
                .unwrap(),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "SSRF header rewrite {path} must return 403"
        );
        let ev = rx.recv().await.unwrap();
        assert!(
            ev.policy_rejected,
            "event for {path} must set policy_rejected"
        );
    }

    // Dynamic hot-update of extra blocked internal ports and host IPs takes effect immediately.
    // Public :443 stays allowed on non-host domains while host IP :443 is rejected.
    assert!(matches!(dialer.connect("inspect.test", 18443).await, Ok(_)));
    let control = engine.control_handle();
    control.set_extra_blocked_endpoints(vec![18443], vec!["198.51.100.77".parse().unwrap()]);
    assert!(matches!(
        dialer.connect("inspect.test", 18443).await,
        Err(UpstreamDialError::PolicyRejected)
    ));
    assert!(matches!(
        dialer.connect("198.51.100.77", 443).await,
        Err(UpstreamDialError::PolicyRejected)
    ));
    assert!(matches!(dialer.connect("inspect.test", 443).await, Ok(_)));

    engine.shutdown().await;
    https_task.abort();
    http_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn linux_server_mitm_normal_traffic_avoids_host_dns_and_allows_public_443() {
    struct RemoteRewriteScripts;

    impl ScriptExecutor for RemoteRewriteScripts {
        fn execute_http_request<'a>(
            &'a self,
            script: &'a ScriptEntry,
            _request: ScriptRequest,
        ) -> ScriptFuture<'a, ScriptRequestResult> {
            Box::pin(async move {
                match script.name.as_str() {
                    "remote-nx" => Ok(ScriptRequestResult {
                        url: Some("https://nonexistent.invalid/secret".into()),
                        ..ScriptRequestResult::default()
                    }),
                    "remote-rfc1918" => Ok(ScriptRequestResult {
                        url: Some("http://10.0.0.5/internal".into()),
                        ..ScriptRequestResult::default()
                    }),
                    other => panic!("unexpected script {other}"),
                }
            })
        }

        fn execute_http_response<'a>(
            &'a self,
            _script: &'a ScriptEntry,
            _request: ScriptRequest,
            _response: ScriptResponse,
        ) -> ScriptFuture<'a, ScriptResponseResult> {
            Box::pin(async { Ok(ScriptResponseResult::default()) })
        }
    }

    let root_dir = tempfile::tempdir().unwrap();
    let proxy_root = Arc::new(CaManager::new(root_dir.path().join("proxy")));
    let origin_root = Arc::new(CaManager::new(root_dir.path().join("origin")));
    origin_root.ensure_or_load().unwrap();
    let release_sse = Arc::new(Notify::new());
    let upstream_sni = Arc::new(Mutex::new(Vec::new()));
    let (https, https_task) = start_origin(
        Some(Arc::clone(&origin_root)),
        Arc::clone(&release_sse),
        Arc::clone(&upstream_sni),
    )
    .await;
    let (http, http_task) =
        start_origin(None, Arc::clone(&release_sse), Arc::clone(&upstream_sni)).await;
    let credentials = MitmCredentials::generate().unwrap();
    let (upstream, _, upstream_task) = start_upstream(credentials.clone(), https, http).await;
    let inwards = MitmCredentials::generate().unwrap();

    let profile = r#"
[MITM]
enable = true
hostname = inspect.test
skip-server-cert-verify = true

[Script]
remote-nx = type=http-request, pattern=^https://inspect\.test/remote-nx$, script-path=https://cdn.example.com/nx.js
remote-rfc1918 = type=http-request, pattern=^https://inspect\.test/remote-rfc1918$, script-path=https://cdn.example.com/rfc1918.js
"#;

    let (sink, mut rx) = mpsc::unbounded_channel();
    // Simulate Linux Server where WebUI binds `:443` on host IP `93.184.216.34`:
    // ONLY internal anti-loop ports (`19090`, `6154`, `1053`) are in blocked_loop_ports,
    // while `93.184.216.34` is in `blocked_ips` (blocking host :443 without breaking public :443).
    let engine = MitmEngineHandle::start(MitmEngineOptions {
        plan: plan(profile),
        ca: Arc::clone(&proxy_root),
        listen_credentials: inwards.clone(),
        upstream_socks5_addr: upstream,
        upstream_credentials: credentials,
        blocked_loop_ports: vec![19090, 6154, 1053],
        blocked_ips: vec!["93.184.216.34".parse().unwrap()],
        enforce_ssrf_guard: true,
        script_executor: Arc::new(RemoteRewriteScripts),
        event_sink: Arc::new(Sink(sink)),
    })
    .await
    .unwrap();
    let dialer = Socks5UpstreamDialer::new(engine.listen_addr(), inwards).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(proxy_root.cert_der().unwrap()).unwrap();
    let mut tls_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_cfg = Arc::new(tls_cfg);

    // 1. Normal unrewritten HTTPS MITM on :443 succeeds with ZERO host OS DNS lookups!
    let (stream, _) = dialer.connect("inspect.test", 443).await.unwrap();
    let tls = TlsConnector::from(Arc::clone(&tls_cfg))
        .connect(ServerName::try_from("inspect.test").unwrap(), stream)
        .await
        .unwrap();
    let ok_resp = send_h1(
        tls,
        Request::builder()
            .uri("/origin")
            .header(header::HOST, "inspect.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let _ = rx.recv().await.unwrap();
    assert_eq!(
        engine.dns_lookup_count(),
        0,
        "normal unrewritten MITM on Linux Server must perform ZERO host DNS lookups"
    );

    // 2. Host IP on :443 (and IPv4-mapped form) is still blocked by `blocked_ips`.
    for host in ["93.184.216.34", "::ffff:93.184.216.34", "0.0.0.0", "::"] {
        assert!(
            matches!(
                dialer.connect(host, 443).await,
                Err(UpstreamDialError::PolicyRejected)
            ),
            "{host}:443 must be rejected"
        );
    }

    // 3. Remote script cross-origin rewrite to unresolvable domain fails closed with 403!
    let (stream, _) = dialer.connect("inspect.test", 443).await.unwrap();
    let tls = TlsConnector::from(Arc::clone(&tls_cfg))
        .connect(ServerName::try_from("inspect.test").unwrap(), stream)
        .await
        .unwrap();
    let nx_resp = send_h1(
        tls,
        Request::builder()
            .uri("/remote-nx")
            .header(header::HOST, "inspect.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(nx_resp.status(), StatusCode::FORBIDDEN);
    let ev = rx.recv().await.unwrap();
    assert!(ev.policy_rejected);
    assert!(
        engine.dns_lookup_count() >= 1,
        "cross-origin remote script rewrite must resolve & fail-closed"
    );

    // 4. Remote script cross-origin rewrite to RFC1918 literal is rejected in pipeline (never hits 10.0.0.5).
    let (stream, _) = dialer.connect("inspect.test", 443).await.unwrap();
    let tls = TlsConnector::from(Arc::clone(&tls_cfg))
        .connect(ServerName::try_from("inspect.test").unwrap(), stream)
        .await
        .unwrap();
    let rfc_resp = send_h1(
        tls,
        Request::builder()
            .uri("/remote-rfc1918")
            .header(header::HOST, "inspect.test")
            .body(Bytes::new())
            .unwrap(),
    )
    .await;
    assert_eq!(rfc_resp.status(), StatusCode::OK);
    let ev = rx.recv().await.unwrap();
    assert!(ev.http.rewritten_url.is_none());
    assert!(ev
        .http
        .pipeline
        .iter()
        .any(|step| step.summary.contains("Invalid or blocked script URL")));

    engine.shutdown().await;
    https_task.abort();
    http_task.abort();
    upstream_task.abort();
}
