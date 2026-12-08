#![cfg(feature = "quickjs")]

use bytes::Bytes;
use http::{header, HeaderMap, Method, StatusCode};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use surge_conf::ScriptEntry;
use surge_mitm::{
    MitmCredentials, PersistentStore, QuickJsExecutor, ScriptExecutor, ScriptLogStore,
    ScriptNotificationRecord, ScriptNotificationSink, ScriptRequest, ScriptResponse,
    ScriptRunOutcome, Socks5UpstreamDialer,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[derive(Default)]
struct Notifications(Mutex<Vec<ScriptNotificationRecord>>);

impl ScriptNotificationSink for Notifications {
    fn on_script_notification(
        &self,
        name: &str,
        notification: &ScriptNotificationRecord,
        _: chrono::DateTime<chrono::Utc>,
    ) {
        assert_eq!(name, "test");
        self.0.lock().unwrap().push(notification.clone());
    }
}

fn executor(
    root: &std::path::Path,
    address: std::net::SocketAddr,
    credentials: MitmCredentials,
    notifications: Option<Arc<dyn ScriptNotificationSink>>,
) -> (QuickJsExecutor, Arc<ScriptLogStore>, Arc<PersistentStore>) {
    let store = Arc::new(PersistentStore::open(root).unwrap());
    let logs = Arc::new(ScriptLogStore::default());
    let executor = QuickJsExecutor::new(
        BTreeMap::new(),
        store.clone(),
        logs.clone(),
        notifications,
        Socks5UpstreamDialer::new(address, credentials).unwrap(),
        vec![19090],
    )
    .unwrap();
    (executor, logs, store)
}

fn load(executor: &QuickJsExecutor, source: &str) -> ScriptEntry {
    executor.update_sources(BTreeMap::from([("test.js".into(), source.into())]));
    ScriptEntry {
        name: "test".into(),
        script_path: "test.js".into(),
        timeout_secs: Some(1),
        argument: Some("world".into()),
        ..ScriptEntry::default()
    }
}

fn request() -> ScriptRequest {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        "Bearer sensitive-header".parse().unwrap(),
    );
    ScriptRequest {
        request_id: "request-1".into(),
        method: Method::POST,
        url: "https://example.com/start?token=query-secret"
            .parse()
            .unwrap(),
        headers,
        body: Some(Bytes::from_static(b"initial")),
    }
}

#[tokio::test]
async fn request_response_and_synthetic_results_with_surge_globals() {
    let root = tempfile::tempdir().unwrap();
    let notifications = Arc::new(Notifications::default());
    let (executor, logs, store) = executor(
        root.path(),
        "127.0.0.1:9".parse().unwrap(),
        MitmCredentials::generate().unwrap(),
        Some(notifications.clone()),
    );
    let script = load(
        &executor,
        r#"
        if ($request.id !== 'request-1' || $request.method !== 'POST'
            || $request.body !== 'initial' || $request.bodyBytes !== undefined
            || $argument !== 'world' || $script.type !== 'http-request'
            || $environment['surge-version'] !== '5.0.0' || typeof $response !== 'undefined'
            || typeof std !== 'undefined' || typeof os !== 'undefined' || typeof loadScript !== 'undefined'
            || typeof Atomics !== 'undefined' || typeof SharedArrayBuffer !== 'undefined')
            throw Error('unexpected globals');
        if (!$persistentStore.write('store-secret', 'key')) throw Error('store write failed');
        console.info('hello', $argument);
        console.warn($persistentStore.read('key'));
        console.log($request.headers.authorization);
        console.log($request.url);
        console.error('Set-Cookie: cookie-secret');
        $notification.post('Title', 'Subtitle', 'Bearer notification-secret');
        $done({ url: 'https://example.com/next', method: 'PATCH', headers: { 'x-test': 'yes' }, body: 'change' });
        while (true) {}
    "#,
    );
    let result = executor
        .execute_http_request(&script, request())
        .await
        .unwrap();
    assert_eq!(result.method, Some(Method::PATCH));
    assert_eq!(result.url.as_deref(), Some("https://example.com/next"));
    assert_eq!(result.headers.unwrap()["x-test"], "yes");
    assert_eq!(result.body.unwrap(), "change");
    let snapshot = logs.snapshot(Some("test"));
    let serialized = serde_json::to_string(&snapshot).unwrap();
    assert!(serialized.contains("hello world"));
    for secret in [
        "sensitive-header",
        "query-secret",
        "cookie-secret",
        "store-secret",
        "notification-secret",
    ] {
        assert!(!serialized.contains(secret), "{secret}");
    }
    assert_eq!(snapshot.entries[0].request_id.as_deref(), Some("request-1"));
    assert_eq!(snapshot.entries[0].outcome, ScriptRunOutcome::Ok);
    assert!(snapshot.entries[0].modified);
    assert_eq!(notifications.0.lock().unwrap()[0].body, "Bearer <redacted>");
    assert_eq!(
        PersistentStore::open(root.path())
            .unwrap()
            .read("key")
            .as_deref(),
        Some("store-secret")
    );
    assert_eq!(store.list_entries()[0].value_preview, "<redacted>");

    for status in ["201", "'HTTP/1.1 201 Created'"] {
        let script = load(&executor, &format!(
            "$done({{ response: {{status: {status}, headers: {{'x-short': 'yes'}}, body: 'local'}} }});"
        ));
        let response = executor
            .execute_http_request(&script, request())
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()["x-short"], "yes");
        assert_eq!(response.body(), "local");
    }
    for done in ["$done()", "$done({})", "$done(undefined)"] {
        let script = load(&executor, done);
        let result = executor
            .execute_http_request(&script, request())
            .await
            .unwrap();
        assert!(result.body.is_none() && result.response.is_none() && result.url.is_none());
    }

    let mut script = load(
        &executor,
        r#"
        if ($script.type !== 'http-response' || $response.status !== 200
            || !$request.bodyBytes || $request.bodyBytes[0] !== 105
            || $response.body !== undefined || $response.bodyBytes[1] !== 255)
            throw Error('unexpected binary input');
        Promise.resolve().then(() => $done({
            status: 'HTTP/1.1 202 Accepted', headers: {'X-Binary': ['one', 'two']},
            body: new Uint8Array([254, 0, 128]).subarray(1)
        }));
    "#,
    );
    script.binary_body_mode = true;
    let response = ScriptResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Some(Bytes::from_static(&[0x00, 0xff])),
    };
    let result = executor
        .execute_http_response(&script, request(), response.clone())
        .await
        .unwrap();
    assert_eq!(result.status, Some(StatusCode::ACCEPTED));
    assert_eq!(
        result.headers.unwrap().get_all("x-binary").iter().count(),
        2
    );
    assert_eq!(result.body.unwrap().as_ref(), &[0, 128]);
    let script = load(&executor, "$done({});");
    let result = executor
        .execute_http_response(&script, request(), response)
        .await
        .unwrap();
    assert!(result.status.is_none() && result.headers.is_none() && result.body.is_none());
}

#[tokio::test]
async fn rejects_nonfinal_script_response_statuses() {
    let root = tempfile::tempdir().unwrap();
    let (executor, logs, _) = executor(
        root.path(),
        "127.0.0.1:9".parse().unwrap(),
        MitmCredentials::generate().unwrap(),
        None,
    );
    for status in ["100", "'HTTP/1.1 101 Switching Protocols'", "199", "600"] {
        let source = format!("$done({{response: {{status: {status}}}}});");
        let script = load(&executor, &source);
        assert!(
            executor
                .execute_http_request(&script, request())
                .await
                .is_err(),
            "{status}"
        );
        let source = format!("$done({{status: {status}}});");
        let script = load(&executor, &source);
        let response = ScriptResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: None,
        };
        assert!(
            executor
                .execute_http_response(&script, request(), response)
                .await
                .is_err(),
            "{status}"
        );
    }
    assert_eq!(logs.snapshot(None).error_count, 8);
}

#[tokio::test]
async fn terminates_spin_allocation_and_exceptions_without_reusing_context() {
    let root = tempfile::tempdir().unwrap();
    let (executor, logs, _) = executor(
        root.path(),
        "127.0.0.1:9".parse().unwrap(),
        MitmCredentials::generate().unwrap(),
        None,
    );
    let start = Instant::now();
    for (source, expected) in [
        ("while (true) {}", ScriptRunOutcome::Timeout),
        (
            "Promise.resolve().then(function spin(){ Promise.resolve().then(spin) });",
            ScriptRunOutcome::Timeout,
        ),
        (
            "new Uint8Array(48 * 1024 * 1024); $done();",
            ScriptRunOutcome::Error,
        ),
        (
            "throw new Error('secret-error-text');",
            ScriptRunOutcome::Error,
        ),
        ("syntax !!!", ScriptRunOutcome::Error),
        ("console.log('no completion');", ScriptRunOutcome::Error),
    ] {
        let script = load(&executor, source);
        assert!(
            executor
                .execute_http_request(&script, request())
                .await
                .is_err(),
            "{source}"
        );
        assert_eq!(logs.snapshot(None).entries[0].outcome, expected, "{source}");
    }
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(!serde_json::to_string(&logs.snapshot(None))
        .unwrap()
        .contains("secret-error-text"));
    let script = load(&executor, "$done({body: 'healthy'});");
    assert_eq!(
        executor
            .execute_http_request(&script, request())
            .await
            .unwrap()
            .body
            .unwrap(),
        "healthy"
    );
}

#[tokio::test]
async fn http_client_pins_public_addresses_and_bounds_calls_and_redirects() {
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let credentials = MitmCredentials::generate().unwrap();
    let (executor, logs, _) = executor(
        root.path(),
        listener.local_addr().unwrap(),
        credentials.clone(),
        None,
    );
    let server = tokio::spawn(async move {
        for expected in ["POST /start", "GET /redirect", "GET /oversize"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            stream.write_all(&[5, 2]).await.unwrap();
            let mut auth = [0; 2];
            stream.read_exact(&mut auth).await.unwrap();
            let mut user = vec![0; auth[1] as usize];
            stream.read_exact(&mut user).await.unwrap();
            let mut password = vec![0; stream.read_u8().await.unwrap() as usize];
            stream.read_exact(&mut password).await.unwrap();
            assert_eq!(user, credentials.username.as_bytes());
            assert_eq!(password, credentials.password.as_bytes());
            stream.write_all(&[1, 0]).await.unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 1, 1, 1, 1, 0, 80]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut received = Vec::new();
            while !received.ends_with(b"\r\n\r\n") {
                received.push(stream.read_u8().await.unwrap());
            }
            let text = String::from_utf8(received).unwrap();
            assert!(text.starts_with(expected));
            assert!(text.to_ascii_lowercase().contains("host: 1.1.1.1"));
            match expected {
                "POST /start" => {
                    let mut body = [0; 4];
                    stream.read_exact(&mut body).await.unwrap();
                    assert_eq!(&body, b"test");
                    assert!(text.to_ascii_lowercase().contains("x-custom: value"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Reply: yes\r\n\r\nok").await.unwrap();
                }
                "GET /redirect" => stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://192.168.0.42/\r\nContent-Length: 0\r\n\r\n",
                ).await.unwrap(),
                _ => {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n").await.unwrap();
                    stream.write_all(&vec![b'x'; 2097153]).await.unwrap();
                }
            }
        }
    });
    let mut script = load(
        &executor,
        r#"
        $httpClient.post({url:'http://1.1.1.1/start', headers:{'X-Custom':'value'}, body:'test',timeout:2},
            (error, response, data) => {
                if (error || response.status !== 200 || response.statusCode !== 200
                    || response.headers['x-reply'] !== 'yes' || data !== 'ok') throw Error('unexpected HTTP reply');
                const urls = [
                    'http://1.1.1.1/redirect', 'http://1.1.1.1/oversize',
                    'http://127.0.0.1/', 'http://192.168.1.1/', 'http://169.254.169.254/',
                    'http://100.64.0.1/', 'http://1.1.1.1:19090/'
                ];
                let blocked = 0;
                for (const url of urls) $httpClient.get(url, (error, response, data) => {
                    if (!error || response !== null || data !== null) throw Error('request escaped guard');
                    if (++blocked === 7) {
                        $httpClient.get('http://1.1.1.1/', error => {
                            if (!error.includes('call limit')) throw Error('missing rate limit');
                            $done({ body: 'blocked and limited' });
                        });
                    }
                });
            });
    "#,
    );
    script.timeout_secs = Some(5);
    let result = executor
        .execute_http_request(&script, request())
        .await
        .unwrap();
    assert_eq!(result.body.unwrap(), "blocked and limited");
    assert_eq!(logs.snapshot(None).error_count, 0);
    server.await.unwrap();
}

#[test]
fn persistent_store_enforces_all_limits_across_reloads() {
    let root = tempfile::tempdir().unwrap();
    let store = PersistentStore::open(root.path()).unwrap();
    let maximum = "v".repeat(64 * 1024);
    for i in 0..63 {
        assert!(store.write(&maximum, &i.to_string()));
    }
    assert!(!store.write(&maximum, "one-too-many-bytes"));
    assert!(!store.write(&format!("{maximum}v"), "oversize"));
    let store = PersistentStore::open(root.path()).unwrap();
    assert_eq!(store.list_entries().len(), 63);
    assert_eq!(store.read("62"), Some(maximum));
    store.clear().unwrap();
    for i in 0..1024 {
        assert!(store.write("v", &i.to_string()));
    }
    assert!(!store.write("overflow", "1024"));
    assert!(store.write("replace", "1023"));
    assert!(store.delete("1023").unwrap());
    assert!(!store.delete("1023").unwrap());
    let store = PersistentStore::open(root.path()).unwrap();
    assert_eq!(store.list_entries().len(), 1023);
}
