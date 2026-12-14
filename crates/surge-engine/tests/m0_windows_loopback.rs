use anyhow::Context;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};
use surge_conf::parse_surge_conf;
use surge_engine::{
    compile_to_singbox, telemetry::ClashConnectionsFrame, CompileOptions, CompileTarget,
    TelemetryStore,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout, timeout_at, Instant},
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PROFILE: &str = include_str!("fixtures/m0/baseline.conf");
const MODULE: &str = include_str!("fixtures/m0/override.sgmodule");
const HTTP_OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n";

#[tokio::test]
#[ignore = "requires a local sing-box binary selected with M0_SING_BOX"]
async fn m0_desktop_sing_box_routes_and_resolves_through_loopback() {
    timeout(Duration::from_secs(25), exercise_loopback())
        .await
        .expect("sing-box loopback scenario timed out")
        .unwrap();
}

async fn exercise_loopback() -> anyhow::Result<()> {
    let binary = std::fs::canonicalize(std::env::var_os("M0_SING_BOX").expect("set M0_SING_BOX"))?;
    let directory = tempfile::Builder::new()
        .prefix("surge-m0-loopback-")
        .tempdir()?;
    let config_file = directory.path().join("config.json");
    let origin = TcpListener::bind((LOOPBACK, 0)).await?;
    let relay = TcpListener::bind((LOOPBACK, 0)).await?;
    let dns = UdpSocket::bind((LOOPBACK, 0)).await?;
    let dns_target = UdpSocket::bind((LOOPBACK, 0)).await?;
    let dns_port = dns.local_addr()?.port();
    let target_port = dns_target.local_addr()?.port();
    let mut doh = TcpListener::bind((LOOPBACK, 0)).await?;
    while [dns_port, target_port].contains(&doh.local_addr()?.port()) {
        doh = TcpListener::bind((LOOPBACK, 0)).await?;
    }
    let doh_port = doh.local_addr()?.port();
    let probe = TcpListener::bind((LOOPBACK, 0)).await?;
    let mixed = TcpListener::bind((LOOPBACK, 0)).await?;
    let controller = TcpListener::bind((LOOPBACK, 0)).await?;
    let mixed_addr = mixed.local_addr()?;
    let controller_addr = controller.local_addr()?;
    let origin_port = origin.local_addr()?.port();

    let profile = PROFILE
        .replace(
            "127.0.0.1, 47201",
            &format!("127.0.0.1, {}", relay.local_addr()?.port()),
        )
        .replace("127.0.0.1:47202", &format!("127.0.0.1:{doh_port}"))
        .replace("127.0.0.1:47203", &probe.local_addr()?.to_string());
    let mut config = parse_surge_conf(&profile);
    config.apply_sgmodule(
        MODULE,
        &BTreeMap::from([("host".into(), "module.m0.test".into())]),
    );
    let mut plan = compile_to_singbox(
        &config,
        &CompileOptions {
            target: CompileTarget::Desktop,
            mixed_port: mixed_addr.port(),
            socks_port: None,
            controller_addr: controller_addr.to_string(),
            controller_secret: "m0-loopback-only".into(),
            tun_enabled: false,
            ..CompileOptions::default()
        },
    )
    .config_json;
    let servers = plan["dns"]["servers"].as_array_mut().unwrap();
    assert_eq!(servers.len(), 3);
    for (server, kind, tag, port) in [
        (&servers[0], "udp", "dns-local", 53),
        (&servers[1], "https", "dns-remote", doh_port),
    ] {
        assert_eq!(server["type"], kind);
        assert_eq!(server["tag"], tag);
        assert_eq!(server["server"], LOOPBACK.to_string());
        assert_eq!(server["server_port"], port);
    }
    assert_eq!(servers[2]["type"], "hosts");
    assert_eq!(servers[2]["tag"], "dns-hosts");
    // The compiler fixes the profile's UDP resolver port to 53.
    servers[0]["server_port"] = Value::from(dns_port);
    assert_eq!(plan["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(plan["inbounds"][0]["type"], "mixed");
    assert_eq!(plan["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(plan["inbounds"][0]["set_system_proxy"], false);
    assert!(plan["route"].get("rule_set").is_none());
    std::fs::write(&config_file, serde_json::to_vec(&plan)?)?;

    // Declare both process guards after the directory so they wait for exit before it is removed.
    let mut check = SingBoxProcess::spawn(&binary, &config_file, "check")?;
    let status = loop {
        if let Some(status) = check.child.try_wait()? {
            break status;
        }
        sleep(Duration::from_millis(10)).await;
    };
    anyhow::ensure!(status.success(), "sing-box check exited with {status}");
    check.finish()?;
    drop((mixed, controller)); // Release only the two ports sing-box must bind.
    let mut run = SingBoxProcess::spawn(&binary, &config_file, "run")?;
    let controller_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let connections_url = format!("http://{controller_addr}/connections");
    let deadline = Instant::now() + Duration::from_secs(10);
    timeout_at(deadline, async {
        loop {
            run.ensure_running()?;
            if controller_client
                .get(&connections_url)
                .bearer_auth("m0-loopback-only")
                .timeout(Duration::from_secs(1))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                return run.ensure_running();
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .context("Clash controller did not become ready within 10 seconds")??;

    let request_store = TelemetryStore::new();
    for (host, line, source) in [
        ("direct.m0.test", 29, "profile"),
        ("module.m0.test", 6, "module:M0 Module"),
    ] {
        let (mut client, (origin_socket, _)) =
            tokio::try_join!(http_request(mixed_addr, host, origin_port), origin.accept(),)?;
        let mut origin_socket = BufReader::new(origin_socket);
        assert!(read_headers(&mut origin_socket)
            .await?
            .starts_with("GET /m0 HTTP/1.1\r\n"));
        let frame = controller_frame(&controller_client, &connections_url).await?;
        request_store.ingest_clash_frame(frame, &config, &BTreeMap::new(), &BTreeMap::new());
        let snapshot = request_store.snapshot();
        let tracked = snapshot
            .requests
            .iter()
            .find(|request| request.target_host == host)
            .unwrap_or_else(|| panic!("missing live request for {host}"));
        assert_eq!(tracked.policy_chain, ["DIRECT"]);
        assert_eq!(tracked.matched_rule_line, Some(line));
        assert_eq!(tracked.matched_rule_source, source);
        origin_socket
            .write_all(format!("{HTTP_OK}direct").as_bytes())
            .await?;
        drop(origin_socket);
        assert!(
            read_response(&mut client).await?.ends_with("direct"),
            "{host}"
        );
    }

    let (mut client, (relay_socket, _)) = tokio::try_join!(
        http_request(mixed_addr, "through.m0.test", origin_port),
        relay.accept(),
    )?;
    let mut relay_socket = BufReader::new(relay_socket);
    let connect = read_headers(&mut relay_socket).await?;
    assert!(connect.starts_with("CONNECT "), "{connect}");
    assert!(
        connect
            .lines()
            .next()
            .unwrap()
            .contains(&format!(":{origin_port} ")),
        "{connect}"
    );
    relay_socket
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    assert!(read_headers(&mut relay_socket)
        .await?
        .starts_with("GET /m0 HTTP/1.1\r\n"));

    let frame = controller_frame(&controller_client, &connections_url).await?;
    request_store.ingest_clash_frame(frame, &config, &BTreeMap::new(), &BTreeMap::new());
    let snapshot = request_store.snapshot();
    let tracked = snapshot
        .requests
        .iter()
        .find(|request| request.target_host == "through.m0.test")
        .expect("live relayed request in Clash controller");
    assert_eq!(tracked.policy_chain, ["M0 Select", "M0 Relay"]);
    assert_eq!(tracked.matched_rule_line, Some(30));
    assert_eq!(tracked.matched_rule_source, "profile");
    relay_socket
        .write_all(format!("{HTTP_OK}proxy!").as_bytes())
        .await?;
    drop(relay_socket);
    assert!(read_response(&mut client).await?.ends_with("proxy!"));

    let mut blocked = http_request(mixed_addr, "blocked.m0.test", origin_port).await?;
    let mut response = Vec::new();
    if let Err(error) = blocked.read_to_end(&mut response).await {
        // A reset is a valid rejection, provided any bytes received still match a rejection.
        if error.kind() != io::ErrorKind::ConnectionReset {
            return Err(error).context("reading rejected HTTP response");
        }
    }
    assert!(
        response.is_empty() || response.starts_with(b"HTTP/1.1 502 "),
        "{}",
        String::from_utf8_lossy(&response)
    );

    verify_dns(mixed_addr, &dns_target, &dns).await?;
    run.ensure_running()?;
    run.finish()?;
    println!("loopback origin, HTTP relay, live rule source, rejection, static DNS and UDP upstream verified");
    Ok(())
}

async fn verify_dns(
    mixed_addr: SocketAddr,
    target: &UdpSocket,
    upstream: &UdpSocket,
) -> anyhow::Result<()> {
    let (_association, datagrams) = socks_udp(mixed_addr).await?;
    let target_port = target.local_addr()?.port();
    let mut forwarded = [0; 512];
    tokio::select! {
        biased;
        result = target.recv_from(&mut forwarded) => {
            let (size, sender) = result?;
            anyhow::bail!("SOCKS5 UDP destination received a forwarded DNS datagram ({size} bytes from {sender})");
        }
        result = async {
            let query = dns_query("direct.m0.test");
            send_dns(&datagrams, target_port, &query).await?;
            receive_dns(&datagrams, &query, [127, 0, 0, 1]).await?;

            let query = dns_query("local-dns.m0.test");
            send_dns(&datagrams, target_port, &query).await?;
            let mut request = [0; 512];
            let (size, sender) = upstream.recv_from(&mut request).await?;
            assert!(size >= 12, "short local UDP upstream request ({size} bytes)");
            assert_eq!(request[2] & 0xf8, 0, "upstream request must be a standard query");
            assert_eq!(&request[4..6], &[0, 1], "upstream question count");
            // sing-box may assign an independent upstream transaction ID.
            assert_eq!(&request[12..size], &query[12..], "local UDP upstream question");
            let mut answer = request[..size].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]);
            upstream.send_to(&answer, sender).await?;
            receive_dns(&datagrams, &query, [192, 0, 2, 53]).await?;
            // Keep receiving at the original destination briefly after both replies.
            sleep(Duration::from_millis(100)).await;
            Ok(())
        } => result,
    }
}

struct SingBoxProcess {
    child: Child,
    log_path: PathBuf,
    finished: bool,
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
}

impl SingBoxProcess {
    fn spawn(binary: &Path, config: &Path, action: &str) -> anyhow::Result<Self> {
        let directory = config.parent().unwrap();
        let log_path = directory.join(format!("sing-box-{action}.log"));
        let log = std::fs::File::create(&log_path)?;
        let mut command = Command::new(binary);
        command
            .arg(action)
            .arg("-c")
            .arg(config)
            .current_dir(directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let process = Self {
            child: command.spawn()?,
            log_path,
            finished: false,
            #[cfg(windows)]
            job: None,
        };
        #[cfg(windows)]
        let mut process = process;
        #[cfg(windows)]
        match attach_job(&process.child) {
            Ok(job) => process.job = Some(job),
            Err(error) if process.child.try_wait()?.is_none() => {
                return Err(error).context("assigning sing-box to a Windows Job Object");
            }
            Err(_) => {} // A short-lived config check can already have exited.
        }
        Ok(process)
    }

    fn ensure_running(&mut self) -> anyhow::Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("sing-box exited unexpectedly with {status}");
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.stop()?;
        self.finished = true;
        Ok(())
    }

    fn stop(&mut self) -> io::Result<ExitStatus> {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            drop(job); // Closing the job terminates the process and any descendants.
            return self.child.wait();
        }
        if let Some(status) = self.child.try_wait()? {
            return Ok(status);
        }
        if let Err(error) = self.child.kill() {
            // The child can exit between try_wait and kill.
            return self.child.try_wait()?.ok_or(error);
        }
        self.child.wait()
    }
}

impl Drop for SingBoxProcess {
    fn drop(&mut self) {
        if !self.finished {
            let pid = self.child.id();
            let status = self.stop();
            let log = std::fs::read(&self.log_path)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_else(|error| format!("could not read log: {error}"));
            eprintln!(
                "sing-box PID {pid} cleanup: {status:?}\n{}\n{log}",
                self.log_path.display()
            );
        }
    }
}

#[cfg(windows)]
fn attach_job(child: &Child) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    // Create a non-inheritable job handle owned by the test process.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
            || AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }
}

async fn controller_frame(
    client: &reqwest::Client,
    url: &str,
) -> reqwest::Result<ClashConnectionsFrame> {
    client
        .get(url)
        .bearer_auth("m0-loopback-only")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
}

async fn http_request(addr: SocketAddr, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(
            format!(
        "GET http://{host}:{port}/m0 HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    )
            .as_bytes(),
        )
        .await?;
    Ok(stream)
}

async fn read_headers(stream: &mut BufReader<TcpStream>) -> io::Result<String> {
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        headers.push_str(&line);
        if line == "\r\n" {
            return Ok(headers);
        }
    }
}

async fn read_response(stream: &mut TcpStream) -> io::Result<String> {
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn socks_udp(addr: SocketAddr) -> anyhow::Result<(TcpStream, UdpSocket)> {
    let mut association = TcpStream::connect(addr).await?;
    association.write_all(&[5, 1, 0]).await?;
    let mut hello = [0; 2];
    association.read_exact(&mut hello).await?;
    assert_eq!(hello, [5, 0]);
    association
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut reply = [0; 10];
    association.read_exact(&mut reply).await?;
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    assert!(matches!(&reply[4..8], [0, 0, 0, 0] | [127, 0, 0, 1]));
    let datagrams = UdpSocket::bind((LOOPBACK, 0)).await?;
    datagrams
        .connect((LOOPBACK, u16::from_be_bytes([reply[8], reply[9]])))
        .await?;
    Ok((association, datagrams))
}

fn dns_query(host: &str) -> Vec<u8> {
    let mut query = vec![0x31, 0x41, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.split('.') {
        query.push(label.len().try_into().unwrap());
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]); // Root label, A, IN.
    query
}

async fn send_dns(socket: &UdpSocket, port: u16, query: &[u8]) -> io::Result<()> {
    let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1]; // SOCKS5 UDP header and IPv4 destination.
    datagram.extend_from_slice(&port.to_be_bytes());
    datagram.extend_from_slice(query);
    socket.send(&datagram).await?;
    Ok(())
}

async fn receive_dns(socket: &UdpSocket, query: &[u8], address: [u8; 4]) -> io::Result<()> {
    let mut datagram = [0; 512];
    let size = socket.recv(&mut datagram).await?;
    assert!(size >= 26, "short SOCKS5 DNS reply ({size} bytes)");
    assert_eq!(&datagram[..4], &[0, 0, 0, 1]);
    let answer = &datagram[10..size];
    assert_eq!(&answer[..2], &query[..2]);
    assert_eq!(answer[2] & 0x80, 0x80); // Response.
    assert_eq!(answer[3] & 0x0f, 0); // NOERROR.
    assert_eq!(&answer[6..8], &[0, 1]);
    assert_eq!(&answer[answer.len() - 4..], &address);
    Ok(())
}
