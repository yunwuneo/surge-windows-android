use parking_lot::RwLock;
use rand::TryRngCore;
use std::{
    collections::HashSet,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use zeroize::Zeroizing;

const VERSION: u8 = 5;
const USER_PASSWORD: u8 = 2;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct MitmCredentials {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl MitmCredentials {
    pub fn generate() -> anyhow::Result<Self> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let mut random = Zeroizing::new([0u8; 48]);
        rand::rngs::OsRng.try_fill_bytes(&mut random[..])?;
        Ok(Self {
            username: Zeroizing::new(URL_SAFE_NO_PAD.encode(&random[..16])),
            password: Zeroizing::new(URL_SAFE_NO_PAD.encode(&random[16..])),
        })
    }

    fn validate(&self) -> io::Result<()> {
        if (1..=255).contains(&self.username.len()) && (1..=255).contains(&self.password.len()) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid SOCKS5 credential length",
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Target {
    pub host: String,
    pub port: u16,
}

pub(crate) fn is_loopback_link_local_or_metadata(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub struct Socks5Server {
    listener: TcpListener,
    address: SocketAddr,
    credentials: MitmCredentials,
    base_blocked_ports: HashSet<u16>,
    extra_blocked_ports: RwLock<HashSet<u16>>,
    blocked_ips: RwLock<Vec<IpAddr>>,
    enforce_ssrf_guard: bool,
    dns_lookups: AtomicU64,
}

impl Socks5Server {
    pub async fn bind(
        credentials: MitmCredentials,
        blocked_loop_ports: impl IntoIterator<Item = u16>,
        blocked_ips: impl IntoIterator<Item = IpAddr>,
        enforce_ssrf_guard: bool,
    ) -> io::Result<Self> {
        credentials.validate()?;
        let mut base_blocked_ports: HashSet<_> = blocked_loop_ports.into_iter().collect();
        let (listener, address) = loop {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            if !base_blocked_ports.contains(&address.port()) {
                break (listener, address);
            }
        };
        base_blocked_ports.insert(address.port());
        let canonical_ips: Vec<IpAddr> = blocked_ips
            .into_iter()
            .map(|ip| ip.to_canonical())
            .collect();
        Ok(Self {
            listener,
            address,
            credentials,
            base_blocked_ports,
            extra_blocked_ports: RwLock::new(HashSet::new()),
            blocked_ips: RwLock::new(canonical_ips),
            enforce_ssrf_guard,
            dns_lookups: AtomicU64::new(0),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn dns_lookup_count(&self) -> u64 {
        self.dns_lookups.load(Ordering::Relaxed)
    }

    pub fn set_extra_blocked_endpoints(&self, ports: Vec<u16>, ips: Vec<IpAddr>) {
        *self.extra_blocked_ports.write() = ports.into_iter().collect();
        *self.blocked_ips.write() = ips.into_iter().map(|ip| ip.to_canonical()).collect();
    }

    pub fn is_blocked_port(&self, port: u16) -> bool {
        port == 0
            || self.base_blocked_ports.contains(&port)
            || self.extra_blocked_ports.read().contains(&port)
    }

    pub fn ssrf_guard_active(&self) -> bool {
        self.enforce_ssrf_guard || !self.blocked_ips.read().is_empty()
    }

    pub fn is_blocked_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        if self.blocked_ips.read().contains(&canonical) {
            return true;
        }
        self.ssrf_guard_active() && is_loopback_link_local_or_metadata(canonical)
    }

    pub fn is_blocked_host_literal(&self, host: &str) -> bool {
        let norm = host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.trim())
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty() {
            return true;
        }
        if self.ssrf_guard_active() && (norm == "localhost" || norm.ends_with(".localhost")) {
            return true;
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            return self.is_blocked_ip(ip);
        }
        match url::Host::parse(&norm) {
            Ok(url::Host::Ipv4(v4)) => self.is_blocked_ip(IpAddr::V4(v4)),
            Ok(url::Host::Ipv6(v6)) => self.is_blocked_ip(IpAddr::V6(v6)),
            _ => false,
        }
    }

    /// Checks whether forwarding to `(host, port)` is blocked.
    ///
    /// - When `resolve_domain` is `false` (normal unrewritten MITM traffic), only literal host,
    ///   IP, and internal anti-loop port checks run — zero host OS DNS lookups are performed so
    ///   proxied domains never leak to local DNS or suffer false 403s from ISP DNS poisoning.
    /// - When `resolve_domain` is `true` (cross-origin rewrite), non-IP hosts are resolved when
    ///   `require_public_ip || self.ssrf_guard_active()`.
    /// - When `require_public_ip` is `true` (remote script cross-origin rewrite), every literal
    ///   or resolved IP must pass `is_public_http_ip` and not appear in `blocked_ips`, and DNS
    ///   lookup failures or empty answers fail closed.
    pub async fn is_blocked_target(
        &self,
        host: &str,
        port: u16,
        resolve_domain: bool,
        require_public_ip: bool,
    ) -> bool {
        self.is_blocked_target_with_resolver(
            host,
            port,
            resolve_domain,
            require_public_ip,
            |domain, target_port| {
                let domain = domain.to_owned();
                async move {
                    tokio::net::lookup_host((domain.as_str(), target_port))
                        .await
                        .map(|iter| iter.collect::<Vec<_>>())
                }
            },
        )
        .await
    }

    async fn is_blocked_target_with_resolver<F, Fut>(
        &self,
        host: &str,
        port: u16,
        resolve_domain: bool,
        require_public_ip: bool,
        resolver: F,
    ) -> bool
    where
        F: Fn(&str, u16) -> Fut,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        if self.is_blocked_port(port) || self.is_blocked_host_literal(host) {
            return true;
        }
        let stripped = host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.trim());
        let literal_ip =
            stripped
                .parse::<IpAddr>()
                .ok()
                .or_else(|| match url::Host::parse(stripped) {
                    Ok(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
                    Ok(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
                    _ => None,
                });
        if let Some(ip) = literal_ip {
            if self.is_blocked_ip(ip)
                || (require_public_ip && !crate::script::is_public_http_ip(ip))
            {
                return true;
            }
            return false;
        }
        if resolve_domain && (require_public_ip || self.ssrf_guard_active()) {
            self.dns_lookups.fetch_add(1, Ordering::Relaxed);
            match resolver(stripped, port).await {
                Ok(addrs) => {
                    if addrs.is_empty() && require_public_ip {
                        return true;
                    }
                    if addrs.into_iter().any(|addr| {
                        let ip = addr.ip();
                        self.is_blocked_ip(ip)
                            || (require_public_ip && !crate::script::is_public_http_ip(ip))
                    }) {
                        return true;
                    }
                }
                Err(_) => {
                    if require_public_ip {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub async fn accept(&self) -> io::Result<TcpStream> {
        let (stream, _) = self.listener.accept().await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    pub async fn negotiate(&self, stream: &mut TcpStream) -> io::Result<Socks5Target> {
        timeout(NEGOTIATION_TIMEOUT, self.negotiate_inner(stream)).await?
    }

    async fn negotiate_inner(&self, stream: &mut TcpStream) -> io::Result<Socks5Target> {
        let version = stream.read_u8().await?;
        let count = usize::from(stream.read_u8().await?);
        if version != VERSION {
            return Err(invalid_data("Invalid SOCKS version"));
        }
        let mut methods = [0; 255];
        stream.read_exact(&mut methods[..count]).await?;
        if !methods[..count].contains(&USER_PASSWORD) {
            stream.write_all(&[VERSION, 0xff]).await?;
            return Err(permission_denied());
        }
        stream.write_all(&[VERSION, USER_PASSWORD]).await?;
        authenticate(stream, &self.credentials).await?;

        let mut request = [0; 3];
        stream.read_exact(&mut request).await?;
        if request != [VERSION, 1, 0] {
            send_reply(stream, 7).await?;
            return Err(invalid_data("Unsupported SOCKS5 command"));
        }
        let target = match read_target(stream).await {
            Ok(target) => target,
            Err(error) => {
                send_reply(stream, 8).await?;
                return Err(error);
            }
        };
        if self.is_blocked_port(target.port) || self.is_blocked_host_literal(&target.host) {
            send_reply(stream, 2).await?;
            return Err(permission_denied());
        }
        Ok(target)
    }
}

async fn authenticate(stream: &mut TcpStream, credentials: &MitmCredentials) -> io::Result<()> {
    if stream.read_u8().await? != 1 {
        return Err(invalid_data("Invalid SOCKS5 authentication version"));
    }
    let user_len = usize::from(stream.read_u8().await?);
    let mut username = Zeroizing::new([0u8; 256]);
    stream.read_exact(&mut username[1..1 + user_len]).await?;
    username[0] = user_len as u8;
    let pass_len = usize::from(stream.read_u8().await?);
    let mut password = Zeroizing::new([0u8; 256]);
    stream.read_exact(&mut password[1..1 + pass_len]).await?;
    password[0] = pass_len as u8;
    let accepted = bool::from(
        username[..].ct_eq(&packed_credential(&credentials.username)[..])
            & password[..].ct_eq(&packed_credential(&credentials.password)[..]),
    );
    stream.write_all(&[1, u8::from(!accepted)]).await?;
    if accepted {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

fn packed_credential(value: &str) -> Zeroizing<[u8; 256]> {
    let mut packed = Zeroizing::new([0; 256]);
    packed[0] = value.len() as u8;
    packed[1..1 + value.len()].copy_from_slice(value.as_bytes());
    packed
}

pub(crate) async fn send_reply(stream: &mut TcpStream, status: u8) -> io::Result<()> {
    stream
        .write_all(&[VERSION, status, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
}

async fn read_target(stream: &mut TcpStream) -> io::Result<Socks5Target> {
    let host = match stream.read_u8().await? {
        1 => Ipv4Addr::from(stream.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(stream.read_u128().await?).to_string(),
        3 => {
            let len = usize::from(stream.read_u8().await?);
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes).await?;
            let host =
                String::from_utf8(bytes).map_err(|_| invalid_data("Invalid SOCKS5 domain"))?;
            if host.is_empty() || host.contains(char::is_control) {
                return Err(invalid_data("Invalid SOCKS5 domain"));
            }
            host
        }
        _ => return Err(invalid_data("Unsupported SOCKS5 address type")),
    };
    Ok(Socks5Target {
        host,
        port: stream.read_u16().await?,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamDialError {
    #[error("Upstream SOCKS5 policy rejected the connection")]
    PolicyRejected,
    #[error("Upstream SOCKS5 returned status {0:#04x}")]
    ConnectFailed(u8),
    #[error("Upstream SOCKS5 authentication failed")]
    AuthenticationFailed,
    #[error("Upstream SOCKS5 negotiation timed out")]
    Timeout,
    #[error("Upstream SOCKS5 I/O failed")]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub struct Socks5UpstreamDialer {
    upstream_socks5_addr: SocketAddr,
    credentials: MitmCredentials,
}

impl Socks5UpstreamDialer {
    pub fn new(upstream_socks5_addr: SocketAddr, credentials: MitmCredentials) -> io::Result<Self> {
        credentials.validate()?;
        Ok(Self {
            upstream_socks5_addr,
            credentials,
        })
    }

    pub async fn connect(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, SocketAddr), UpstreamDialError> {
        timeout(NEGOTIATION_TIMEOUT, self.connect_inner(host, port))
            .await
            .map_err(|_| UpstreamDialError::Timeout)?
    }

    async fn connect_inner(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, SocketAddr), UpstreamDialError> {
        let mut stream = TcpStream::connect(self.upstream_socks5_addr).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&[VERSION, 1, USER_PASSWORD]).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        if reply != [VERSION, USER_PASSWORD] {
            return Err(UpstreamDialError::AuthenticationFailed);
        }
        {
            let mut auth = Zeroizing::new(Vec::with_capacity(
                3 + self.credentials.username.len() + self.credentials.password.len(),
            ));
            auth.extend([1, self.credentials.username.len() as u8]);
            auth.extend_from_slice(self.credentials.username.as_bytes());
            auth.push(self.credentials.password.len() as u8);
            auth.extend_from_slice(self.credentials.password.as_bytes());
            stream.write_all(&auth).await?;
        }
        stream.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(UpstreamDialError::AuthenticationFailed);
        }

        let mut request = vec![VERSION, 1, 0];
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend(ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend(ip.octets());
            }
            Err(_) if (1..=255).contains(&host.len()) && !host.contains(char::is_control) => {
                request.extend([3, host.len() as u8]);
                request.extend_from_slice(host.as_bytes());
            }
            Err(_) => return Err(invalid_data("Invalid upstream SOCKS5 target").into()),
        }
        request.extend(port.to_be_bytes());
        stream.write_all(&request).await.map_err(connect_io_error)?;
        let mut reply = [0; 3];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(connect_io_error)?;
        match reply {
            [VERSION, 0, 0] => {
                read_target(&mut stream).await.map_err(connect_io_error)?;
            }
            [VERSION, 2, 0] => return Err(UpstreamDialError::PolicyRejected),
            [VERSION, status, 0] => return Err(UpstreamDialError::ConnectFailed(status)),
            _ => return Err(invalid_data("Invalid SOCKS5 CONNECT response").into()),
        }
        let local = stream.local_addr()?;
        Ok((stream, local))
    }
}

fn connect_io_error(error: io::Error) -> UpstreamDialError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => UpstreamDialError::PolicyRejected,
        _ => error.into(),
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn permission_denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 connection denied")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[tokio::test]
    async fn linux_server_normal_mitm_skips_host_dns_and_remote_script_fails_closed() {
        let creds = MitmCredentials::generate().unwrap();
        let host_public: IpAddr = "93.184.216.34".parse().unwrap();
        let server = Socks5Server::bind(creds, vec![19090], vec![host_public], true)
            .await
            .unwrap();

        // 1. Unspecified 0.0.0.0/8, ::, and IPv4-mapped forms are blocked literally.
        for literal in [
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "::ffff:0.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:93.184.216.34",
            "93.184.216.34",
        ] {
            assert!(
                server.is_blocked_host_literal(literal),
                "{literal} must be blocked literally"
            );
        }

        // 2. Normal unrewritten traffic (`resolve_domain = false`) MUST NEVER trigger host DNS,
        //    even if local DNS would poison the domain to 127.0.0.1!
        let lookups = Arc::new(AtomicUsize::new(0));
        let lookups_clone = Arc::clone(&lookups);
        let blocked = server
            .is_blocked_target_with_resolver("poisoned.example", 443, false, false, move |_, _| {
                let c = Arc::clone(&lookups_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(vec!["127.0.0.1:443".parse().unwrap()])
                }
            })
            .await;
        assert!(
            !blocked,
            "normal proxied MITM must not be poisoned by local DNS"
        );
        assert_eq!(lookups.load(Ordering::SeqCst), 0);
        assert_eq!(server.dns_lookup_count(), 0);

        // 3. Remote script cross-origin rewrite (`resolve_domain = true, require_public_ip = true`)
        //    MUST block RFC1918, loopback, host public IP, empty answer, and DNS errors (fail-closed).
        for bad_ip in [
            "10.0.0.5:443",
            "192.168.1.10:443",
            "172.16.0.9:443",
            "127.0.0.1:443",
            "93.184.216.34:443",
            "[::ffff:10.0.0.5]:443",
        ] {
            let addr: SocketAddr = bad_ip.parse().unwrap();
            let blocked = server
                .is_blocked_target_with_resolver(
                    "rewritten.example",
                    443,
                    true,
                    true,
                    move |_, _| async move { Ok(vec![addr]) },
                )
                .await;
            assert!(
                blocked,
                "remote script rewrite resolving to {bad_ip} must be blocked"
            );
        }
        let blocked_err = server
            .is_blocked_target_with_resolver("nx.invalid", 443, true, true, |_, _| async {
                Err(io::Error::new(io::ErrorKind::NotFound, "nxdomain"))
            })
            .await;
        assert!(
            blocked_err,
            "remote script rewrite must fail-closed on DNS lookup error"
        );

        let blocked_empty = server
            .is_blocked_target_with_resolver("empty.invalid", 443, true, true, |_, _| async {
                Ok(Vec::new())
            })
            .await;
        assert!(
            blocked_empty,
            "remote script rewrite must fail-closed on empty DNS response"
        );

        // 4. Non-host public IP on :443 succeeds for remote script rewrite.
        let allowed_public = server
            .is_blocked_target_with_resolver("public.example", 443, true, true, |_, _| async {
                Ok(vec!["1.1.1.1:443".parse().unwrap()])
            })
            .await;
        assert!(
            !allowed_public,
            "public non-host IP on :443 must be allowed"
        );
    }
}
