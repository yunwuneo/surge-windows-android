use rand::TryRngCore;
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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

pub struct Socks5Server {
    listener: TcpListener,
    address: SocketAddr,
    credentials: MitmCredentials,
    blocked_loop_ports: HashSet<u16>,
}

impl Socks5Server {
    pub async fn bind(
        credentials: MitmCredentials,
        blocked_loop_ports: impl IntoIterator<Item = u16>,
    ) -> io::Result<Self> {
        credentials.validate()?;
        let mut blocked_loop_ports: HashSet<_> = blocked_loop_ports.into_iter().collect();
        let (listener, address) = loop {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            if !blocked_loop_ports.contains(&address.port()) {
                break (listener, address);
            }
        };
        blocked_loop_ports.insert(address.port());
        Ok(Self {
            listener,
            address,
            credentials,
            blocked_loop_ports,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn is_blocked_port(&self, port: u16) -> bool {
        port == 0 || self.blocked_loop_ports.contains(&port)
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
        if self.is_blocked_port(target.port) {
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
