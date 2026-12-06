use anyhow::{anyhow, ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use url::{Host, Url};

use crate::{socks5::Socks5UpstreamDialer, tls::UpstreamTlsConnector};

pub(super) const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;

pub(super) struct HttpCall {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub timeout: Duration,
}

pub(super) struct HttpReply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

pub(super) async fn fetch(
    mut call: HttpCall,
    dialer: &Socks5UpstreamDialer,
    tls: &UpstreamTlsConnector,
    blocked_ports: &[u16],
) -> Result<HttpReply> {
    for hop in 0..=5 {
        let port = call
            .url
            .port_or_known_default()
            .context("Invalid HTTP port")?;
        ensure!(!blocked_ports.contains(&port), "Blocked HTTP client port");
        let address = public_destination(&call.url, port).await?;
        // Pin the vetted address in the SOCKS request. Host and TLS SNI retain the URL host.
        let (stream, _) = dialer.connect(&address.to_string(), port).await?;
        let host = call.url.host_str().context("Missing HTTP host")?;
        let authority = &call.url[url::Position::BeforeHost..url::Position::AfterPort];
        let mut request = Request::builder()
            .method(call.method.clone())
            .uri(&call.url[url::Position::BeforePath..url::Position::AfterQuery])
            .body(Full::new(call.body.clone()))?;
        *request.headers_mut() = call.headers.clone();
        crate::pipeline::strip_hop_headers(request.headers_mut(), false);
        request.headers_mut().remove(header::CONTENT_LENGTH);
        request.headers_mut().remove(header::PROXY_AUTHORIZATION);
        request
            .headers_mut()
            .insert(header::HOST, authority.parse()?);
        let (response, _connection) = if call.url.scheme() == "https" {
            let stream = tls.connect(stream, host.trim_matches(['[', ']'])).await?;
            exchange(stream, request).await?
        } else {
            exchange(stream, request).await?
        };
        let (parts, mut body) = response.into_parts();
        if matches!(parts.status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = parts.headers.get(header::LOCATION) {
                ensure!(hop < 5, "HTTP client redirect limit reached");
                let next = call.url.join(location.to_str()?)?;
                ensure!(
                    call.url.scheme() != "https" || next.scheme() == "https",
                    "HTTPS redirect downgrade blocked"
                );
                if next.origin() != call.url.origin() {
                    call.headers
                        .retain(|name, _| !crate::events::is_sensitive_header(name.as_str()));
                }
                if (parts.status.as_u16() == 303 && call.method != Method::HEAD)
                    || (matches!(parts.status.as_u16(), 301 | 302) && call.method == Method::POST)
                {
                    call.method = Method::GET;
                    call.body = Bytes::new();
                    call.headers.remove(header::CONTENT_TYPE);
                }
                call.url = next;
                continue;
            }
        }
        let mut bytes = BytesMut::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame?.into_data() {
                ensure!(
                    data.len() <= MAX_HTTP_BODY - bytes.len(),
                    "HTTP client response too large"
                );
                bytes.extend_from_slice(&data);
            }
        }
        return Ok(HttpReply {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: bytes.freeze(),
        });
    }
    Err(anyhow!("HTTP client redirect limit reached"))
}

struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Full<Bytes>>,
) -> Result<(http::Response<hyper::body::Incoming>, Connection)> {
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let connection = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    Ok((sender.send_request(request).await?, connection))
}

async fn public_destination(url: &Url, port: u16) -> Result<IpAddr> {
    ensure!(
        matches!(url.scheme(), "http" | "https") && port != 0,
        "Unsupported HTTP client URL"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "HTTP client URL credentials blocked"
    );
    match url.host().context("Missing HTTP host")? {
        Host::Ipv4(ip) => {
            ensure!(
                is_public_http_ip(ip.into()),
                "Non-public HTTP client destination"
            );
            Ok(ip.into())
        }
        Host::Ipv6(ip) => {
            ensure!(
                is_public_http_ip(ip.into()),
                "Non-public HTTP client destination"
            );
            Ok(IpAddr::from(ip).to_canonical())
        }
        Host::Domain(host) => {
            let name = host.trim_end_matches('.');
            ensure!(
                name.contains('.') && name != "localhost" && !name.ends_with(".localhost"),
                "Non-public HTTP client hostname"
            );
            let mut selected = None;
            for endpoint in tokio::net::lookup_host((host, port)).await? {
                ensure!(
                    is_public_http_ip(endpoint.ip()),
                    "Non-public HTTP client destination"
                );
                // Prefer IPv4 if DNS returned both families.
                if selected.is_none_or(|ip: IpAddr| ip.is_ipv6() && endpoint.is_ipv4()) {
                    selected = Some(endpoint.ip().to_canonical());
                }
            }
            selected.context("HTTP client hostname has no addresses")
        }
    }
}

pub fn is_public_http_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip == Ipv4Addr::BROADCAST
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Global unicast only. Exclude documentation and IPv4 transition ranges.
            a & 0xe000 == 0x2000 && a != 0x2002 && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        }
    }
}
