use anyhow::Result;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    server::Acceptor,
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::{
    io::{self, Cursor},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::{client::TlsStream, TlsConnector};

const PROBE_LIMIT: usize = 64 * 1024;
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub enum DetectedProtocol {
    Tls { server_name: Option<String> },
    Http1,
    Transparent,
}

/// Reads a copy of the preface. Both the TLS acceptor and the raw tunnel receive the original bytes.
pub async fn probe_protocol(stream: &TcpStream) -> io::Result<DetectedProtocol> {
    let probe = async {
        let mut buffer = Vec::from([0; 16]);
        // Server-first protocols need an upstream connection before the client sends bytes.
        let Ok(first_read) = timeout(Duration::from_millis(500), stream.peek(&mut buffer)).await
        else {
            return Ok(DetectedProtocol::Transparent);
        };
        let mut len = first_read?;
        loop {
            if let Some(protocol) = classify(&buffer[..len]) {
                return Ok(protocol);
            }
            if len == buffer.len() {
                if len >= PROBE_LIMIT {
                    return Ok(DetectedProtocol::Transparent);
                }
                buffer.resize((len * 2).min(PROBE_LIMIT), 0);
            } else {
                // Unread bytes keep the socket readable while the rest of the preface arrives.
                sleep(Duration::from_millis(2)).await;
            }
            len = stream.peek(&mut buffer).await?;
        }
    };
    timeout(HANDSHAKE_TIMEOUT, probe)
        .await
        .unwrap_or(Ok(DetectedProtocol::Transparent))
}

fn classify(bytes: &[u8]) -> Option<DetectedProtocol> {
    const HTTP_METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
    ];
    if bytes.is_empty() {
        return Some(DetectedProtocol::Transparent);
    }
    if bytes == [0x16] {
        return None;
    }
    if bytes.starts_with(&[0x16, 0x03]) {
        return peek_client_hello(bytes);
    }
    if HTTP_METHODS.iter().any(|method| bytes.starts_with(method)) {
        Some(DetectedProtocol::Http1)
    } else if HTTP_METHODS.iter().any(|method| method.starts_with(bytes)) {
        None
    } else {
        Some(DetectedProtocol::Transparent)
    }
}

fn peek_client_hello(bytes: &[u8]) -> Option<DetectedProtocol> {
    let mut cursor = Cursor::new(bytes);
    let mut acceptor = Acceptor::default();
    while cursor.position() < bytes.len() as u64 {
        match acceptor.read_tls(&mut cursor) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(_) => return Some(DetectedProtocol::Transparent),
        }
        match acceptor.accept() {
            Ok(Some(hello)) => {
                return Some(DetectedProtocol::Tls {
                    server_name: hello.client_hello().server_name().map(str::to_owned),
                })
            }
            Ok(None) => {}
            Err(_) => return Some(DetectedProtocol::Transparent),
        }
    }
    None
}

#[derive(Clone)]
pub struct UpstreamTlsConnector(TlsConnector);

impl UpstreamTlsConnector {
    pub fn new(skip_server_cert_verify: bool) -> Result<Self> {
        let provider = rustls::crypto::ring::default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?;
        let mut config = if skip_server_cert_verify {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerCertVerify(algorithms)))
                .with_no_client_auth()
        } else {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self(TlsConnector::from(Arc::new(config))))
    }

    pub async fn connect(&self, stream: TcpStream, host: &str) -> Result<TlsStream<TcpStream>> {
        let host = host.trim_end_matches('.');
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let name = ServerName::try_from(host.to_owned())?;
        Ok(timeout(HANDSHAKE_TIMEOUT, self.0.connect(name, stream)).await??)
    }
}

#[derive(Debug)]
struct SkipServerCertVerify(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for SkipServerCertVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn probes_a_fragmented_client_hello_without_consuming_any_bytes() {
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("excluded.test").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let outbound = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            for chunk in [&hello[..1], &hello[1..4], &hello[4..]] {
                stream.write_all(chunk).await.unwrap();
                sleep(Duration::from_millis(10)).await;
            }
        };
        let inbound = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                probe_protocol(&stream).await.unwrap(),
                DetectedProtocol::Tls {
                    server_name: Some("excluded.test".into())
                }
            );
            let mut received = vec![0; hello.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, hello);
        };
        tokio::join!(outbound, inbound);
    }
}
