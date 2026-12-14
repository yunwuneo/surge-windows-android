#![cfg(target_os = "linux")]

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use rand::TryRngCore;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::NamedTempFile;
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

pub const MAX_TLS_PEM_BYTES: usize = 64 * 1024;
const TLS_DIR_NAME: &str = "tls";
const CERT_FILE_NAME: &str = "mgmt-cert.pem";
const KEY_FILE_NAME: &str = "mgmt-key.pem";
const META_FILE_NAME: &str = "mgmt-meta.json";
const SELF_SIGNED_VALIDITY_DAYS: i64 = 825;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TlsCertInfo {
    pub self_signed: bool,
    pub subject: String,
    pub sans: Vec<String>,
    pub sha256_fingerprint: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlsMetaFile {
    self_signed: bool,
}

struct LoadedTls {
    certified_key: Arc<CertifiedKey>,
    info: TlsCertInfo,
}

pub struct TlsManager {
    tls_dir: PathBuf,
    current: RwLock<LoadedTls>,
}

impl fmt::Debug for TlsManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let info = self.info();
        f.debug_struct("TlsManager")
            .field("tls_dir", &self.tls_dir)
            .field("fingerprint", &info.sha256_fingerprint)
            .field("self_signed", &info.self_signed)
            .finish()
    }
}

impl ResolvesServerCert for TlsManager {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current.read().certified_key))
    }
}

impl TlsManager {
    pub fn load_or_generate(
        state_dir: &Path,
        listen_addr: SocketAddr,
        local_ips: &[IpAddr],
        hostname: Option<&str>,
    ) -> Result<Arc<Self>> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_dir = state_dir.join(TLS_DIR_NAME);
        ensure_tls_dir(&tls_dir)?;

        let cert_path = tls_dir.join(CERT_FILE_NAME);
        let key_path = tls_dir.join(KEY_FILE_NAME);
        let meta_path = tls_dir.join(META_FILE_NAME);

        let loaded = if cert_path.exists() && key_path.exists() {
            let cert_pem = read_bounded_pem(&cert_path)?;
            let key_pem = Zeroizing::new(read_bounded_pem(&key_path)?);
            let self_signed = fs::read(&meta_path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<TlsMetaFile>(&raw).ok())
                .map(|m| m.self_signed)
                .unwrap_or(false);
            match parse_and_validate_tls(&cert_pem, &key_pem, self_signed) {
                Ok(loaded) => {
                    // Enforce file permissions even on pre-existing files.
                    let _ = fs::set_permissions(&cert_path, Permissions::from_mode(0o644));
                    let _ = fs::set_permissions(&key_path, Permissions::from_mode(0o600));
                    loaded
                }
                Err(err) if self_signed => {
                    tracing::warn!(
                        error = %format!("{err:#}"),
                        "Existing self-signed management certificate is invalid or expired; regenerating"
                    );
                    generate_and_persist_self_signed(&tls_dir, listen_addr, local_ips, hostname)?
                }
                Err(err) => {
                    return Err(err).context(
                        "Existing custom management TLS certificate/key failed validation",
                    );
                }
            }
        } else {
            generate_and_persist_self_signed(&tls_dir, listen_addr, local_ips, hostname)?
        };

        Ok(Arc::new(Self {
            tls_dir,
            current: RwLock::new(loaded),
        }))
    }

    pub fn build_server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("Failed to configure TLS protocol versions")?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    pub fn info(&self) -> TlsCertInfo {
        self.current.read().info.clone()
    }

    pub fn sans(&self) -> Vec<String> {
        self.current.read().info.sans.clone()
    }

    pub fn replace_certificate(&self, cert_pem: &str, key_pem: &str) -> Result<TlsCertInfo> {
        let key_pem = Zeroizing::new(key_pem.to_owned());
        let loaded = parse_and_validate_tls(cert_pem, &key_pem, false)?;
        persist_tls_files(&self.tls_dir, cert_pem, &key_pem, false)?;
        let info = loaded.info.clone();
        *self.current.write() = loaded;
        Ok(info)
    }

    pub fn inspect_on_disk(state_dir: &Path) -> Result<TlsCertInfo> {
        let tls_dir = state_dir.join(TLS_DIR_NAME);
        let cert_path = tls_dir.join(CERT_FILE_NAME);
        let meta_path = tls_dir.join(META_FILE_NAME);
        ensure!(
            cert_path.is_file(),
            "Management certificate not found at {}",
            cert_path.display()
        );
        let cert_pem = read_bounded_pem(&cert_path)?;
        let self_signed = fs::read(&meta_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<TlsMetaFile>(&raw).ok())
            .map(|m| m.self_signed)
            .unwrap_or(false);
        let chain = parse_cert_chain(&cert_pem)?;
        extract_cert_info(&chain[0], self_signed, false)
    }
}

fn ensure_tls_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(dir)
            .with_context(|| format!("Failed to create TLS directory {}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "TLS directory must be a regular directory"
    );
    Ok(())
}

fn read_bounded_pem(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "TLS PEM path {} must be a regular file",
        path.display()
    );
    ensure!(
        meta.len() as usize <= MAX_TLS_PEM_BYTES,
        "TLS PEM file exceeds {} bytes limit",
        MAX_TLS_PEM_BYTES
    );
    let raw = fs::read_to_string(path)?;
    Ok(raw)
}

fn generate_and_persist_self_signed(
    tls_dir: &Path,
    listen_addr: SocketAddr,
    local_ips: &[IpAddr],
    hostname: Option<&str>,
) -> Result<LoadedTls> {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        hostname
            .filter(|h| !h.trim().is_empty())
            .unwrap_or("Surge Linux Server"),
    );
    params.distinguished_name = dn;
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(SELF_SIGNED_VALIDITY_DAYS);
    params.serial_number = Some(random_serial_number()?);
    // Explicitly a leaf certificate (`BasicConstraints: CA=false`).
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let mut dns_sans = BTreeSet::new();
    let mut ip_sans = BTreeSet::new();
    dns_sans.insert("localhost".to_owned());
    ip_sans.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ip_sans.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));

    if !listen_addr.ip().is_unspecified() {
        ip_sans.insert(listen_addr.ip().to_canonical());
    } else {
        for ip in local_ips {
            if !ip.is_unspecified() {
                ip_sans.insert(ip.to_canonical());
            }
        }
    }
    if let Some(host) = hostname {
        let host = host.trim().trim_end_matches('.');
        if !host.is_empty() && host.parse::<IpAddr>().is_err() && is_valid_dns_san(host) {
            dns_sans.insert(host.to_ascii_lowercase());
        }
    }

    params.subject_alt_names.clear();
    for dns in dns_sans {
        if let Ok(ia5) = dns.try_into() {
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }
    for ip in ip_sans {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    }

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("Failed to generate ECDSA P-256 management TLS key")?;
    let cert = params
        .self_signed(&key_pair)
        .context("Failed to self-sign management TLS leaf certificate")?;
    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());

    let loaded = parse_and_validate_tls(&cert_pem, &key_pem, true)?;
    persist_tls_files(tls_dir, &cert_pem, &key_pem, true)?;
    Ok(loaded)
}

fn persist_tls_files(
    tls_dir: &Path,
    cert_pem: &str,
    key_pem: &str,
    self_signed: bool,
) -> Result<()> {
    // Write private key first with 0600 permissions before publishing the cert.
    atomic_write_with_mode(&tls_dir.join(KEY_FILE_NAME), key_pem.as_bytes(), 0o600)?;
    atomic_write_with_mode(&tls_dir.join(CERT_FILE_NAME), cert_pem.as_bytes(), 0o644)?;
    let meta = serde_json::to_vec_pretty(&TlsMetaFile { self_signed })?;
    atomic_write_with_mode(&tls_dir.join(META_FILE_NAME), &meta, 0o600)?;
    Ok(())
}

fn atomic_write_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().context("Missing parent directory")?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    fs::set_permissions(tmp.path(), Permissions::from_mode(mode))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    fs::set_permissions(path, Permissions::from_mode(mode))?;
    Ok(())
}

fn parse_cert_chain(cert_pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    ensure!(
        !cert_pem.trim().is_empty()
            && cert_pem.len() <= MAX_TLS_PEM_BYTES
            && !cert_pem.contains('\0'),
        "Certificate PEM must be non-empty and at most 64 KiB"
    );
    let mut chain = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        let cert = item.context("Invalid certificate PEM block")?;
        chain.push(cert);
    }
    ensure!(
        !chain.is_empty(),
        "Certificate PEM contains no valid X.509 certificates"
    );
    Ok(chain)
}

fn parse_and_validate_tls(cert_pem: &str, key_pem: &str, self_signed: bool) -> Result<LoadedTls> {
    ensure!(
        !key_pem.trim().is_empty() && key_pem.len() <= MAX_TLS_PEM_BYTES && !key_pem.contains('\0'),
        "Private key PEM must be non-empty and at most 64 KiB"
    );
    let chain = parse_cert_chain(cert_pem)?;
    let key_der =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("Invalid private key PEM")?;

    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .context("Unsupported or invalid TLS private key")?;
    let certified_key = CertifiedKey::new(chain.clone(), signing_key);
    certified_key
        .keys_match()
        .context("TLS certificate public key does not match the provided private key")?;

    let info = extract_cert_info(&chain[0], self_signed, true)?;
    Ok(LoadedTls {
        certified_key: Arc::new(certified_key),
        info,
    })
}

fn extract_cert_info(
    leaf_der: &CertificateDer<'_>,
    self_signed: bool,
    enforce_unexpired: bool,
) -> Result<TlsCertInfo> {
    let (remaining, cert) = parse_x509_certificate(leaf_der.as_ref())
        .map_err(|_| anyhow::anyhow!("Invalid X.509 leaf certificate"))?;
    ensure!(
        remaining.is_empty(),
        "Unexpected trailing bytes in X.509 leaf certificate"
    );

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let not_before = DateTime::<Utc>::from_timestamp(not_before_ts, 0)
        .context("Invalid certificate notBefore timestamp")?;
    let not_after = DateTime::<Utc>::from_timestamp(not_after_ts, 0)
        .context("Invalid certificate notAfter timestamp")?;

    if enforce_unexpired {
        let now = Utc::now();
        ensure!(not_after > now, "TLS certificate has expired");
    }

    let mut sans = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => {
                    let s = dns.trim().to_ascii_lowercase();
                    if !s.is_empty() && !sans.contains(&s) {
                        sans.push(s);
                    }
                }
                GeneralName::IPAddress(bytes) => {
                    let ip_str = match bytes.len() {
                        4 => {
                            Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
                        }
                        16 => {
                            let arr: [u8; 16] = (*bytes).try_into().ok().unwrap();
                            Some(Ipv6Addr::from(arr).to_string())
                        }
                        _ => None,
                    };
                    if let Some(ip_str) = ip_str {
                        if !sans.contains(&ip_str) {
                            sans.push(ip_str);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let sha256_fingerprint: String = Sha256::digest(leaf_der.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    Ok(TlsCertInfo {
        self_signed,
        subject: cert.subject().to_string(),
        sans,
        sha256_fingerprint,
        not_before: not_before.to_rfc3339(),
        not_after: not_after.to_rfc3339(),
    })
}

fn random_serial_number() -> Result<rcgen::SerialNumber> {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|err| anyhow::anyhow!("CSPRNG failed: {err}"))?;
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(bytes.to_vec().into())
}

fn is_valid_dns_san(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn system_hostname() -> Option<String> {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let host = raw.trim();
        if !host.is_empty() {
            return Some(host.to_owned());
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let host = raw.trim();
        if !host.is_empty() {
            return Some(host.to_owned());
        }
    }
    None
}

#[cfg(test)]
pub fn validate_pem_cert_leaf_is_not_ca_for_test(cert_pem: &str) -> Result<bool> {
    let chain = parse_cert_chain(cert_pem)?;
    let (_, cert) = parse_x509_certificate(chain[0].as_ref())
        .map_err(|_| anyhow::anyhow!("Invalid X.509 cert"))?;
    Ok(!cert.is_ca())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn generates_ecdsa_leaf_cert_with_correct_permissions_and_hot_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mgr = TlsManager::load_or_generate(dir.path(), addr, &[], Some("surge-box")).unwrap();

        let info = mgr.info();
        assert!(info.self_signed);
        assert_eq!(info.sha256_fingerprint.len(), 64);
        assert!(info.sans.contains(&"localhost".to_owned()));
        assert!(info.sans.contains(&"127.0.0.1".to_owned()));
        assert!(info.sans.contains(&"surge-box".to_owned()));

        let cert_path = dir.path().join("tls/mgmt-cert.pem");
        let key_path = dir.path().join("tls/mgmt-key.pem");
        assert_eq!(fs::metadata(&cert_path).unwrap().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);

        let cert_pem = fs::read_to_string(&cert_path).unwrap();
        assert!(validate_pem_cert_leaf_is_not_ca_for_test(&cert_pem).unwrap());

        // Generate a second custom cert and hot-swap it.
        let mut params = CertificateParams::new(vec!["panel.example.local".to_owned()]).unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        let key2 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert2 = params.self_signed(&key2).unwrap();
        let wrong_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        // Mismatched key must be rejected.
        assert!(mgr
            .replace_certificate(&cert2.pem(), &wrong_key.serialize_pem())
            .is_err());

        // Matching custom cert succeeds and updates fingerprint.
        let replaced = mgr
            .replace_certificate(&cert2.pem(), &key2.serialize_pem())
            .unwrap();
        assert!(!replaced.self_signed);
        assert_ne!(replaced.sha256_fingerprint, info.sha256_fingerprint);
        assert!(replaced.sans.contains(&"panel.example.local".to_owned()));

        // Disk inspection matches.
        let inspected = TlsManager::inspect_on_disk(dir.path()).unwrap();
        assert_eq!(inspected.sha256_fingerprint, replaced.sha256_fingerprint);
    }

    #[test]
    fn rejects_expired_custom_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mgr = TlsManager::load_or_generate(dir.path(), addr, &[], None).unwrap();

        let mut params = CertificateParams::new(vec!["expired.local".to_owned()]).unwrap();
        let past = OffsetDateTime::now_utc() - Duration::days(10);
        params.not_before = past - Duration::days(10);
        params.not_after = past;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();

        assert!(mgr
            .replace_certificate(&cert.pem(), &key.serialize_pem())
            .is_err());
    }
}
