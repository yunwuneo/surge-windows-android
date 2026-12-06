use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rand::TryRngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::NamedTempFile;
use time::{Duration, OffsetDateTime};
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

const CERT_FILE: &str = "ca.crt.pem";
const KEY_FILE: &str = "ca.key.pem";
const META_FILE: &str = "ca.meta.json";
const PENDING_FILE: &str = ".ca.pending";
const KEY_ALGORITHM: &str = "ECDSA P-256";
const LEAF_CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaInfo {
    pub exists: bool,
    pub common_name: Option<String>,
    pub sha256_fingerprint: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub remaining_days: Option<i64>,
    pub key_algorithm: String,
    pub cert_pem_path: PathBuf,
}

struct Root {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    key_pem: Zeroizing<String>,
    info: CaInfo,
}

impl Root {
    fn expiry(&self) -> Result<OffsetDateTime> {
        let timestamp = self
            .info
            .not_after
            .context("Invalid CA expiry")?
            .timestamp();
        Ok(OffsetDateTime::from_unix_timestamp(timestamp)?)
    }
}

struct CachedLeaf {
    config: Arc<ServerConfig>,
    expires: OffsetDateTime,
}

impl CachedLeaf {
    fn is_reusable(&self, root_expiry: OffsetDateTime) -> bool {
        let now = OffsetDateTime::now_utc();
        self.expires > now + Duration::days(7)
            || (self.expires == root_expiry && self.expires > now + Duration::hours(1))
    }
}

pub struct CaManager {
    directory: PathBuf,
    persistence: Mutex<()>,
    root: RwLock<Option<Arc<Root>>>,
    leaves: Mutex<LruCache<(String, bool), CachedLeaf>>,
    private_file_protection: Option<PrivateFileProtection>,
}

type PrivateFileProtection = Box<dyn Fn(&Path) -> Result<()> + Send + Sync>;

impl CaManager {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self {
            directory: data_dir.as_ref().join("mitm"),
            persistence: Mutex::new(()),
            root: RwLock::new(None),
            leaves: Mutex::new(LruCache::new(LEAF_CACHE_CAPACITY)),
            private_file_protection: None,
        }
    }

    pub fn with_private_file_protection(
        mut self,
        protect: impl Fn(&Path) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.private_file_protection = Some(Box::new(protect));
        self
    }

    fn protect_private_file(&self, path: &Path) -> Result<()> {
        ensure!(
            !fs::symlink_metadata(path)?.file_type().is_symlink(),
            "CA private file cannot be a symbolic link"
        );
        if let Some(protect) = &self.private_file_protection {
            protect(path)?;
        }
        Ok(())
    }

    pub fn is_present_on_disk(&self) -> Result<bool> {
        Ok(self.directory.join(CERT_FILE).try_exists()?
            || self.directory.join(KEY_FILE).try_exists()?
            || self.directory.join(PENDING_FILE).try_exists()?)
    }

    pub fn ensure_or_load(&self) -> Result<CaInfo> {
        self.generate(false)
    }

    pub fn generate(&self, force_reset: bool) -> Result<CaInfo> {
        let _persistence = self.persistence.lock();
        let cert_path = self.directory.join(CERT_FILE);
        let key_path = self.directory.join(KEY_FILE);
        let pending_path = self.directory.join(PENDING_FILE);
        if !force_reset && pending_path.try_exists()? {
            self.protect_private_file(&pending_path)?;
            let pending = Zeroizing::new(fs::read_to_string(&pending_path)?);
            let (cert, key) = pending
                .split_once("-----BEGIN PRIVATE KEY-----")
                .context("Invalid pending CA files")?;
            let key = Zeroizing::new(format!("-----BEGIN PRIVATE KEY-----{key}"));
            let root = read_root(cert.to_string(), key, &cert_path)?;
            self.persist(&root)?;
            return Ok(self.publish(root));
        }
        if !force_reset {
            if let Some(root) = self.root.read().as_ref() {
                return Ok(current_info(root));
            }
        }

        create_private_directory(&self.directory)?;
        let root = if force_reset || (!cert_path.try_exists()? && !key_path.try_exists()?) {
            let now = OffsetDateTime::now_utc();
            let suffix = random_bytes::<3>()?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let mut params = CertificateParams::default();
            params.distinguished_name.push(
                DnType::CommonName,
                format!("Surge for Windows Generated CA ({suffix})"),
            );
            params.not_before = now - Duration::days(1);
            params.not_after = now + Duration::days(820);
            params.serial_number = Some(serial_number()?);
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let signer = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
            let pem = params.self_signed(&signer)?.pem();
            let root = read_root(pem, Zeroizing::new(signer.serialize_pem()), &cert_path)?;
            // Finish a partially committed reset on the next load.
            let mut pending = Zeroizing::new(root.cert_pem.clone());
            pending.push_str(&root.key_pem);
            atomic_write(
                &pending_path,
                pending.as_bytes(),
                self.private_file_protection.as_deref(),
            )?;
            self.persist(&root)?;
            root
        } else {
            self.protect_private_file(&key_path)?;
            read_root(
                fs::read_to_string(&cert_path)?,
                Zeroizing::new(fs::read_to_string(key_path)?),
                &cert_path,
            )?
        };
        Ok(self.publish(root))
    }

    fn persist(&self, root: &Root) -> Result<()> {
        atomic_write(
            &self.directory.join(CERT_FILE),
            root.cert_pem.as_bytes(),
            None,
        )?;
        atomic_write(
            &self.directory.join(KEY_FILE),
            root.key_pem.as_bytes(),
            self.private_file_protection.as_deref(),
        )?;
        atomic_write(
            &self.directory.join(META_FILE),
            &serde_json::to_vec_pretty(&current_info(root))?,
            None,
        )?;
        fs::remove_file(self.directory.join(PENDING_FILE))?;
        Ok(())
    }

    fn publish(&self, root: Root) -> CaInfo {
        let info = current_info(&root);
        let mut slot = self.root.write();
        *slot = Some(Arc::new(root));
        self.clear_leaf_cache();
        info
    }

    pub fn info(&self) -> CaInfo {
        self.root
            .read()
            .as_ref()
            .map(|root| current_info(root))
            .unwrap_or_else(|| CaInfo {
                exists: false,
                common_name: None,
                sha256_fingerprint: None,
                not_before: None,
                not_after: None,
                remaining_days: None,
                key_algorithm: KEY_ALGORITHM.to_string(),
                cert_pem_path: self.directory.join(CERT_FILE),
            })
    }

    pub fn cert_pem(&self) -> Option<String> {
        self.root.read().as_ref().map(|root| root.cert_pem.clone())
    }

    pub fn cert_der(&self) -> Option<CertificateDer<'static>> {
        self.root.read().as_ref().map(|root| root.cert_der.clone())
    }

    pub fn persisted_cert_der(&self) -> Result<CertificateDer<'static>> {
        use rustls_pki_types::pem::PemObject;
        Ok(CertificateDer::from_pem_file(
            self.directory.join(CERT_FILE),
        )?)
    }

    pub fn clear_leaf_cache(&self) {
        self.leaves.lock().clear();
    }

    pub fn get_or_issue_leaf(&self, host: &str, alpn_h2: bool) -> Result<Arc<ServerConfig>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host);
        let key = (host.to_string(), alpn_h2);
        loop {
            let (root, root_expiry) = {
                let slot = self.root.read();
                let root = slot.as_ref().context("MITM CA has not been loaded")?;
                let root_expiry = root.expiry()?;
                if let Some(leaf) = self
                    .leaves
                    .lock()
                    .get(&key)
                    .filter(|leaf| leaf.is_reusable(root_expiry))
                {
                    return Ok(Arc::clone(&leaf.config));
                }
                (Arc::clone(root), root_expiry)
            };
            let leaf = issue_leaf(&root, host, alpn_h2)?;
            let current = self.root.read();
            if current
                .as_ref()
                .is_some_and(|value| Arc::ptr_eq(value, &root))
            {
                let mut leaves = self.leaves.lock();
                if let Some(existing) = leaves
                    .get(&key)
                    .filter(|leaf| leaf.is_reusable(root_expiry))
                {
                    return Ok(Arc::clone(&existing.config));
                }
                let config = Arc::clone(&leaf.config);
                leaves.put(key, leaf);
                return Ok(config);
            }
        }
    }
}

fn read_root(cert_pem: String, key_pem: Zeroizing<String>, cert_path: &Path) -> Result<Root> {
    use rustls_pki_types::pem::PemObject;
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    let (remaining, cert) = parse_x509_certificate(cert_der.as_ref())
        .map_err(|_| anyhow::anyhow!("Invalid CA certificate"))?;
    ensure!(
        remaining.is_empty(),
        "Unexpected data after the CA certificate"
    );
    let signer = KeyPair::from_pem(&key_pem)?;
    ensure!(
        signer.algorithm() == &PKCS_ECDSA_P256_SHA256
            && cert.public_key().subject_public_key.data.as_ref() == signer.public_key_raw(),
        "CA certificate and ECDSA P-256 key do not match"
    );
    ensure!(cert.is_ca(), "Managed certificate is not a CA");
    Issuer::from_ca_cert_der(&cert_der, signer)?;
    // Serialize the parsed public certificate without copying other blocks from the input file.
    let encoded = STANDARD.encode(&cert_der);
    let line_ending = if cfg!(windows) { "\r\n" } else { "\n" };
    let mut cert_pem = format!("-----BEGIN CERTIFICATE-----{line_ending}");
    for start in (0..encoded.len()).step_by(64) {
        cert_pem.push_str(&encoded[start..(start + 64).min(encoded.len())]);
        cert_pem.push_str(line_ending);
    }
    cert_pem.push_str("-----END CERTIFICATE-----");
    cert_pem.push_str(line_ending);
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .map(str::to_string);
    let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0);
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0);
    let info = CaInfo {
        exists: true,
        common_name,
        sha256_fingerprint: Some(
            Sha256::digest(&cert_der)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        ),
        not_before,
        not_after,
        remaining_days: None,
        key_algorithm: KEY_ALGORITHM.to_string(),
        cert_pem_path: cert_path.to_owned(),
    };
    Ok(Root {
        cert_pem,
        cert_der,
        key_pem,
        info,
    })
}

fn current_info(root: &Root) -> CaInfo {
    let mut info = root.info.clone();
    info.remaining_days = info
        .not_after
        .map(|expires| (expires - Utc::now()).num_days());
    info
}

fn issue_leaf(root: &Root, host: &str, h2: bool) -> Result<CachedLeaf> {
    let now = OffsetDateTime::now_utc();
    let root_expiry = root.expiry()?;
    ensure!(root_expiry > now, "Managed CA has expired");
    let mut params = CertificateParams::new(vec![host.to_string()])?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, host);
    params.distinguished_name = name;
    // CertificateParams::new distinguishes IP addresses and DNS names.
    if let Ok(ip) = host.parse::<IpAddr>() {
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(ip)];
    } else {
        rustls_pki_types::DnsName::try_from(host).context("Invalid leaf DNS name")?;
    }
    params.serial_number = Some(serial_number()?);
    params.not_before = now - Duration::days(1);
    params.not_after = (now + Duration::days(390)).min(root_expiry);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let expiry = params.not_after;
    let signer = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let issuer = Issuer::from_ca_cert_pem(&root.cert_pem, KeyPair::from_pem(&root.key_pem)?)?;
    let leaf = params.signed_by(&signer, &issuer)?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(signer.serialize_der()).into(),
            )?;
    config.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(CachedLeaf {
        config: Arc::new(config),
        expires: expiry,
    })
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    rand::rngs::OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

fn serial_number() -> Result<rcgen::SerialNumber> {
    let mut bytes = random_bytes::<16>()?;
    bytes[0] |= 0x80;
    Ok(bytes.to_vec().into())
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn atomic_write(
    path: &Path,
    bytes: &[u8],
    protect: Option<&(dyn Fn(&Path) -> Result<()> + Send + Sync)>,
) -> Result<()> {
    let directory = path.parent().context("Missing CA directory")?;
    let mut file = NamedTempFile::new_in(directory)?;
    if let Some(protect) = protect {
        protect(file.path())?;
    }
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reloads_p256_ca_without_changing_identity() {
        let data = tempfile::tempdir().unwrap();
        let ca = CaManager::new(data.path());
        assert!(!ca.info().exists);
        let info = ca.ensure_or_load().unwrap();
        assert!(info.exists);
        assert_eq!(info.key_algorithm, "ECDSA P-256");
        assert_eq!(info.sha256_fingerprint.as_ref().unwrap().len(), 64);
        assert!(info
            .common_name
            .unwrap()
            .starts_with("Surge for Windows Generated CA ("));
        assert_eq!(
            (info.not_after.unwrap() - info.not_before.unwrap()).num_days(),
            821
        );
        assert!(info.cert_pem_path.is_file());
        assert!(data.path().join("mitm").join(META_FILE).is_file());
        let der = ca.cert_der().unwrap();
        let (_, parsed) = parse_x509_certificate(der.as_ref()).unwrap();
        assert!(parsed.is_ca());
        assert_eq!(
            parsed
                .basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        let key_usage = parsed.key_usage().unwrap().unwrap();
        assert!(key_usage.value.key_cert_sign() && key_usage.value.crl_sign());

        let reloaded = CaManager::new(data.path());
        let loaded = reloaded.ensure_or_load().unwrap();
        assert_eq!(info.sha256_fingerprint, loaded.sha256_fingerprint);
        assert_eq!(reloaded.cert_der().unwrap(), der);
        assert_eq!(reloaded.cert_pem(), ca.cert_pem());
    }

    #[tokio::test]
    async fn leaf_uses_ip_san_and_server_auth_eku() {
        let data = tempfile::tempdir().unwrap();
        let ca = CaManager::new(data.path());
        ca.ensure_or_load().unwrap();
        let config = ca.get_or_issue_leaf("[2001:db8::1]", false).unwrap();
        let (client, server) = tokio::io::duplex(8192);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der().unwrap()).unwrap();
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let (stream, _) = tokio::try_join!(
            connector.connect(
                rustls_pki_types::ServerName::try_from("2001:db8::1").unwrap(),
                client
            ),
            acceptor.accept(server),
        )
        .unwrap();
        let leaf = &stream.get_ref().1.peer_certificates().unwrap()[0];
        let (_, cert) = parse_x509_certificate(leaf.as_ref()).unwrap();
        assert!(
            cert.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        assert!(
            matches!(cert.subject_alternative_name().unwrap().unwrap().value.general_names.as_slice(),
            [x509_parser::extensions::GeneralName::IPAddress(bytes)] if bytes.len() == 16)
        );
    }

    #[test]
    fn leaf_cache_is_bounded_expiry_sensitive_and_cleared_on_reset() {
        let data = tempfile::tempdir().unwrap();
        let ca = CaManager::new(data.path());
        let root = ca.ensure_or_load().unwrap();
        let leaf = ca.get_or_issue_leaf("Example.Test.", true).unwrap();
        assert!(Arc::ptr_eq(
            &leaf,
            &ca.get_or_issue_leaf("example.test", true).unwrap()
        ));
        assert_eq!(leaf.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        let http1_leaf = ca.get_or_issue_leaf("example.test", false).unwrap();
        assert!(!Arc::ptr_eq(&leaf, &http1_leaf));
        let key = ("example.test".to_string(), true);
        ca.leaves.lock().get_mut(&key).unwrap().expires =
            OffsetDateTime::now_utc() + Duration::days(6);
        assert!(!Arc::ptr_eq(
            &leaf,
            &ca.get_or_issue_leaf("example.test", true).unwrap()
        ));
        for index in 0..512 {
            ca.get_or_issue_leaf(&format!("leaf-{index}.test"), false)
                .unwrap();
        }
        assert_eq!(ca.leaves.lock().len(), 512);
        assert!(ca.leaves.lock().peek(&key).is_none());
        ca.clear_leaf_cache();
        assert!(ca.leaves.lock().is_empty());
        ca.get_or_issue_leaf("example.test", false).unwrap();
        assert_ne!(
            ca.generate(true).unwrap().sha256_fingerprint,
            root.sha256_fingerprint
        );
        assert!(ca.leaves.lock().is_empty());
    }

    #[test]
    fn reuses_leaf_until_one_hour_before_its_root_expires() {
        let data = tempfile::tempdir().unwrap();
        let ca = CaManager::new(data.path());
        ca.ensure_or_load().unwrap();
        let key = ("example.test".to_string(), false);
        for (remaining, reused) in [(Duration::days(3), true), (Duration::minutes(40), false)] {
            ca.clear_leaf_cache();
            ca.root
                .write()
                .as_mut()
                .and_then(Arc::get_mut)
                .unwrap()
                .info
                .not_after =
                Some(Utc::now() + chrono::Duration::seconds(remaining.whole_seconds()));
            let first = ca.get_or_issue_leaf(&key.0, key.1).unwrap();
            assert_eq!(
                ca.leaves.lock().peek(&key).unwrap().expires,
                ca.root.read().as_ref().unwrap().expiry().unwrap()
            );
            let second = ca.get_or_issue_leaf(&key.0, key.1).unwrap();
            assert_eq!(Arc::ptr_eq(&first, &second), reused);
        }
    }

    #[test]
    fn recovers_a_ca_reset_interrupted_between_file_replacements() {
        let data = tempfile::tempdir().unwrap();
        let ca = CaManager::new(data.path());
        let expected = ca.ensure_or_load().unwrap();
        let root = ca.root.read().as_ref().unwrap().clone();
        let mut pending = Zeroizing::new(root.cert_pem.clone());
        pending.push_str(&root.key_pem);
        atomic_write(&ca.directory.join(PENDING_FILE), pending.as_bytes(), None).unwrap();
        fs::write(ca.directory.join(KEY_FILE), "interrupted").unwrap();
        let recovery = CaManager::new(data.path());
        assert_eq!(
            recovery.ensure_or_load().unwrap().sha256_fingerprint,
            expected.sha256_fingerprint
        );
        assert!(!ca.directory.join(PENDING_FILE).exists());
        assert!(recovery.get_or_issue_leaf("recovered.test", false).is_ok());
    }
}
