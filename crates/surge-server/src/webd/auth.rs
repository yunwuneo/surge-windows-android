#![cfg(target_os = "linux")]

use super::security::constant_time_eq_str;
use anyhow::{ensure, Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::header::{self, HeaderMap};
use parking_lot::RwLock;
use rand::TryRngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, DirBuilder, Permissions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;
use tokio::sync::{broadcast, Mutex as AsyncMutex, Semaphore};
use zeroize::Zeroizing;

pub const SESSION_COOKIE_NAME: &str = "__Host-surge_session";
pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_PASSWORD_LEN: usize = 128;
pub const MAX_ACTIVE_SESSIONS: usize = 8;
pub const DEFAULT_IDLE_TIMEOUT_MINS: u32 = 30;
pub const ABSOLUTE_SESSION_SECS: i64 = 12 * 3600;

const ARGON2_MEMORY_KIB: u32 = 19_456;
const ARGON2_TIME_COST: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;
const ARGON2_MAX_CONCURRENCY: usize = 2;

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(15 * 60);
const RATE_LIMIT_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const RATE_LIMIT_GLOBAL_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_GLOBAL_MAX: usize = 30;
const RATE_LIMIT_MAX_TRACKED_IPS: usize = 4096;
const MAX_INFLIGHT_AUTH_PER_IP: usize = 2;

const BOOTSTRAP_FILE: &str = "bootstrap.json";
const AUTH_FILE: &str = "auth.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapFile {
    version: u32,
    token_hash: String,
    created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthFile {
    version: u32,
    password_hash: String,
    password_generation: u64,
    updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRevocation {
    Single(String),
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub authenticated: bool,
    pub csrf_token: String,
    pub expires_at: String,
    pub idle_expires_at: String,
}

#[derive(Debug, Clone)]
pub struct ValidatedSession {
    pub token_hash: String,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
}

impl ValidatedSession {
    pub fn to_info(&self) -> SessionInfo {
        SessionInfo {
            authenticated: true,
            csrf_token: self.csrf_token.clone(),
            expires_at: self.expires_at.to_rfc3339(),
            idle_expires_at: self.idle_expires_at.to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone)]
struct SessionRecord {
    token_hash: String,
    csrf_token: String,
    password_generation: u64,
    expires_at: DateTime<Utc>,
    idle_expires_at: DateTime<Utc>,
    last_used: Instant,
}

#[derive(Debug, Clone)]
struct IpFailureState {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Default)]
struct RateLimiterState {
    per_ip: HashMap<IpAddr, IpFailureState>,
    in_flight: HashMap<IpAddr, usize>,
    global_attempts: VecDeque<Instant>,
}

struct InFlightGuard<'a> {
    limiter: &'a RwLock<RateLimiterState>,
    ip: IpAddr,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut limiter = self.limiter.write();
        if let Some(count) = limiter.in_flight.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                limiter.in_flight.remove(&self.ip);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedAuthGen {
    mtime_sec: i64,
    mtime_nsec: i64,
    ino: u64,
    size: u64,
    password_generation: u64,
}

#[derive(Debug)]
pub enum AuthError {
    AlreadyInitialized,
    NotInitialized,
    InvalidBootstrapToken,
    WeakPassword(String),
    InvalidCredentials {
        remaining_attempts: u32,
    },
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },
    Internal(anyhow::Error),
}

pub struct AuthManager {
    state_dir: PathBuf,
    argon2_sem: Arc<Semaphore>,
    mutation_lock: AsyncMutex<()>,
    sessions: RwLock<HashMap<String, SessionRecord>>,
    rate_limiter: RwLock<RateLimiterState>,
    auth_gen_cache: RwLock<Option<CachedAuthGen>>,
    idle_timeout_secs: RwLock<i64>,
    env_idle_override_secs: Option<i64>,
    revocations: broadcast::Sender<SessionRevocation>,
}

impl AuthManager {
    pub fn new(state_dir: PathBuf, session_idle_minutes: u32) -> Result<Arc<Self>> {
        ensure_state_dir(&state_dir)?;
        let env_idle_override_secs = std::env::var("SURGE_WEBD_SESSION_IDLE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|v| *v >= 1);
        let idle_secs = env_idle_override_secs
            .unwrap_or_else(|| i64::from(session_idle_minutes.clamp(5, 720)) * 60);

        let mgr = Arc::new(Self {
            state_dir,
            argon2_sem: Arc::new(Semaphore::new(ARGON2_MAX_CONCURRENCY)),
            mutation_lock: AsyncMutex::new(()),
            sessions: RwLock::new(HashMap::new()),
            rate_limiter: RwLock::new(RateLimiterState::default()),
            auth_gen_cache: RwLock::new(None),
            idle_timeout_secs: RwLock::new(idle_secs),
            env_idle_override_secs,
            revocations: broadcast::channel(64).0,
        });

        // If uninitialized and no bootstrap.json exists yet, create a sealed hash so
        // /setup is locked until the local admin runs `surge-server web bootstrap-token`.
        if !mgr.is_initialized() && !mgr.bootstrap_path().exists() {
            let _ = mint_bootstrap_token_on_disk(&mgr.state_dir)?;
        }

        Ok(mgr)
    }

    pub fn set_idle_minutes(&self, minutes: u32) {
        if self.env_idle_override_secs.is_none() {
            *self.idle_timeout_secs.write() = i64::from(minutes.clamp(5, 720)) * 60;
        }
    }

    pub fn subscribe_revocations(&self) -> broadcast::Receiver<SessionRevocation> {
        self.revocations.subscribe()
    }

    pub fn is_initialized(&self) -> bool {
        self.auth_path().is_file()
    }

    fn auth_path(&self) -> PathBuf {
        self.state_dir.join(AUTH_FILE)
    }

    fn bootstrap_path(&self) -> PathBuf {
        self.state_dir.join(BOOTSTRAP_FILE)
    }

    fn load_auth_file(&self) -> Result<Option<AuthFile>> {
        let path = self.auth_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).context("Failed to read auth.json")?;
        let parsed: AuthFile = serde_json::from_slice(&raw).context("Invalid auth.json")?;
        Ok(Some(parsed))
    }

    fn load_bootstrap_file(&self) -> Result<Option<BootstrapFile>> {
        let path = self.bootstrap_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).context("Failed to read bootstrap.json")?;
        let parsed: BootstrapFile =
            serde_json::from_slice(&raw).context("Invalid bootstrap.json")?;
        Ok(Some(parsed))
    }

    fn current_password_generation(&self) -> Option<u64> {
        let meta = fs::metadata(self.auth_path()).ok()?;
        let mtime_sec = meta.mtime();
        let mtime_nsec = meta.mtime_nsec();
        let ino = meta.ino();
        let size = meta.size();
        if let Some(cached) = *self.auth_gen_cache.read() {
            if cached.mtime_sec == mtime_sec
                && cached.mtime_nsec == mtime_nsec
                && cached.ino == ino
                && cached.size == size
            {
                return Some(cached.password_generation);
            }
        }
        let gen = self.load_auth_file().ok().flatten()?.password_generation;
        *self.auth_gen_cache.write() = Some(CachedAuthGen {
            mtime_sec,
            mtime_nsec,
            ino,
            size,
            password_generation: gen,
        });
        Some(gen)
    }

    fn invalidate_auth_gen_cache(&self) {
        *self.auth_gen_cache.write() = None;
    }

    fn check_rate_limit(&self, peer_ip: IpAddr) -> Result<InFlightGuard<'_>, AuthError> {
        let ip = peer_ip.to_canonical();
        let now = Instant::now();
        let mut limiter = self.rate_limiter.write();

        // Global rate limit: 30 attempts per minute.
        while let Some(&front) = limiter.global_attempts.front() {
            if now.duration_since(front) >= RATE_LIMIT_GLOBAL_WINDOW {
                limiter.global_attempts.pop_front();
            } else {
                break;
            }
        }
        if limiter.global_attempts.len() >= RATE_LIMIT_GLOBAL_MAX {
            let retry = limiter
                .global_attempts
                .front()
                .map(|front| {
                    RATE_LIMIT_GLOBAL_WINDOW
                        .saturating_sub(now.duration_since(*front))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(AuthError::RateLimited {
                retry_after_secs: retry,
                message: "全局认证请求过于频繁，请稍后重试".to_owned(),
            });
        }

        // Per-IP lockout / backoff check.
        if let Some(entry) = limiter.per_ip.get(&ip) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    let retry = until.duration_since(now).as_secs().max(1);
                    return Err(AuthError::RateLimited {
                        retry_after_secs: retry,
                        message: "认证失败次数过多，请等待冷却后重试".to_owned(),
                    });
                }
            }
        }

        // Per-IP concurrent in-flight authentication cap to stop burst bypass while Argon2 runs.
        let active = limiter.in_flight.get(&ip).copied().unwrap_or(0);
        if active >= MAX_INFLIGHT_AUTH_PER_IP {
            return Err(AuthError::RateLimited {
                retry_after_secs: 1,
                message: "当前来源 IP 并发认证请求过多，请稍后重试".to_owned(),
            });
        }

        *limiter.in_flight.entry(ip).or_insert(0) += 1;
        limiter.global_attempts.push_back(now);
        Ok(InFlightGuard {
            limiter: &self.rate_limiter,
            ip,
        })
    }

    fn record_auth_failure(&self, peer_ip: IpAddr) -> u32 {
        let ip = peer_ip.to_canonical();
        let now = Instant::now();
        let mut limiter = self.rate_limiter.write();

        if limiter.per_ip.len() >= RATE_LIMIT_MAX_TRACKED_IPS && !limiter.per_ip.contains_key(&ip) {
            limiter.per_ip.retain(|_, state| {
                now.duration_since(state.window_start) < RATE_LIMIT_WINDOW
                    || state.locked_until.is_some_and(|u| u > now)
            });
            if limiter.per_ip.len() >= RATE_LIMIT_MAX_TRACKED_IPS {
                if let Some(oldest_ip) = limiter
                    .per_ip
                    .iter()
                    .min_by_key(|(_, st)| st.window_start)
                    .map(|(k, _)| *k)
                {
                    limiter.per_ip.remove(&oldest_ip);
                }
            }
        }

        let entry = limiter.per_ip.entry(ip).or_insert(IpFailureState {
            failures: 0,
            window_start: now,
            locked_until: None,
        });

        if now.duration_since(entry.window_start) >= RATE_LIMIT_WINDOW
            && entry.locked_until.is_none_or(|u| now >= u)
        {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }

        entry.failures = entry.failures.saturating_add(1);
        let lockout = match entry.failures {
            0..=4 => None,
            5 => Some(Duration::from_secs(2)),
            6 => Some(Duration::from_secs(4)),
            7 => Some(Duration::from_secs(8)),
            8 => Some(Duration::from_secs(16)),
            9 => Some(Duration::from_secs(32)),
            _ => Some(RATE_LIMIT_LOCKOUT),
        };
        if let Some(delay) = lockout {
            entry.locked_until = Some(now + delay);
        }

        10u32.saturating_sub(entry.failures)
    }

    fn clear_auth_failures(&self, peer_ip: IpAddr) {
        self.rate_limiter
            .write()
            .per_ip
            .remove(&peer_ip.to_canonical());
    }

    pub async fn setup(
        &self,
        peer_ip: IpAddr,
        bootstrap_token: &str,
        password: &str,
    ) -> Result<(String, ValidatedSession), AuthError> {
        if self.is_initialized() {
            return Err(AuthError::AlreadyInitialized);
        }
        let _inflight = self.check_rate_limit(peer_ip)?;
        let _mutation = self.mutation_lock.lock().await;

        // Re-check initialized under serialization lock to eliminate setup TOCTOU races.
        if self.is_initialized() {
            return Err(AuthError::AlreadyInitialized);
        }

        let bootstrap = self
            .load_bootstrap_file()
            .map_err(AuthError::Internal)?
            .ok_or(AuthError::InvalidBootstrapToken)?;

        let provided_hash = sha256_hex(bootstrap_token.trim().as_bytes());
        if !constant_time_eq_str(&provided_hash, &bootstrap.token_hash) {
            self.record_auth_failure(peer_ip);
            return Err(AuthError::InvalidBootstrapToken);
        }

        validate_password_policy(password).map_err(AuthError::WeakPassword)?;

        let password_hash = self
            .hash_password_bounded(password.to_owned())
            .await
            .map_err(AuthError::Internal)?;

        let auth_file = AuthFile {
            version: 1,
            password_hash,
            password_generation: 1,
            updated_at: Utc::now().to_rfc3339(),
        };
        let bytes =
            serde_json::to_vec_pretty(&auth_file).map_err(|e| AuthError::Internal(e.into()))?;
        atomic_write_0600(&self.auth_path(), &bytes).map_err(AuthError::Internal)?;
        let _ = fs::remove_file(self.bootstrap_path());
        self.invalidate_auth_gen_cache();

        self.clear_auth_failures(peer_ip);
        self.create_session(auth_file.password_generation)
            .map_err(AuthError::Internal)
    }

    pub async fn login(
        &self,
        peer_ip: IpAddr,
        password: &str,
    ) -> Result<(String, ValidatedSession), AuthError> {
        let auth_file = self
            .load_auth_file()
            .map_err(AuthError::Internal)?
            .ok_or(AuthError::NotInitialized)?;

        let _inflight = self.check_rate_limit(peer_ip)?;

        let ok = self
            .verify_password_bounded(password.to_owned(), auth_file.password_hash.clone())
            .await
            .map_err(AuthError::Internal)?;

        if !ok {
            let remaining = self.record_auth_failure(peer_ip);
            return Err(AuthError::InvalidCredentials {
                remaining_attempts: remaining,
            });
        }

        self.clear_auth_failures(peer_ip);
        self.create_session(auth_file.password_generation)
            .map_err(AuthError::Internal)
    }

    pub async fn change_password(
        &self,
        peer_ip: IpAddr,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), AuthError> {
        let _inflight = self.check_rate_limit(peer_ip)?;
        validate_password_policy(new_password).map_err(AuthError::WeakPassword)?;

        let _mutation = self.mutation_lock.lock().await;
        let auth_file = self
            .load_auth_file()
            .map_err(AuthError::Internal)?
            .ok_or(AuthError::NotInitialized)?;

        let ok = self
            .verify_password_bounded(current_password.to_owned(), auth_file.password_hash.clone())
            .await
            .map_err(AuthError::Internal)?;
        if !ok {
            let remaining = self.record_auth_failure(peer_ip);
            return Err(AuthError::InvalidCredentials {
                remaining_attempts: remaining,
            });
        }

        let new_hash = self
            .hash_password_bounded(new_password.to_owned())
            .await
            .map_err(AuthError::Internal)?;
        let next = AuthFile {
            version: 1,
            password_hash: new_hash,
            password_generation: auth_file.password_generation.saturating_add(1),
            updated_at: Utc::now().to_rfc3339(),
        };
        let bytes = serde_json::to_vec_pretty(&next).map_err(|e| AuthError::Internal(e.into()))?;
        atomic_write_0600(&self.auth_path(), &bytes).map_err(AuthError::Internal)?;
        self.invalidate_auth_gen_cache();

        self.clear_auth_failures(peer_ip);
        self.revoke_all_sessions();
        Ok(())
    }

    fn create_session(&self, password_generation: u64) -> Result<(String, ValidatedSession)> {
        let raw_token = random_hex_256()?;
        let token_hash = sha256_hex(raw_token.as_bytes());
        let csrf_token = random_hex_256()?;

        let now = Utc::now();
        let idle_secs = *self.idle_timeout_secs.read();
        let expires_at = now + ChronoDuration::seconds(ABSOLUTE_SESSION_SECS);
        let idle_expires_at = (now + ChronoDuration::seconds(idle_secs)).min(expires_at);

        let record = SessionRecord {
            token_hash: token_hash.clone(),
            csrf_token: csrf_token.clone(),
            password_generation,
            expires_at,
            idle_expires_at,
            last_used: Instant::now(),
        };

        let mut evicted = Vec::new();
        {
            let mut sessions = self.sessions.write();
            // Purge expired sessions first.
            sessions.retain(|_, s| s.expires_at > now && s.idle_expires_at > now);

            while sessions.len() >= MAX_ACTIVE_SESSIONS {
                if let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(k, _)| k.clone())
                {
                    sessions.remove(&oldest_key);
                    evicted.push(oldest_key);
                } else {
                    break;
                }
            }
            sessions.insert(token_hash.clone(), record);
        }

        for hash in evicted {
            let _ = self.revocations.send(SessionRevocation::Single(hash));
        }

        Ok((
            raw_token,
            ValidatedSession {
                token_hash,
                csrf_token,
                expires_at,
                idle_expires_at,
            },
        ))
    }

    /// Validates a session from request Cookie header.
    /// `touch = true` extends the sliding idle timeout; `touch = false` is used for passive checks (e.g. heartbeat / auth/status).
    pub fn validate_session_from_headers(
        &self,
        headers: &HeaderMap,
        touch: bool,
    ) -> Option<ValidatedSession> {
        let raw_token = extract_session_cookie(headers)?;
        let token_hash = sha256_hex(raw_token.as_bytes());
        self.validate_session_by_hash(&token_hash, touch)
    }

    pub fn validate_session_by_hash(
        &self,
        token_hash: &str,
        touch: bool,
    ) -> Option<ValidatedSession> {
        // Check on-disk password generation (cached by inode/mtime/size) so CLI `reset-password`
        // revokes running sessions immediately without re-reading JSON on every request.
        let disk_gen = self.current_password_generation()?;
        let now = Utc::now();

        if !touch {
            let sessions = self.sessions.read();
            let entry = sessions.get(token_hash)?;
            if entry.password_generation == disk_gen
                && entry.expires_at > now
                && entry.idle_expires_at > now
            {
                return Some(ValidatedSession {
                    token_hash: entry.token_hash.clone(),
                    csrf_token: entry.csrf_token.clone(),
                    expires_at: entry.expires_at,
                    idle_expires_at: entry.idle_expires_at,
                });
            }
            // Fall through to write lock to clean up expired or generation-mismatched sessions.
        }

        let idle_secs = *self.idle_timeout_secs.read();

        let mut sessions = self.sessions.write();
        let entry = sessions.get_mut(token_hash)?;
        if entry.password_generation != disk_gen {
            sessions.clear();
            drop(sessions);
            let _ = self.revocations.send(SessionRevocation::All);
            return None;
        }
        if entry.expires_at <= now || entry.idle_expires_at <= now {
            let expired_hash = entry.token_hash.clone();
            sessions.remove(token_hash);
            drop(sessions);
            let _ = self
                .revocations
                .send(SessionRevocation::Single(expired_hash));
            return None;
        }

        if touch {
            entry.last_used = Instant::now();
            entry.idle_expires_at =
                (now + ChronoDuration::seconds(idle_secs)).min(entry.expires_at);
        }

        Some(ValidatedSession {
            token_hash: entry.token_hash.clone(),
            csrf_token: entry.csrf_token.clone(),
            expires_at: entry.expires_at,
            idle_expires_at: entry.idle_expires_at,
        })
    }

    pub fn revoke_session(&self, token_hash: &str) {
        let removed = self.sessions.write().remove(token_hash).is_some();
        if removed {
            let _ = self
                .revocations
                .send(SessionRevocation::Single(token_hash.to_owned()));
        }
    }

    pub fn revoke_all_sessions(&self) {
        self.sessions.write().clear();
        let _ = self.revocations.send(SessionRevocation::All);
    }

    async fn hash_password_bounded(&self, password: String) -> Result<String> {
        let _permit = self
            .argon2_sem
            .clone()
            .acquire_owned()
            .await
            .context("Argon2 semaphore closed")?;
        tokio::task::spawn_blocking(move || hash_password_sync(&Zeroizing::new(password)))
            .await
            .context("Argon2 hashing task panicked")?
    }

    async fn verify_password_bounded(&self, password: String, hash: String) -> Result<bool> {
        let _permit = self
            .argon2_sem
            .clone()
            .acquire_owned()
            .await
            .context("Argon2 semaphore closed")?;
        tokio::task::spawn_blocking(move || verify_password_sync(&Zeroizing::new(password), &hash))
            .await
            .context("Argon2 verification task panicked")?
    }
}

pub fn format_set_session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; Secure; SameSite=Strict")
}

pub fn format_clear_session_cookie() -> &'static str {
    "__Host-surge_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((name, val)) = pair.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    let v = val.trim();
                    if !v.is_empty() && v.len() <= 256 {
                        return Some(v.to_owned());
                    }
                }
            }
        }
    }
    None
}

pub fn validate_password_policy(password: &str) -> Result<(), String> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(format!("密码长度不能少于 {MIN_PASSWORD_LEN} 个字符"));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(format!("密码长度不能超过 {MAX_PASSWORD_LEN} 个字符"));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("密码不能包含控制字符".to_owned());
    }
    Ok(())
}

pub fn hash_password_sync(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut salt_bytes)
        .map_err(|err| anyhow::anyhow!("CSPRNG failed: {err}"))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|err| anyhow::anyhow!("Failed to encode salt: {err}"))?;
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        None,
    )
    .map_err(|err| anyhow::anyhow!("Invalid Argon2 parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| anyhow::anyhow!("Argon2id hashing failed: {err}"))?;
    Ok(hash.to_string())
}

pub fn verify_password_sync(password: &str, phc_hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|err| anyhow::anyhow!("Stored password hash is malformed: {err}"))?;
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        None,
    )
    .map_err(|err| anyhow::anyhow!("Invalid Argon2 parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

/// CLI helper (`surge-server web bootstrap-token`): mints a fresh one-time 256-bit token,
/// stores ONLY its SHA-256 hash in `<state_dir>/bootstrap.json` (0600), and returns the plaintext token.
pub fn mint_bootstrap_token_on_disk(state_dir: &Path) -> Result<String> {
    ensure_state_dir(state_dir)?;
    ensure!(
        !state_dir.join(AUTH_FILE).exists(),
        "WebUI 管理员密码已初始化，无法再生成一次性 bootstrap 令牌；如需重置密码请运行 `surge-server web reset-password`"
    );
    let token = random_hex_256()?;
    let record = BootstrapFile {
        version: 1,
        token_hash: sha256_hex(token.as_bytes()),
        created_at: Utc::now().to_rfc3339(),
    };
    let bytes = serde_json::to_vec_pretty(&record)?;
    atomic_write_0600(&state_dir.join(BOOTSTRAP_FILE), &bytes)?;
    Ok(token)
}

/// CLI helper (`surge-server web reset-password`): updates `auth.json` with a new Argon2id hash
/// and bumps `password_generation`, revoking all existing sessions immediately.
pub fn reset_password_on_disk(state_dir: &Path, new_password: &str) -> Result<()> {
    ensure_state_dir(state_dir)?;
    validate_password_policy(new_password).map_err(|msg| anyhow::anyhow!(msg))?;

    let auth_path = state_dir.join(AUTH_FILE);
    let prev_gen = if auth_path.exists() {
        fs::read(&auth_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<AuthFile>(&raw).ok())
            .map(|f| f.password_generation)
            .unwrap_or(0)
    } else {
        0
    };

    let hash = hash_password_sync(&Zeroizing::new(new_password.to_owned()))?;
    let record = AuthFile {
        version: 1,
        password_hash: hash,
        password_generation: prev_gen.saturating_add(1),
        updated_at: Utc::now().to_rfc3339(),
    };
    let bytes = serde_json::to_vec_pretty(&record)?;
    atomic_write_0600(&auth_path, &bytes)?;
    let _ = fs::remove_file(state_dir.join(BOOTSTRAP_FILE));
    Ok(())
}

pub fn random_hex_256() -> Result<String> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|err| anyhow::anyhow!("CSPRNG failed: {err}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn sha256_hex(input: &[u8]) -> String {
    Sha256::digest(input)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn ensure_state_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(dir)
            .with_context(|| format!("Failed to create state directory {}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "State directory must be a regular directory"
    );
    Ok(())
}

pub fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("Missing parent directory")?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o600))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn bootstrap_setup_login_lru_eviction_and_rate_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(dir.path().to_path_buf(), 30).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(!mgr.is_initialized());
        let bootstrap_path = dir.path().join(BOOTSTRAP_FILE);
        assert_eq!(fs::metadata(&bootstrap_path).unwrap().mode() & 0o777, 0o600);

        // Mint fresh token via CLI helper
        let token = mint_bootstrap_token_on_disk(dir.path()).unwrap();
        let raw_bootstrap = fs::read_to_string(&bootstrap_path).unwrap();
        assert!(
            !raw_bootstrap.contains(&token),
            "bootstrap.json must store only hash"
        );

        // Wrong token -> InvalidBootstrapToken
        assert!(matches!(
            mgr.setup(ip, "wrong-token", "StrongPassw0rd!").await,
            Err(AuthError::InvalidBootstrapToken)
        ));

        // Weak password -> WeakPassword
        assert!(matches!(
            mgr.setup(ip, &token, "short").await,
            Err(AuthError::WeakPassword(_))
        ));

        // Successful setup deletes bootstrap.json and writes 0600 auth.json
        let (sess_token, session) = mgr
            .setup(ip, &token, "CorrectHorseBattery1!")
            .await
            .unwrap();
        assert!(mgr.is_initialized());
        assert!(!bootstrap_path.exists());
        assert_eq!(
            fs::metadata(dir.path().join(AUTH_FILE)).unwrap().mode() & 0o777,
            0o600
        );

        // Replay setup -> AlreadyInitialized
        assert!(matches!(
            mgr.setup(ip, &token, "CorrectHorseBattery1!").await,
            Err(AuthError::AlreadyInitialized)
        ));

        // Verify session works
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}={sess_token}")
                .parse()
                .unwrap(),
        );
        let validated = mgr.validate_session_from_headers(&headers, true).unwrap();
        assert_eq!(validated.csrf_token, session.csrf_token);

        // Create 8 more sessions to test LRU eviction (max 8 active)
        for _ in 0..MAX_ACTIVE_SESSIONS {
            let _ = mgr.login(ip, "CorrectHorseBattery1!").await.unwrap();
        }
        assert!(mgr.validate_session_from_headers(&headers, false).is_none());

        // Rate limit triggers after 5 wrong passwords on a fresh IP, and IPv4-mapped IPv6
        // shares the exact same canonical IPv4 bucket (`::ffff:192.0.2.10` == `192.0.2.10`).
        let attacker = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let attacker_v6_mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
        for i in 0..5 {
            let ip_probe = if i % 2 == 0 {
                attacker
            } else {
                attacker_v6_mapped
            };
            assert!(matches!(
                mgr.login(ip_probe, "WrongPassword12345").await,
                Err(AuthError::InvalidCredentials { .. })
            ));
        }
        assert!(matches!(
            mgr.login(attacker_v6_mapped, "WrongPassword12345").await,
            Err(AuthError::RateLimited { .. })
        ));
        assert!(matches!(
            mgr.login(attacker, "WrongPassword12345").await,
            Err(AuthError::RateLimited { .. })
        ));

        // Verify password_generation cache invalidates cleanly after CLI `reset_password_on_disk`.
        let (active_tok, _) = mgr.login(ip, "CorrectHorseBattery1!").await.unwrap();
        let active_hash = sha256_hex(active_tok.as_bytes());
        assert!(mgr.validate_session_by_hash(&active_hash, false).is_some());
        reset_password_on_disk(dir.path(), "BrandNewCliPass1!").unwrap();
        assert!(
            mgr.validate_session_by_hash(&active_hash, false).is_none(),
            "CLI reset-password must immediately revoke cached sessions"
        );
    }

    #[tokio::test]
    async fn setup_is_serialized_under_concurrency_and_inflight_burst_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(dir.path().to_path_buf(), 30).unwrap();
        let token = mint_bootstrap_token_on_disk(dir.path()).unwrap();

        // Two concurrent setup requests from distinct IPs with the same valid token:
        // strictly ONE succeeds and the second MUST fail with AlreadyInitialized.
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));
        let (r1, r2) = tokio::join!(
            mgr.setup(ip1, &token, "FirstAdminPass123!"),
            mgr.setup(ip2, &token, "SecondAdminPass123!"),
        );
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        let already_count = usize::from(matches!(r1, Err(AuthError::AlreadyInitialized)))
            + usize::from(matches!(r2, Err(AuthError::AlreadyInitialized)));
        assert_eq!(
            ok_count, 1,
            "expected exactly 1 setup success: r1={r1:?} r2={r2:?}"
        );
        assert_eq!(
            already_count, 1,
            "expected 1 AlreadyInitialized: r1={r1:?} r2={r2:?}"
        );

        // Concurrent burst from the same IP (> MAX_INFLIGHT_AUTH_PER_IP=2) must hit RateLimited.
        let burst_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99));
        let futs: Vec<_> = (0..6)
            .map(|_| mgr.login(burst_ip, "WrongBurstPassword1!"))
            .collect();
        let results = futures_util::future::join_all(futs).await;
        assert!(
            results
                .iter()
                .any(|r| matches!(r, Err(AuthError::RateLimited { .. }))),
            "expected per-IP in-flight concurrency cap to rate-limit burst: {results:?}"
        );
    }
}
