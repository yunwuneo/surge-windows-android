#![cfg(target_os = "linux")]

use anyhow::{bail, ensure, Result};
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use parking_lot::RwLock;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use subtle::ConstantTimeEq;
use url::Url;

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

pub const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
pub const CSRF_HEADER_NAME: HeaderName = HeaderName::from_static("x-surge-csrf");
const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");

pub fn apply_default_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
}

pub fn apply_api_no_store_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

pub fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<BoxBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("valid json response");
    apply_default_security_headers(resp.headers_mut());
    apply_api_no_store_headers(resp.headers_mut());
    resp
}

pub fn json_error_response(status: StatusCode, code: &str, message: &str) -> Response<BoxBody> {
    json_response(
        status,
        &json!({
            "code": code,
            "message": message,
        }),
    )
}

pub fn revision_conflict_response(
    message: &str,
    current_revision: u64,
    expected_revision: u64,
) -> Response<BoxBody> {
    json_response(
        StatusCode::CONFLICT,
        &json!({
            "code": "revision_conflict",
            "message": message,
            "currentRevision": current_revision,
            "expectedRevision": expected_revision,
        }),
    )
}

pub fn rate_limited_response(retry_after_secs: u64, message: &str) -> Response<BoxBody> {
    let retry = retry_after_secs.max(1);
    let mut resp = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({
            "code": "rate_limited",
            "message": message,
            "retryAfterSecs": retry,
            "remainingAttempts": 0,
        }),
    );
    if let Ok(val) = HeaderValue::from_str(&retry.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Validates incoming `Host` / HTTP/2 `:authority` values against DNS rebinding.
#[derive(Debug)]
pub struct HostAllowlist {
    listen_port: u16,
    base_hosts: BTreeSet<String>,
    tls_sans: RwLock<BTreeSet<String>>,
    configured_hosts: RwLock<BTreeSet<String>>,
}

impl HostAllowlist {
    pub fn new(
        listen_addr: SocketAddr,
        local_ips: &[IpAddr],
        hostname: Option<&str>,
        tls_sans: &[String],
        configured_hosts: &[String],
    ) -> Self {
        let mut base_hosts = BTreeSet::new();
        base_hosts.insert("localhost".to_owned());
        base_hosts.insert("127.0.0.1".to_owned());
        base_hosts.insert("::1".to_owned());
        if !listen_addr.ip().is_unspecified() {
            base_hosts.insert(normalize_host_entry(
                &listen_addr.ip().to_canonical().to_string(),
            ));
        }
        for ip in local_ips {
            base_hosts.insert(normalize_host_entry(&ip.to_canonical().to_string()));
        }
        if let Some(host) = hostname {
            let norm = normalize_host_entry(host);
            if !norm.is_empty() {
                base_hosts.insert(norm);
            }
        }
        Self {
            listen_port: listen_addr.port(),
            base_hosts,
            tls_sans: RwLock::new(
                tls_sans
                    .iter()
                    .map(|s| normalize_host_entry(s))
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
            configured_hosts: RwLock::new(
                configured_hosts
                    .iter()
                    .map(|s| normalize_host_entry(s))
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
        }
    }

    pub fn update_tls_sans(&self, sans: &[String]) {
        let mut guard = self.tls_sans.write();
        guard.clear();
        for s in sans {
            let norm = normalize_host_entry(s);
            if !norm.is_empty() {
                guard.insert(norm);
            }
        }
    }

    pub fn update_configured_hosts(&self, hosts: &[String]) {
        let mut guard = self.configured_hosts.write();
        guard.clear();
        for h in hosts {
            let norm = normalize_host_entry(h);
            if !norm.is_empty() {
                guard.insert(norm);
            }
        }
    }

    /// Extracts and validates the request's effective Host/Authority.
    /// Returns the normalized authority string (e.g. `127.0.0.1:8443` or `[::1]:8443`) on success.
    pub fn validate_request<B>(&self, req: &Request<B>) -> Result<String, Response<BoxBody>> {
        let host_hdr = match req.headers().get(header::HOST) {
            Some(v) => match v.to_str() {
                Ok(s) if !s.trim().is_empty() => Some(s.trim()),
                _ => {
                    return Err(json_error_response(
                        StatusCode::MISDIRECTED_REQUEST,
                        "misdirected_host",
                        "Invalid Host header",
                    ));
                }
            },
            None => None,
        };
        let uri_auth = req.uri().authority().map(|a| a.as_str());

        let authority = match (host_hdr, uri_auth) {
            (Some(h), Some(a)) => {
                if !h.eq_ignore_ascii_case(a) {
                    return Err(json_error_response(
                        StatusCode::MISDIRECTED_REQUEST,
                        "misdirected_host",
                        "Conflicting Host and :authority headers",
                    ));
                }
                h
            }
            (Some(h), None) => h,
            (None, Some(a)) => a,
            (None, None) => {
                return Err(json_error_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "misdirected_host",
                    "Missing Host header",
                ));
            }
        };

        let Some((raw_host, port)) = split_host_and_port(authority) else {
            return Err(json_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_host",
                "Malformed Host header",
            ));
        };

        let effective_port = port.unwrap_or(443);
        if effective_port != self.listen_port {
            return Err(json_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_host",
                "Host port does not match server listening port",
            ));
        }

        let norm_host = normalize_host_entry(raw_host);
        if !self.is_host_allowed(&norm_host) {
            return Err(json_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_host",
                "Host is not in the server allowlist",
            ));
        }

        Ok(authority.to_owned())
    }

    fn is_host_allowed(&self, norm_host: &str) -> bool {
        if self.base_hosts.contains(norm_host) {
            return true;
        }
        if self
            .tls_sans
            .read()
            .iter()
            .any(|san| host_matches_pattern(norm_host, san))
        {
            return true;
        }
        if self
            .configured_hosts
            .read()
            .iter()
            .any(|allowed| host_matches_pattern(norm_host, allowed))
        {
            return true;
        }
        false
    }
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if host == pattern {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(prefix) = host.strip_suffix(suffix) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

pub fn normalize_host_entry(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return ip.to_canonical().to_string();
    }
    stripped.trim_end_matches('.').to_ascii_lowercase()
}

pub fn split_host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() || authority.contains(['/', '\\', '@', '?', '#', ' ', '\t', '\r', '\n'])
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        return Some((host, Some(port)));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            // Unbracketed IPv6 literal with no port is invalid in Host header.
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host, Some(port)))
    } else {
        Some((authority, None))
    }
}

/// Enforces same-origin `Origin` and `Sec-Fetch-Site` headers for write methods and `/api/v1/events`.
/// Uses `get_all` to reject duplicate `Sec-Fetch-Site` or `Origin` headers.
pub fn validate_same_origin(
    headers: &HeaderMap,
    request_authority: &str,
) -> Result<(), Response<BoxBody>> {
    let mut sfs_iter = headers.get_all(&SEC_FETCH_SITE_HEADER).iter();
    if let Some(sfs) = sfs_iter.next() {
        if sfs_iter.next().is_some() {
            return Err(json_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_forbidden",
                "Duplicate Sec-Fetch-Site headers are forbidden",
            ));
        }
        let val = sfs.to_str().unwrap_or("").trim();
        if !val.eq_ignore_ascii_case("same-origin") && !val.eq_ignore_ascii_case("none") {
            return Err(json_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_forbidden",
                "Cross-site request blocked by Sec-Fetch-Site policy",
            ));
        }
    }

    let mut origin_iter = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origin_iter.next() {
        if origin_iter.next().is_some() {
            return Err(json_error_response(
                StatusCode::FORBIDDEN,
                "cross_origin_forbidden",
                "Duplicate Origin headers are forbidden",
            ));
        }
        let origin_str = origin.to_str().unwrap_or("").trim();
        let expected = format!("https://{request_authority}");
        if !origins_match(origin_str, &expected) {
            return Err(json_error_response(
                StatusCode::FORBIDDEN,
                "cross_origin_forbidden",
                "Cross-origin request blocked by Origin policy",
            ));
        }
    }

    Ok(())
}

fn origins_match(actual: &str, expected: &str) -> bool {
    let (Ok(a), Ok(e)) = (Url::parse(actual), Url::parse(expected)) else {
        return false;
    };
    a.scheme() == "https"
        && e.scheme() == "https"
        && a.host_str().map(str::to_ascii_lowercase) == e.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == e.port_or_known_default()
        && a.path() == "/"
        && a.query().is_none()
        && a.fragment().is_none()
}

pub fn is_write_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

pub fn validate_csrf_header(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), Response<BoxBody>> {
    let mut csrf_iter = headers.get_all(&CSRF_HEADER_NAME).iter();
    let Some(first) = csrf_iter.next() else {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "Missing or invalid X-Surge-Csrf header",
        ));
    };
    if csrf_iter.next().is_some() {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "Duplicate X-Surge-Csrf headers are forbidden",
        ));
    }
    let provided = first.to_str().ok().map(str::trim).unwrap_or("");
    if provided.is_empty() || !constant_time_eq_str(provided, expected_token) {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "Missing or invalid X-Surge-Csrf header",
        ));
    }
    Ok(())
}

pub fn require_json_content_type(headers: &HeaderMap) -> Result<(), Response<BoxBody>> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(json_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_content_type",
            "Content-Type must be application/json",
        ));
    }
    Ok(())
}

pub fn has_forbidden_query_auth(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    url::form_urlencoded::parse(q.as_bytes()).any(|(key, _)| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "token"
                | "session"
                | "auth"
                | "authorization"
                | "access_token"
                | "csrf"
                | "key"
                | "cookie"
                | "password"
        )
    })
}

pub use crate::ipc::collect_local_host_ips;

pub fn is_public_remote_ip(ip: IpAddr, local_ips: &[IpAddr]) -> bool {
    let canonical = ip.to_canonical();
    if local_ips.iter().any(|l| l.to_canonical() == canonical) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let cloud_metadata =
                v4 == Ipv4Addr::new(169, 254, 169, 254) || v4 == Ipv4Addr::new(100, 100, 100, 200);
            !(cloud_metadata
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4 == Ipv4Addr::BROADCAST
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // Global unicast only (2000::/3), excluding 6to4 (2002::/16), Teredo/IETF (2001::/23),
            // documentation (2001:db8::/32, 3fff::/20).
            (a & 0xe000 == 0x2000)
                && a != 0x2002
                && !(a == 0x2001 && b == 0x0db8)
                && !(a == 0x2001 && b < 0x0200)
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

pub fn validate_remote_url_origin(url: &Url, local_ips: &[IpAddr]) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "仅支持 HTTP 或 HTTPS 远程配置地址"
    );
    ensure!(
        url.port_or_known_default().is_some_and(|p| p != 0),
        "远程地址端口无效"
    );
    match url.host() {
        Some(url::Host::Domain(host)) => {
            let norm = host.trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                norm.contains('.') && norm != "localhost" && !norm.ends_with(".localhost"),
                "远程地址目标被 SSRF 安全策略拦截（禁止 localhost 或本地域名）"
            );
            Ok(())
        }
        Some(url::Host::Ipv4(ip)) => {
            ensure!(
                is_public_remote_ip(IpAddr::V4(ip), local_ips),
                "远程地址目标被 SSRF 安全策略拦截（禁止回环、内网、保留及云元数据 IP）"
            );
            Ok(())
        }
        Some(url::Host::Ipv6(ip)) => {
            ensure!(
                is_public_remote_ip(IpAddr::V6(ip), local_ips),
                "远程地址目标被 SSRF 安全策略拦截（禁止回环、内网及链路本地 IPv6）"
            );
            Ok(())
        }
        None => bail!("远程地址缺少主机名"),
    }
}

pub async fn preflight_ssrf_url(raw_url: &str, local_ips: &[IpAddr]) -> Result<Url> {
    let url = Url::parse(raw_url.trim()).map_err(|_| anyhow::anyhow!("远程配置 URL 格式无效"))?;
    validate_remote_url_origin(&url, local_ips)?;

    if let Some(url::Host::Domain(host)) = url.host() {
        let port = url.port_or_known_default().unwrap_or(80);
        if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
            for addr in addrs {
                ensure!(
                    is_public_remote_ip(addr.ip(), local_ips),
                    "远程域名解析到非公网或本机地址，已拦截"
                );
            }
        }
    }
    Ok(url)
}

#[allow(dead_code)]
pub fn validate_redirect_hop(previous: &[Url], next: &Url, local_ips: &[IpAddr]) -> Result<()> {
    ensure!(previous.len() < 5, "重定向次数超过上限 (5)");
    ensure!(
        !(next.scheme() == "http" && previous.iter().any(|u| u.scheme() == "https")),
        "禁止从 HTTPS 降级重定向到 HTTP"
    );
    validate_remote_url_origin(next, local_ips)
}

/// Rejects adding any management address, loopback, local host IP, system hostname,
/// allowed WebUI host, TLS SAN, or overly broad wildcard (`*`) into MITM hostnames.
pub fn is_forbidden_mitm_hostname(
    raw_hostname: &str,
    listen_ip: IpAddr,
    local_ips: &[IpAddr],
    sys_hostname: Option<&str>,
    allowed_hosts: &[String],
    tls_sans: &[String],
) -> bool {
    let trimmed = raw_hostname.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Exclusions (`-example.com`) do not decrypt traffic; still reject bare `-` / `-*`.
    let candidate = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
    let is_exclusion = trimmed.starts_with('-');
    let host_only = strip_mitm_hostname_port(candidate);
    let norm = host_only.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm == "*" || norm == "*.*" {
        return true;
    }
    if is_exclusion {
        return false;
    }

    let mut protected_hosts = BTreeSet::new();
    protected_hosts.insert("localhost".to_owned());
    protected_hosts.insert("127.0.0.1".to_owned());
    protected_hosts.insert("::1".to_owned());
    protected_hosts.insert("0.0.0.0".to_owned());
    protected_hosts.insert("::".to_owned());
    if !listen_ip.is_unspecified() {
        protected_hosts.insert(listen_ip.to_canonical().to_string());
    }
    for ip in local_ips {
        protected_hosts.insert(ip.to_canonical().to_string());
    }
    if let Some(h) = sys_hostname {
        let h = normalize_host_entry(h);
        if !h.is_empty() {
            protected_hosts.insert(h);
        }
    }
    for h in allowed_hosts.iter().chain(tls_sans.iter()) {
        let h = normalize_host_entry(h);
        if !h.is_empty() {
            protected_hosts.insert(h);
        }
    }

    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.starts_with("127.")
        || protected_hosts.contains(&norm)
    {
        return true;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        let canon = ip.to_canonical();
        if canon.is_loopback()
            || canon.is_unspecified()
            || canon == listen_ip.to_canonical()
            || local_ips.iter().any(|l| l.to_canonical() == canon)
        {
            return true;
        }
    }
    // Check if wildcard pattern matches any protected management hostname.
    if let Some(suffix) = norm.strip_prefix("*.") {
        for protected in &protected_hosts {
            if protected == suffix || protected.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

fn strip_mitm_hostname_port(raw: &str) -> &str {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host;
        }
    }
    if raw.parse::<IpAddr>().is_ok() {
        return raw;
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return host;
        }
    }
    raw
}

/// Builds mandatory, port-independent (`:0`) MITM exclusion entries covering loopback,
/// all host local IPs, system hostname, configured `allowed_hosts`, and TLS SANs.
pub fn build_mandatory_mitm_exclusions(
    listen_ip: IpAddr,
    local_ips: &[IpAddr],
    sys_hostname: Option<&str>,
    allowed_hosts: &[String],
    tls_sans: &[String],
) -> Vec<String> {
    let mut entries = BTreeSet::new();
    entries.insert("-localhost:0".to_owned());
    entries.insert("-*.localhost:0".to_owned());
    entries.insert("-127.0.0.1:0".to_owned());
    entries.insert("-[::1]:0".to_owned());
    entries.insert("-0.0.0.0:0".to_owned());
    entries.insert("-[::]:0".to_owned());

    let mut push_host = |raw: &str| {
        let host = normalize_host_entry(raw);
        if host.is_empty() || host == "*" {
            return;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let canon = ip.to_canonical();
            if canon.is_unspecified() {
                return;
            }
            match canon {
                IpAddr::V4(v4) => {
                    entries.insert(format!("-{v4}:0"));
                }
                IpAddr::V6(v6) => {
                    entries.insert(format!("-[{v6}]:0"));
                }
            }
        } else {
            entries.insert(format!("-{host}:0"));
        }
    };

    if !listen_ip.is_unspecified() {
        push_host(&listen_ip.to_canonical().to_string());
    }
    for ip in local_ips {
        push_host(&ip.to_canonical().to_string());
    }
    if let Some(h) = sys_hostname {
        push_host(h);
    }
    for h in allowed_hosts.iter().chain(tls_sans.iter()) {
        push_host(h);
    }

    entries.into_iter().collect()
}

/// Redacts MITM CA secrets, proxy node credentials (including positional syntax),
/// WireGuard private & preshared keys, Keystore secrets, URL userinfo/query tokens,
/// and sensitive `[Header Rewrite]` values for profile export and sanitized backup archives.
pub fn redact_profile_text_for_export(raw: &str) -> String {
    surge_conf::redact_profile_for_export(raw)
}

/// Replaces any local filesystem paths inside compiled sing-box preview JSON (e.g. rule_set paths).
pub fn sanitize_compiled_json_paths(compiled_json: &str) -> String {
    let Ok(mut root) = serde_json::from_str::<Value>(compiled_json) else {
        return compiled_json.to_owned();
    };
    if let Some(rule_sets) = root
        .pointer_mut("/route/rule_set")
        .and_then(Value::as_array_mut)
    {
        for rs in rule_sets {
            if let Some(path_val) = rs.get_mut("path") {
                if let Some(path_str) = path_val.as_str() {
                    let filename = std::path::Path::new(path_str)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("ruleset");
                    *path_val = Value::from(format!("<managed>/{filename}"));
                }
            }
        }
    }
    serde_json::to_string_pretty(&root).unwrap_or_else(|_| compiled_json.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_blocks_dns_rebinding_and_wrong_ports() {
        let allow = HostAllowlist::new(
            "127.0.0.1:8443".parse().unwrap(),
            &["192.168.1.2".parse().unwrap()],
            Some("router-host"),
            &["panel.local".to_owned()],
            &["admin.home.arpa".to_owned()],
        );

        let make_req = |host: &str| {
            Request::builder()
                .uri("/api/v1/status")
                .header(header::HOST, host)
                .body(())
                .unwrap()
        };

        assert!(allow.validate_request(&make_req("127.0.0.1:8443")).is_ok());
        assert!(allow.validate_request(&make_req("localhost:8443")).is_ok());
        assert!(allow.validate_request(&make_req("[::1]:8443")).is_ok());
        assert!(allow
            .validate_request(&make_req("192.168.1.2:8443"))
            .is_ok());
        assert!(allow
            .validate_request(&make_req("router-host:8443"))
            .is_ok());
        assert!(allow
            .validate_request(&make_req("panel.local:8443"))
            .is_ok());
        assert!(allow
            .validate_request(&make_req("admin.home.arpa:8443"))
            .is_ok());

        // Evil host / DNS rebinding / wrong port must return 421
        for bad in [
            "evil.example:8443",
            "127.0.0.1:9999",
            "127.0.0.1",
            "evil.com@127.0.0.1:8443",
        ] {
            let err = allow.validate_request(&make_req(bad)).unwrap_err();
            assert_eq!(err.status(), StatusCode::MISDIRECTED_REQUEST, "{bad}");
        }
    }

    #[test]
    fn ssrf_validator_blocks_private_metadata_and_redirects() {
        let local_ips: Vec<IpAddr> = vec![
            "192.168.1.2".parse().unwrap(),
            "203.0.113.5".parse().unwrap(),
        ];
        for blocked in [
            "http://127.0.0.1:8443/a.conf",
            "http://[::1]:19090/version",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://10.0.0.1/sub.conf",
            "http://172.16.0.1/sub.conf",
            "http://192.168.1.1/sub.conf",
            "http://192.88.99.1/sub.conf",
            "http://localhost:8443/a.conf",
            "http://203.0.113.5/local.conf",
            "file:///etc/passwd",
        ] {
            let parsed = Url::parse(blocked).unwrap();
            assert!(
                validate_remote_url_origin(&parsed, &local_ips).is_err(),
                "{blocked} should be blocked"
            );
        }

        // Public origin allowed
        let pub_https = Url::parse("https://93.184.216.34/sub.conf").unwrap();
        assert!(validate_remote_url_origin(&pub_https, &local_ips).is_ok());

        // Redirect from public HTTPS to private / loopback / HTTP downgrade rejected
        for target in [
            "http://127.0.0.1:8443/admin",
            "http://169.254.169.254/latest/meta-data/",
            "https://[::1]:19090/connections",
            "http://93.184.216.34/downgrade.conf",
            "https://192.168.1.2/internal.conf",
        ] {
            let next = Url::parse(target).unwrap();
            assert!(
                validate_redirect_hop(&[pub_https.clone()], &next, &local_ips).is_err(),
                "redirect to {target} should be blocked"
            );
        }
    }

    #[test]
    fn forbidden_mitm_hostname_blocks_management_endpoints() {
        let local_ips: Vec<IpAddr> = vec!["192.168.1.2".parse().unwrap()];
        let allowed = vec!["panel.home.arpa".to_owned()];
        let sans = vec!["surge.example.internal".to_owned()];

        for blocked in [
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "::1",
            "192.168.1.2",
            "router-host",
            "panel.home.arpa",
            "*.home.arpa",
            "surge.example.internal",
            "*",
        ] {
            assert!(
                is_forbidden_mitm_hostname(
                    blocked,
                    "127.0.0.1".parse().unwrap(),
                    &local_ips,
                    Some("router-host"),
                    &allowed,
                    &sans
                ),
                "{blocked} must be forbidden for MITM"
            );
        }
        assert!(!is_forbidden_mitm_hostname(
            "api.github.com",
            "127.0.0.1".parse().unwrap(),
            &local_ips,
            Some("router-host"),
            &allowed,
            &sans
        ));
    }

    #[test]
    fn redact_profile_export_hides_credentials_and_ca() {
        let raw = r#"
[Proxy]
Node1 = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=super-secret-pass, udp-relay=true
[WireGuard Office]
private-key = AAAA_PRIVATE_KEY_BBBB
[MITM]
ca-p12 = MIIK_SECRET_P12
ca-passphrase = secret-ca-pass
"#;
        let out = redact_profile_text_for_export(raw);
        assert!(!out.contains("super-secret-pass"));
        assert!(!out.contains("AAAA_PRIVATE_KEY_BBBB"));
        assert!(!out.contains("MIIK_SECRET_P12"));
        assert!(!out.contains("secret-ca-pass"));
    }

    #[test]
    fn mandatory_mitm_exclusions_include_unspecified_and_mapped_ips() {
        let exclusions = build_mandatory_mitm_exclusions(
            "0.0.0.0".parse().unwrap(),
            &[
                "192.168.1.2".parse().unwrap(),
                "::ffff:93.184.216.34".parse().unwrap(),
            ],
            Some("router-host"),
            &["panel.local".to_owned()],
            &["tls.local".to_owned()],
        );
        for expected in [
            "-localhost:0",
            "-*.localhost:0",
            "-127.0.0.1:0",
            "-[::1]:0",
            "-0.0.0.0:0",
            "-[::]:0",
            "-192.168.1.2:0",
            "-93.184.216.34:0",
            "-router-host:0",
            "-panel.local:0",
            "-tls.local:0",
        ] {
            assert!(
                exclusions.iter().any(|item| item == expected),
                "missing mandatory MITM exclusion {expected}: {exclusions:?}"
            );
        }
    }
}
