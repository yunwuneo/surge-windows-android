use super::{is_ip_literal, CompileTarget};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::LazyLock;
use std::time::Duration;
use surge_conf::{ProxyNode, ProxyProtocol};

pub(super) fn node_message(node: &ProxyNode, message: &str) -> String {
    let label = match node.protocol {
        ProxyProtocol::Unsupported(_) => "Surge",
        _ => node.protocol.label(),
    };
    format!("节点 '{}' 的 {label} 配置：{message}", node.name)
}

pub(super) fn node_error(node: &ProxyNode, message: &str) -> String {
    format!(
        "{} 已跳过该节点，仅含该节点的策略组或规则可能回退到 DIRECT。",
        node_message(node, message)
    )
}

pub(super) fn nonempty_param<'a>(node: &'a ProxyNode, key: &str) -> Option<&'a str> {
    node.params
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

pub(super) fn can_use_local_keys(node: &ProxyNode) -> bool {
    node.allow_local_keys
}

pub(super) fn strict_bool_param(
    node: &ProxyNode,
    key: &'static str,
    default: bool,
) -> Result<bool, String> {
    let Some(value) = node.params.get(key) else {
        return Ok(default);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(node_error(
            node,
            &format!("{key} 必须为 true、false、1 或 0。"),
        )),
    }
}

pub(super) fn contains_whitespace_or_control(value: &str) -> bool {
    value.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(super) fn validate_server(node: &ProxyNode, require_port: bool) -> Result<&str, String> {
    if require_port && node.port == 0 {
        return Err(node_error(node, "port 无效。"));
    }
    let invalid = || node_error(node, "server 无效。");
    let server = node.server.trim();
    let server = if server.starts_with('[') || server.ends_with(']') {
        server
            .strip_prefix('[')
            .and_then(|server| server.strip_suffix(']'))
            .filter(|server| server.parse::<Ipv6Addr>().is_ok())
            .ok_or_else(invalid)?
    } else {
        if server.contains(':') && server.parse::<Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        server
    };
    if server.is_empty()
        || contains_whitespace_or_control(server)
        || server.contains(['/', '?', '#', '\\', '@', '[', ']'])
    {
        return Err(invalid());
    }
    Ok(server)
}

pub(super) fn validate_sni<'a>(node: &'a ProxyNode, server: &'a str) -> Result<&'a str, String> {
    validate_server_name(node, "sni", server)
}

pub(super) fn validate_server_name<'a>(
    node: &'a ProxyNode,
    key: &str,
    server: &'a str,
) -> Result<&'a str, String> {
    let sni = nonempty_param(node, key).unwrap_or(server);
    if contains_whitespace_or_control(sni) || sni.contains(['/', '?', '#', '\\', '@', '[', ']']) {
        return Err(node_error(node, &format!("{key} 无效。")));
    }
    Ok(sni)
}

pub(super) fn is_standard_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub(super) fn required_param<'a>(
    node: &'a ProxyNode,
    key: &'static str,
) -> Result<&'a str, String> {
    node.params
        .get(key)
        .filter(|value| !value.trim().is_empty())
        .map(String::as_str)
        .ok_or_else(|| node_error(node, &format!("缺少非空的 {key}。")))
}

pub(super) fn parse_positive_duration(
    node: &ProxyNode,
    key: &'static str,
    value: &str,
) -> Result<(String, Duration), String> {
    static COMPONENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)").unwrap()
    });
    let invalid = || node_error(node, &format!("{key} 必须是有效的正持续时间。"));
    let value = value.trim();
    let canonical = if value.bytes().all(|b| b.is_ascii_digit()) {
        format!("{value}s")
    } else {
        value.to_owned()
    };
    let mut remaining = canonical.strip_prefix('+').unwrap_or(&canonical);
    let mut total = 0u64;
    while !remaining.is_empty() {
        let part = COMPONENT.captures(remaining).ok_or_else(invalid)?;
        let scale: u64 = match &part[2] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => unreachable!(),
        };
        let (whole, fraction) = part[1].split_once('.').unwrap_or((&part[1], ""));
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().map_err(|_| invalid())?
        };
        // Limit the fraction to the precision used by Go's duration parser.
        let fraction = &fraction[..fraction.len().min(18)];
        let fraction_nanos = if fraction.is_empty() {
            0
        } else {
            let numerator = fraction.parse::<u128>().map_err(|_| invalid())?;
            (numerator * u128::from(scale) / 10u128.pow(fraction.len() as u32)) as u64
        };
        total = whole
            .checked_mul(scale)
            .and_then(|nanos| nanos.checked_add(fraction_nanos))
            .and_then(|nanos| total.checked_add(nanos))
            .filter(|&nanos| nanos <= i64::MAX as u64)
            .ok_or_else(invalid)?;
        remaining = &remaining[part[0].len()..];
    }
    if total == 0 {
        return Err(invalid());
    }
    Ok((canonical, Duration::from_nanos(total)))
}

pub(super) fn parse_bandwidth_mbps(
    node: &ProxyNode,
    key: &'static str,
    value: &str,
    warnings: &mut Vec<String>,
) -> Result<u64, String> {
    let invalid = || node_error(node, &format!("{key} 必须大于 0 且不超过 1000000 Mbps。"));
    let value = value.trim();
    let units_start = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let (number, units) = value.split_at(units_start);
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if number.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let whole = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().map_err(|_| invalid())?
    };
    let nonzero = |digits: &str| digits.bytes().any(|digit| digit != b'0');
    let (mbps, has_remainder) = match units.trim().to_ascii_lowercase().as_str() {
        "" | "mbps" => (whole, nonzero(fraction)),
        "kbps" => (whole / 1_000, whole % 1_000 != 0 || nonzero(fraction)),
        "gbps" => {
            let (milli, rest) = fraction.split_at(fraction.len().min(3));
            let extra_mbps = milli
                .bytes()
                .chain(std::iter::repeat(b'0'))
                .take(3)
                .fold(0, |value, digit| value * 10 + u64::from(digit - b'0'));
            let mbps = whole
                .checked_mul(1_000)
                .and_then(|value| value.checked_add(extra_mbps))
                .ok_or_else(invalid)?;
            (mbps, nonzero(rest))
        }
        _ => return Err(invalid()),
    };
    if (mbps == 0 && !has_remainder) || mbps > 1_000_000 || (mbps == 1_000_000 && has_remainder) {
        return Err(invalid());
    }
    if mbps == 0 {
        warnings.push(node_message(
            node,
            &format!("{key} 不足 1 Mbps，已向上取整为 1 Mbps。"),
        ));
    }
    Ok(mbps.max(1))
}

#[derive(Clone, Copy, Default)]
pub(super) enum CertificateMode {
    #[default]
    Strict,
    Hysteria2Compatibility,
}

pub(super) fn check_unsupported_security_params(
    node: &ProxyNode,
    skip_cert_verify: bool,
    mode: CertificateMode,
    warnings: &mut Vec<String>,
) -> Result<bool, String> {
    let vless = node.protocol == ProxyProtocol::Vless;
    if nonempty_param(node, "encryption").is_some_and(|value| !value.eq_ignore_ascii_case("none")) {
        return Err(node_error(
            node,
            if vless {
                "当前 sing-box 不支持 encryption 指定的 VLESS 加密。"
            } else {
                "当前 sing-box 不支持 encryption 指定的加密。"
            },
        ));
    }
    if nonempty_param(node, "reality-mldsa65-verify").is_some() {
        return Err(node_error(
            node,
            "当前 sing-box 不支持 reality-mldsa65-verify 指定的 REALITY 验签。",
        ));
    }
    for key in ["server-cert-verify-name", "client-cert", "ech-config"] {
        if nonempty_param(node, key).is_some() || (!vless && node.params.contains_key(key)) {
            return Err(node_error(
                node,
                &format!("当前 {} 编译不支持 {key}。", node.protocol.label()),
            ));
        }
    }
    if let Some(raw) = node.params.get("server-cert-fingerprint-sha256") {
        match mode {
            CertificateMode::Hysteria2Compatibility => {
                let raw = raw.trim();
                let hex = |value: &str| value.bytes().all(|byte| byte.is_ascii_hexdigit());
                let valid = if raw.contains(':') {
                    let mut octets = raw.split(':');
                    octets.clone().count() == 32 && octets.all(|part| part.len() == 2 && hex(part))
                } else {
                    raw.len() == 64 && hex(raw)
                };
                if !valid {
                    return Err(node_error(
                        node,
                        "server-cert-fingerprint-sha256 必须为合法的 SHA-256 指纹。",
                    ));
                }
                warnings.push(node_message(
                    node,
                    "当前 sing-box 不支持用 server-cert-fingerprint-sha256 校验整张证书，已按兼容模式设为 insecure=true，服务器证书将不再验证。",
                ));
                return Ok(true);
            }
            CertificateMode::Strict if !vless || !raw.trim().is_empty() => {
                return Err(node_error(
                    node,
                    &format!(
                        "当前 {} 编译不支持 server-cert-fingerprint-sha256。",
                        node.protocol.label()
                    ),
                ));
            }
            CertificateMode::Strict if skip_cert_verify => {
                return Err(node_error(
                    node,
                    "skip-cert-verify 启用时不允许空的 server-cert-fingerprint-sha256。",
                ));
            }
            CertificateMode::Strict => {}
        }
    }
    Ok(skip_cert_verify)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum TlsTransport {
    #[default]
    Tcp,
    Quic,
}

pub(super) struct TlsOptions {
    pub enabled: bool,
    pub transport: TlsTransport,
    pub certificate_mode: CertificateMode,
    pub grpc: bool,
    pub reality: Option<Value>,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: TlsTransport::Tcp,
            certificate_mode: CertificateMode::Strict,
            grpc: false,
            reality: None,
        }
    }
}

pub(super) fn compile_tls(
    node: &ProxyNode,
    sni: &str,
    options: TlsOptions,
    warnings: &mut Vec<String>,
) -> Result<Option<Value>, String> {
    let skip_cert_verify = strict_bool_param(node, "skip-cert-verify", false)?;
    let insecure = check_unsupported_security_params(
        node,
        skip_cert_verify,
        options.certificate_mode,
        warnings,
    )?;
    let fingerprint = compile_client_fingerprint(
        node,
        options.reality.is_some(),
        options.enabled,
        options.transport,
        warnings,
    )?;
    let alpn = compile_alpn(node, options.enabled, options.grpc, warnings)?;
    if !options.enabled {
        if skip_cert_verify {
            warnings.push(node_message(node, "未启用 TLS，已忽略 skip-cert-verify。"));
        }
        return Ok(None);
    }
    let mut tls = json!({ "enabled": true, "server_name": sni });
    if let Some(reality) = options.reality {
        if is_ip_literal(sni) {
            warnings.push(node_message(node, "REALITY 的 sni 通常需要使用域名。"));
        }
        if skip_cert_verify {
            warnings.push(node_message(node, "REALITY 已忽略 skip-cert-verify。"));
        }
        tls["reality"] = reality;
    } else {
        tls["insecure"] = json!(insecure);
    }
    if let Some(fingerprint) = fingerprint {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
    }
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }
    Ok(Some(tls))
}

pub(super) fn compile_client_fingerprint(
    node: &ProxyNode,
    uses_reality: bool,
    tls_enabled: bool,
    transport: TlsTransport,
    warnings: &mut Vec<String>,
) -> Result<Option<&'static str>, String> {
    let Some(value) = nonempty_param(node, "client-fingerprint") else {
        return Ok(uses_reality.then_some("chrome"));
    };
    let value = value.to_ascii_lowercase();
    let versioned = |family| {
        value.strip_prefix(family).is_some_and(|version| {
            (1..=4).contains(&version.len()) && version.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let fingerprint = match value.as_str() {
        "apple-26" | "safari" => "safari",
        "chromium" | "auto" | "chrome" => "chrome",
        "none" if uses_reality => {
            return Err(node_error(
                node,
                "REALITY 的 client-fingerprint 必须启用 uTLS。",
            ))
        }
        "none" => return Ok(None),
        "firefox" => "firefox",
        "edge" => "edge",
        "ios" => "ios",
        "android" => "android",
        "360" => "360",
        "qq" => "qq",
        "random" => "random",
        "randomized" => "randomized",
        _ if versioned("apple-") => "safari",
        _ if versioned("chromium-") || versioned("chrome-") => "chrome",
        _ if versioned("firefox-") => "firefox",
        _ if versioned("safari-") => "safari",
        _ if versioned("edge-") => "edge",
        _ => return Err(node_error(node, "client-fingerprint 无效。")),
    };
    if !tls_enabled {
        warnings.push(node_message(
            node,
            "未启用 TLS，已忽略 client-fingerprint。",
        ));
        return Ok(None);
    }
    if transport == TlsTransport::Quic {
        warnings.push(node_message(
            node,
            "QUIC 不支持 uTLS，已忽略 client-fingerprint。",
        ));
        return Ok(None);
    }
    let existing_vless_mapping = node.protocol == ProxyProtocol::Vless && value == "chromium-155";
    if !existing_vless_mapping
        && value != "apple-26"
        && [
            "apple-",
            "chromium-",
            "chrome-",
            "firefox-",
            "safari-",
            "edge-",
        ]
        .into_iter()
        .any(versioned)
    {
        warnings.push(node_message(
            node,
            &format!("client-fingerprint 的版本没有精确映射，将使用 {fingerprint}。"),
        ));
    }
    if uses_reality && matches!(fingerprint, "360" | "qq") {
        warnings.push(node_message(
            node,
            "REALITY 的 client-fingerprint 可能缺乏 TLS 1.3 支持。",
        ));
    }
    Ok(Some(fingerprint))
}

pub(super) fn compile_alpn<'a>(
    node: &'a ProxyNode,
    tls_enabled: bool,
    grpc: bool,
    warnings: &mut Vec<String>,
) -> Result<Vec<&'a str>, String> {
    let Some(value) = nonempty_param(node, "alpn") else {
        return Ok(Vec::new());
    };
    let alpn: Vec<_> = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect();
    if alpn
        .iter()
        .any(|value| value.len() > 255 || contains_whitespace_or_control(value))
    {
        return Err(node_error(node, "alpn 包含无效的条目。"));
    }
    if !alpn.is_empty() && !tls_enabled {
        warnings.push(node_message(node, "未启用 TLS，已忽略 alpn。"));
        return Ok(Vec::new());
    }
    if grpc && !alpn.is_empty() && !alpn.contains(&"h2") {
        warnings.push(node_message(node, "grpc 需要 HTTP/2，alpn 缺少 h2。"));
    }
    Ok(alpn)
}

pub(super) fn compile_ws(node: &ProxyNode, http_upgrade: bool) -> Result<Value, String> {
    let path = nonempty_param(node, "ws-path").unwrap_or("/");
    if !path.starts_with('/') || contains_whitespace_or_control(path) {
        return Err(node_error(
            node,
            "ws-path 必须以 / 开头且不能包含空白或控制字符。",
        ));
    }
    let kind = if http_upgrade { "httpupgrade" } else { "ws" };
    let mut transport = json!({ "type": kind, "path": path });
    if let Some(raw) = node.params.get("ws-headers") {
        let legacy_equals = node.protocol != ProxyProtocol::Vless;
        parse_ws_headers(
            raw.trim_matches([' ', '\t']),
            http_upgrade,
            legacy_equals,
            &mut transport,
        )
        .map_err(|reason| node_error(node, reason))?;
    }
    Ok(transport)
}

fn parse_ws_headers(
    raw: &str,
    http_upgrade: bool,
    legacy_equals: bool,
    transport: &mut Value,
) -> Result<(), &'static str> {
    let raw = raw
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .or_else(|| {
            raw.strip_prefix('(')
                .and_then(|value| value.strip_suffix(')'))
        })
        .unwrap_or(raw);
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("ws-headers 包含控制字符。");
    }
    let mut headers: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for segment in raw
        .split('|')
        .filter(|segment| !segment.trim_matches([' ', '\t']).is_empty())
    {
        let (name, value) = if legacy_equals {
            segment.split_once([':', '='])
        } else {
            segment.split_once(':')
        }
        .ok_or("ws-headers 条目缺少冒号。")?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
        {
            return Err("ws-headers 包含无效的头字段名。");
        }
        let key = name.to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "upgrade" | "connection" | "content-length" | "transfer-encoding"
        ) {
            return Err(
                "ws-headers 不能覆写 Upgrade、Connection、Content-Length 或 Transfer-Encoding。",
            );
        }
        if key == "host" {
            if !valid_host_header(value) {
                return Err("ws-headers 的 Host 无效。");
            }
            if headers
                .get(&key)
                .is_some_and(|&(_, previous)| !value.eq_ignore_ascii_case(previous))
            {
                return Err("ws-headers 包含冲突的 Host。");
            }
        }
        headers.insert(key, (name, value));
    }
    if http_upgrade {
        if let Some((_, host)) = headers.remove("host") {
            transport["host"] = json!(host);
        }
    }
    if !headers.is_empty() {
        transport["headers"] = json!(headers.into_values().collect::<BTreeMap<_, _>>());
    }
    Ok(())
}

fn valid_host_header(host: &str) -> bool {
    let valid_port = |port: &str| {
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port != 0)
    };
    if let Some(bracketed) = host.strip_prefix('[') {
        return bracketed.split_once(']').is_some_and(|(address, suffix)| {
            address.parse::<Ipv6Addr>().is_ok()
                && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
        });
    }
    let name = if let Some((name, port)) = host.rsplit_once(':') {
        if !valid_port(port) {
            return false;
        }
        name
    } else {
        host
    };
    name.strip_suffix('.')
        .unwrap_or(name)
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub(super) fn compile_grpc(
    node: &ProxyNode,
    sni: &str,
    target: &CompileTarget,
    tls_enabled: bool,
    require_tls_for_grpc: bool,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    if require_tls_for_grpc && !tls_enabled {
        return Err(node_error(node, "grpc 需要 tls 或 reality-public-key。"));
    }
    let mut transport = json!({ "type": "grpc" });
    if let Some(service) = nonempty_param(node, "grpc-service-name") {
        if service.chars().any(char::is_control) {
            return Err(node_error(node, "grpc-service-name 包含控制字符。"));
        }
        if service.starts_with('/') && matches!(target, CompileTarget::AndroidLibbox { .. }) {
            warnings.push(node_message(
                node,
                "libbox 1.12.12 可能不兼容带前导 / 的 grpc-service-name。",
            ));
        }
        transport["service_name"] = json!(service);
    }
    if let Some(authority) = nonempty_param(node, "grpc-authority") {
        if authority.chars().any(char::is_control) {
            return Err(node_error(node, "grpc-authority 包含控制字符。"));
        }
        if !authority.eq_ignore_ascii_case(sni) {
            warnings.push(node_message(
                node,
                "当前 sing-box 不支持独立的 grpc-authority，将沿用 SNI 或主机名。",
            ));
        }
    }
    Ok(transport)
}

pub(super) fn check_grpc_mode(
    node: &ProxyNode,
    enabled: bool,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(mode) = nonempty_param(node, "grpc-mode") {
        match mode.to_ascii_lowercase().as_str() {
            "gun" => {}
            "multi" => {
                if enabled {
                    warnings.push(node_message(
                        node,
                        "grpc-mode 将按 sing-box 的 gun 模式编译。",
                    ));
                }
            }
            _ => return Err(node_error(node, "grpc-mode 无效。")),
        }
    }
    Ok(())
}
