use super::{is_ip_literal, CompileTarget};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use surge_conf::ProxyNode;

pub(super) fn compile(
    node: &ProxyNode,
    domain_resolver: &Value,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let server = vless_server(node)?;
    let uuid = vless_uuid(node)?;
    let skip_cert_verify = strict_bool_param(node, "skip-cert-verify", false)?;
    check_unsupported_security_params(node, skip_cert_verify)?;

    let ws = strict_bool_param(node, "ws", false)?;
    let http_upgrade = strict_bool_param(node, "ws-http-upgrade", false)?;
    let grpc = strict_bool_param(node, "grpc", false)?;
    let xhttp = strict_bool_param(node, "xhttp", false)?;
    if http_upgrade && !ws {
        return Err(node_error(node, "ws-http-upgrade 需要启用 ws。"));
    }
    if [ws, grpc, xhttp]
        .into_iter()
        .filter(|enabled| *enabled)
        .count()
        > 1
    {
        return Err(node_error(node, "ws、grpc 和 xhttp 互斥。"));
    }
    if xhttp {
        return Err(node_error(node, "当前 sing-box 不支持 xhttp 传输。"));
    }
    if !node.params.contains_key("xhttp")
        && node
            .params
            .iter()
            .any(|(key, value)| key.starts_with("xhttp-") && !value.trim().is_empty())
    {
        warnings.push(node_message(
            node,
            "检测到 xhttp-* 参数但未启用 xhttp。当前 sing-box 不支持 xhttp 传输。",
        ));
    }
    let grpc_mode = nonempty_param(node, "grpc-mode");
    if let Some(mode) = grpc_mode {
        if !mode.eq_ignore_ascii_case("gun") && !mode.eq_ignore_ascii_case("multi") {
            return Err(node_error(node, "grpc-mode 无效。"));
        }
        if grpc && mode.eq_ignore_ascii_case("multi") {
            warnings.push(node_message(
                node,
                "grpc-mode 将按 sing-box 的 gun 模式编译。",
            ));
        }
    }

    let reality = compile_reality(node)?;
    let uses_reality = reality.is_some();
    let tls_param = strict_bool_param(node, "tls", false)?;
    let tls_enabled = tls_param || uses_reality;
    if uses_reality && !tls_param && node.params.contains_key("tls") {
        warnings.push(node_message(
            node,
            "reality-public-key 会启用 TLS，已忽略 tls=false。",
        ));
    }
    if uses_reality && ws {
        return Err(node_error(
            node,
            "reality-public-key 不能与 ws 或 ws-http-upgrade 同时使用。",
        ));
    }
    if grpc && !tls_enabled {
        return Err(node_error(node, "grpc 需要 tls 或 reality-public-key。"));
    }

    let sni = nonempty_param(node, "sni").unwrap_or(server);
    if contains_whitespace_or_control(sni) || sni.contains(['/', '?', '#', '\\', '@', '[', ']']) {
        return Err(node_error(node, "sni 无效。"));
    }
    let fingerprint = client_fingerprint(node, uses_reality, tls_enabled, warnings)?;
    let alpn = compile_alpn(node, tls_enabled, grpc, warnings)?;
    let flow = compile_flow(node, tls_enabled && !(ws || grpc || xhttp), warnings)?;

    let mut outbound = json!({
        "type": "vless",
        "tag": node.name,
        "server": server,
        "server_port": node.port,
        "uuid": uuid,
        "packet_encoding": "xudp",
    });
    if !is_ip_literal(server) {
        outbound["domain_resolver"] = domain_resolver.clone();
    }
    if tls_enabled {
        let mut tls = json!({ "enabled": true, "server_name": sni });
        if let Some(reality) = reality {
            if is_ip_literal(sni) {
                warnings.push(node_message(node, "REALITY 的 sni 通常需要使用域名。"));
            }
            if skip_cert_verify {
                warnings.push(node_message(node, "REALITY 已忽略 skip-cert-verify。"));
            }
            tls["reality"] = reality;
        } else {
            tls["insecure"] = json!(skip_cert_verify);
        }
        if let Some(fingerprint) = fingerprint {
            tls["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
        }
        if !alpn.is_empty() {
            tls["alpn"] = json!(alpn);
        }
        outbound["tls"] = tls;
    }
    if let Some(flow) = flow {
        outbound["flow"] = json!(flow);
    }
    if ws {
        outbound["transport"] = compile_ws(node, http_upgrade)?;
    } else if grpc {
        outbound["transport"] = compile_grpc(node, sni, target, warnings)?;
    }
    if !strict_bool_param(node, "udp-relay", true)? {
        warnings.push(node_message(node, "已忽略 udp-relay=false，保留 XUDP。"));
    }
    Ok(outbound)
}

fn node_message(node: &ProxyNode, message: &str) -> String {
    format!("节点 '{}' 的 VLESS 配置：{message}", node.name)
}

fn node_error(node: &ProxyNode, message: &str) -> String {
    format!(
        "{} 已跳过该节点，仅含该节点的策略组或规则可能回退到 DIRECT。",
        node_message(node, message)
    )
}

fn nonempty_param<'a>(node: &'a ProxyNode, key: &str) -> Option<&'a str> {
    node.params
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

fn strict_bool_param(node: &ProxyNode, key: &'static str, default: bool) -> Result<bool, String> {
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

fn contains_whitespace_or_control(value: &str) -> bool {
    value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn vless_server(node: &ProxyNode) -> Result<&str, String> {
    if node.port == 0 {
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

fn vless_uuid(node: &ProxyNode) -> Result<String, String> {
    let Some(username) = node.params.get("username") else {
        let message = if node.params.contains_key("uuid") || node.params.contains_key("password") {
            "请用 username 指定 VLESS ID，uuid 和 password 不适用。"
        } else {
            "缺少 username。"
        };
        return Err(node_error(node, message));
    };
    if username.trim().is_empty() {
        return Err(node_error(node, "username 不能为空。"));
    }
    if username.len() == 36
        && username.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        if username == "00000000-0000-0000-0000-000000000000" {
            return Err(node_error(node, "username 不能为全零 UUID。"));
        }
        return Ok(username.to_ascii_lowercase());
    }
    if username.len() == 32 && username.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(node_error(
            node,
            "username 的 UUID 必须使用带连字符的标准格式。",
        ));
    }
    if username.len() > 30 {
        return Err(node_error(
            node,
            "username 必须是标准 UUID 或至多 30 字节的 VLESS ID。",
        ));
    }
    Ok(vless_uuid_v5(username.as_bytes()))
}

fn vless_uuid_v5(id: &[u8]) -> String {
    // The nil namespace and an ID of at most 30 bytes fit one padded SHA-1 block.
    assert!(
        id.len() <= 39,
        "vless_uuid_v5 expects an ID fitting inside a single padded SHA-1 block"
    );
    let length = 16 + id.len();
    let mut block = [0u8; 64];
    block[16..length].copy_from_slice(id);
    block[length] = 0x80;
    block[56..].copy_from_slice(&((length as u64) * 8).to_be_bytes());
    let digest = sha1_block(&block);
    let mut uuid: [u8; 16] = digest[..16].try_into().unwrap();
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;

    use std::fmt::Write as _;
    let mut formatted = String::with_capacity(36);
    for (index, byte) in uuid.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            formatted.push('-');
        }
        write!(formatted, "{byte:02x}").unwrap();
    }
    formatted
}

fn sha1_block(block: &[u8; 64]) -> [u8; 20] {
    // FIPS 180-4 SHA-1 compression of a single already padded block.
    let state = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    let mut words = [0u32; 80];
    for (i, word) in words[..16].iter_mut().enumerate() {
        let offset = i * 4;
        *word = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for i in 16..80 {
        words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = state;
    for (i, word) in words.into_iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | (!b & d), 0x5a827999),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
    }
    let mut digest = [0u8; 20];
    for (i, (initial, final_word)) in state.into_iter().zip([a, b, c, d, e]).enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&initial.wrapping_add(final_word).to_be_bytes());
    }
    digest
}

fn check_unsupported_security_params(
    node: &ProxyNode,
    skip_cert_verify: bool,
) -> Result<(), String> {
    if nonempty_param(node, "encryption").is_some_and(|value| !value.eq_ignore_ascii_case("none")) {
        return Err(node_error(
            node,
            "当前 sing-box 不支持 encryption 指定的 VLESS 加密。",
        ));
    }
    if nonempty_param(node, "reality-mldsa65-verify").is_some() {
        return Err(node_error(
            node,
            "当前 sing-box 不支持 reality-mldsa65-verify 指定的 REALITY 验签。",
        ));
    }
    for key in [
        "server-cert-fingerprint-sha256",
        "server-cert-verify-name",
        "client-cert",
        "ech-config",
    ] {
        if nonempty_param(node, key).is_some() {
            return Err(node_error(node, &format!("当前 VLESS 编译不支持 {key}。")));
        }
    }
    if skip_cert_verify && node.params.contains_key("server-cert-fingerprint-sha256") {
        return Err(node_error(
            node,
            "skip-cert-verify 启用时不允许空的 server-cert-fingerprint-sha256。",
        ));
    }
    Ok(())
}

fn compile_reality(node: &ProxyNode) -> Result<Option<Value>, String> {
    let Some(raw) = node.params.get("reality-public-key") else {
        if node.params.contains_key("reality-short-id") {
            return Err(node_error(
                node,
                "reality-short-id 需要有效的 reality-public-key。",
            ));
        }
        return Ok(None);
    };
    let public_key = canonical_reality_key(raw)
        .ok_or_else(|| node_error(node, "reality-public-key 必须是有效的 32 字节公钥。"))?;
    let mut reality = json!({ "enabled": true, "public_key": public_key });
    if let Some(short_id) = nonempty_param(node, "reality-short-id") {
        if short_id.len() > 16
            || short_id.len() % 2 != 0
            || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(node_error(
                node,
                "reality-short-id 必须为至多 16 位的偶数位十六进制。",
            ));
        }
        reality["short_id"] = json!(short_id.to_ascii_lowercase());
    }
    Ok(Some(reality))
}

fn canonical_reality_key(raw: &str) -> Option<String> {
    let padded = match (raw.len(), raw.strip_suffix('=')) {
        (43, None) if !raw.contains('=') => false,
        (44, Some(body)) if !body.contains('=') => true,
        _ => return None,
    };
    let url_safe = raw.contains(['-', '_']);
    if contains_whitespace_or_control(raw) || (url_safe && raw.contains(['+', '/'])) {
        return None;
    }
    let engine = match (url_safe, padded) {
        (false, false) => &STANDARD_NO_PAD,
        (false, true) => &STANDARD,
        (true, false) => &URL_SAFE_NO_PAD,
        (true, true) => &URL_SAFE,
    };
    let decoded: [u8; 32] = engine.decode(raw).ok()?.try_into().ok()?;
    (decoded != [0; 32]).then(|| URL_SAFE_NO_PAD.encode(decoded))
}

fn client_fingerprint(
    node: &ProxyNode,
    uses_reality: bool,
    tls_enabled: bool,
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
        "chromium-155" | "chromium" | "auto" | "chrome" => "chrome",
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
        _ if versioned("chromium-") => "chrome",
        _ => return Err(node_error(node, "client-fingerprint 无效。")),
    };
    if !tls_enabled {
        warnings.push(node_message(
            node,
            "未启用 TLS，已忽略 client-fingerprint。",
        ));
        return Ok(None);
    }
    if versioned("apple-") && value != "apple-26" {
        warnings.push(node_message(
            node,
            "client-fingerprint 的版本没有精确映射，将使用 safari。",
        ));
    } else if versioned("chromium-") && value != "chromium-155" {
        warnings.push(node_message(
            node,
            "client-fingerprint 的版本没有精确映射，将使用 chrome。",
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

fn compile_alpn<'a>(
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

fn compile_flow(
    node: &ProxyNode,
    vision_available: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<&'static str>, String> {
    match nonempty_param(node, "flow") {
        None => return Ok(None),
        Some("xtls-rprx-vision") => {}
        Some("xtls-rprx-vision-udp443") => warnings.push(node_message(
            node,
            "flow 已规范化为 xtls-rprx-vision。sing-box Vision 默认放行 UDP/443。",
        )),
        Some(_) => return Err(node_error(node, "flow 无效。")),
    }
    if !vision_available {
        return Err(node_error(
            node,
            "Vision flow 需要 TLS 或 REALITY，且不能与 ws、grpc 或 xhttp 同时使用。",
        ));
    }
    Ok(Some("xtls-rprx-vision"))
}

fn compile_ws(node: &ProxyNode, http_upgrade: bool) -> Result<Value, String> {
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
        parse_vless_ws_headers(raw.trim_matches([' ', '\t']), http_upgrade, &mut transport)
            .map_err(|reason| node_error(node, reason))?;
    }
    Ok(transport)
}

fn parse_vless_ws_headers(
    raw: &str,
    http_upgrade: bool,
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
        let (name, value) = segment.split_once(':').ok_or("ws-headers 条目缺少冒号。")?;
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
        port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port != 0)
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

fn compile_grpc(
    node: &ProxyNode,
    sni: &str,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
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
