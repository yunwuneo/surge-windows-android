use super::{
    common::{
        check_grpc_mode, compile_grpc, compile_tls, compile_ws, contains_whitespace_or_control,
        is_standard_uuid, node_error, node_message, nonempty_param, strict_bool_param,
        validate_server, validate_sni, TlsOptions,
    },
    CompileTarget,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};
use surge_conf::ProxyNode;

pub(super) fn compile(
    node: &ProxyNode,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let server = validate_server(node, true)?;
    let uuid = vless_uuid(node)?;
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
    check_grpc_mode(node, grpc, warnings)?;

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
    let sni = validate_sni(node, server)?;
    let tls = compile_tls(
        node,
        sni,
        TlsOptions {
            enabled: tls_enabled,
            grpc,
            reality,
            ..Default::default()
        },
        warnings,
    )?;
    let flow = compile_flow(node, tls_enabled && !(ws || grpc || xhttp), warnings)?;

    let mut outbound = json!({
        "type": "vless",
        "tag": node.name,
        "server": server,
        "server_port": node.port,
        "uuid": uuid,
        "packet_encoding": "xudp",
    });
    if let Some(tls) = tls {
        outbound["tls"] = tls;
    }
    if let Some(flow) = flow {
        outbound["flow"] = json!(flow);
    }
    if ws {
        outbound["transport"] = compile_ws(node, http_upgrade)?;
    } else if grpc {
        outbound["transport"] = compile_grpc(node, sni, target, tls_enabled, true, warnings)?;
    }
    if !strict_bool_param(node, "udp-relay", true)? {
        warnings.push(node_message(node, "已忽略 udp-relay=false，保留 XUDP。"));
    }
    Ok(outbound)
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
    if is_standard_uuid(username) {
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
