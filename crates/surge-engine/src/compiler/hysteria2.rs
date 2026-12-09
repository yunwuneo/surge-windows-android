use super::common::{
    compile_tls, node_error, node_message, parse_bandwidth_mbps, parse_positive_duration,
    required_param, strict_bool_param, validate_server, validate_sni, CertificateMode, TlsOptions,
    TlsTransport,
};
use serde_json::{json, Value};
use std::time::Duration;
use surge_conf::ProxyNode;

pub(super) fn compile(node: &ProxyNode, warnings: &mut Vec<String>) -> Result<Value, String> {
    let hopping = node.params.get("port-hopping");
    let server = validate_server(node, hopping.is_none())?;
    let password = required_param(node, "password")?;
    let mut outbound = json!({
        "type": "hysteria2",
        "tag": node.name,
        "server": server,
        "password": password,
    });
    if let Some(raw) = hopping {
        outbound["server_ports"] = json!(compile_ports(node, raw)?);
    } else {
        outbound["server_port"] = json!(node.port);
    }
    if let Some(raw) = node.params.get("port-hopping-interval") {
        if hopping.is_some() {
            let (interval, duration) = parse_positive_duration(node, "port-hopping-interval", raw)?;
            if duration < Duration::from_secs(5) {
                warnings.push(node_message(node, "port-hopping-interval 小于 5 秒。"));
            }
            outbound["hop_interval"] = json!(interval);
        } else {
            warnings.push(node_message(
                node,
                "未配置 port-hopping，已忽略 port-hopping-interval。",
            ));
        }
    }
    for (key, field) in [
        ("download-bandwidth", "down_mbps"),
        ("upload-bandwidth", "up_mbps"),
    ] {
        if let Some(raw) = node.params.get(key) {
            outbound[field] = json!(parse_bandwidth_mbps(node, key, raw, warnings)?);
        }
    }
    if let Some(password) = salamander_password(node)? {
        outbound["obfs"] = json!({ "type": "salamander", "password": password });
    }
    let sni = validate_sni(node, server)?;
    if let Some(tls) = compile_tls(
        node,
        sni,
        TlsOptions {
            transport: TlsTransport::Quic,
            certificate_mode: CertificateMode::Hysteria2Compatibility,
            ..Default::default()
        },
        warnings,
    )? {
        outbound["tls"] = tls;
    }
    if !strict_bool_param(node, "udp-relay", true)? {
        outbound["network"] = json!("tcp");
    }
    Ok(outbound)
}

fn compile_ports(node: &ProxyNode, raw: &str) -> Result<Vec<String>, String> {
    let invalid = || {
        node_error(
            node,
            "port-hopping 必须包含 1 至 128 个有效端口或闭区间，端口范围为 1–65535。",
        )
    };
    fn port(value: &str) -> Option<u16> {
        let value = value.trim();
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        value.parse::<u16>().ok().filter(|&port| port != 0)
    }
    let mut ranges = Vec::new();
    for segment in raw.split([';', ',']) {
        if ranges.len() == 128 {
            return Err(invalid());
        }
        let (start, end) = segment.split_once('-').unwrap_or((segment, segment));
        let start = port(start).ok_or_else(invalid)?;
        let end = port(end).filter(|&end| end >= start).ok_or_else(invalid)?;
        ranges.push(format!("{start}:{end}"));
    }
    Ok(ranges)
}

fn salamander_password(node: &ProxyNode) -> Result<Option<&str>, String> {
    let native = node.params.get("salamander-password").map(String::as_str);
    let generic = node.params.get("obfs-password").map(String::as_str);
    if let (Some(native), Some(generic)) = (native, generic) {
        if native != generic {
            return Err(node_error(
                node,
                "salamander-password 与 obfs-password 冲突。",
            ));
        }
    }
    let kind = node
        .params
        .get("obfs")
        .map(|v| v.trim().to_ascii_lowercase());
    match (kind.as_deref(), native, generic) {
        (None | Some("none"), None, None) => Ok(None),
        (Some("salamander"), _, _) | (None, Some(_), _) => native
            .or(generic)
            .filter(|password| !password.trim().is_empty())
            .map(Some)
            .ok_or_else(|| node_error(node, "Salamander 需要非空的混淆密码。")),
        (Some("none"), Some(_), _) => {
            Err(node_error(node, "obfs=none 与 salamander-password 冲突。"))
        }
        (None | Some("none"), None, Some(_)) => {
            Err(node_error(node, "obfs-password 需要启用 Salamander。"))
        }
        _ => Err(node_error(node, "obfs 指定了不支持的混淆类型。")),
    }
}
