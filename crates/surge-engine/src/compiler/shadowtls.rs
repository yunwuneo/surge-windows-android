use super::common::{
    check_unsupported_security_params, compile_tls, node_error, node_message, nonempty_param,
    strict_bool_param, validate_server, validate_server_name, validate_sni, CertificateMode,
    TlsOptions,
};
use serde_json::{json, Value};
use surge_conf::{ProxyNode, ProxyProtocol};

pub(super) fn uses_inline(node: &ProxyNode) -> bool {
    [
        "shadow-tls-password",
        "shadow-tls-sni",
        "shadow-tls-version",
    ]
    .iter()
    .any(|key| nonempty_param(node, key).is_some())
}

pub(super) fn validate_inner(node: &ProxyNode) -> Result<(), String> {
    match node.protocol {
        ProxyProtocol::Shadowsocks => {
            if nonempty_param(node, "obfs").is_some_and(|mode| !mode.eq_ignore_ascii_case("none")) {
                return Err(node_error(
                    node,
                    "内联 ShadowTLS 不能与 Shadowsocks obfs 同时启用。",
                ));
            }
        }
        ProxyProtocol::Trojan | ProxyProtocol::VMess | ProxyProtocol::Vless => {}
        _ => return Err(node_error(node, "该协议不支持内联 ShadowTLS。")),
    }
    Ok(())
}

pub(super) fn compile(node: &ProxyNode, warnings: &mut Vec<String>) -> Result<Value, String> {
    let server = validate_server(node, true)?;
    if !strict_bool_param(node, "tls", true)? {
        return Err(node_error(node, "ShadowTLS 需要启用 TLS。"));
    }
    let mut outbound = compile_dialer(node, &node.name, server, "version", "password", warnings)?;
    outbound["tls"] = compile_tls(
        node,
        validate_sni(node, server)?,
        TlsOptions::default(),
        warnings,
    )?
    .expect("ShadowTLS requires enabled TLS");
    if !strict_bool_param(node, "udp-relay", true)? {
        warnings.push(node_message(
            node,
            "ShadowTLS 仅承载 TCP，已忽略 udp-relay=false。",
        ));
    }
    Ok(outbound)
}

pub(super) fn compile_inline(
    node: &ProxyNode,
    inner: &mut Value,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let server = validate_server(node, true)?;
    if node.protocol == ProxyProtocol::Shadowsocks {
        check_unsupported_security_params(node, false, CertificateMode::Strict, warnings)?;
        if strict_bool_param(node, "skip-cert-verify", false)? {
            warnings.push(node_message(
                node,
                "内联 ShadowTLS 已忽略 skip-cert-verify。",
            ));
        }
        if nonempty_param(node, "client-fingerprint").is_some() {
            warnings.push(node_message(
                node,
                "内联 ShadowTLS 已忽略 client-fingerprint。",
            ));
        }
    }
    let mut outer = compile_dialer(
        node,
        tag,
        server,
        "shadow-tls-version",
        "shadow-tls-password",
        warnings,
    )?;
    outer["tls"] = json!({
        "enabled": true,
        "server_name": validate_server_name(node, "shadow-tls-sni", server)?,
        "insecure": false
    });
    let inner = inner.as_object_mut().unwrap();
    for field in ["server", "server_port", "domain_resolver"] {
        inner.remove(field);
    }
    inner.insert("detour".to_owned(), json!(tag));
    if node.protocol == ProxyProtocol::Shadowsocks {
        if node.params.contains_key("udp-relay") && strict_bool_param(node, "udp-relay", true)? {
            warnings.push(node_message(
                node,
                "内联 ShadowTLS 仅承载 TCP，已禁用 Shadowsocks UDP 转发。",
            ));
        }
        inner.insert("network".to_owned(), json!("tcp"));
    }
    Ok(outer)
}

fn compile_dialer(
    node: &ProxyNode,
    tag: &str,
    server: &str,
    version_key: &str,
    password_key: &str,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let password = node
        .params
        .get(password_key)
        .filter(|value| !value.trim().is_empty());
    let version = match nonempty_param(node, version_key) {
        Some("1") => 1,
        Some("2") => 2,
        Some("3") => 3,
        None if password.is_some() => 2,
        None => 1,
        _ => {
            return Err(node_error(
                node,
                &format!("{version_key} 必须为 1、2 或 3。"),
            ))
        }
    };
    let mut outbound = json!({
        "type": "shadowtls", "tag": tag, "server": server, "server_port": node.port, "version": version,
    });
    if version != 1 {
        outbound["password"] = json!(password.ok_or_else(|| {
            node_error(
                node,
                &format!("ShadowTLS v2/v3 需要非空的 {password_key}。"),
            )
        })?);
    } else if password.is_some() {
        warnings.push(node_message(
            node,
            &format!("ShadowTLS v1 已忽略 {password_key}。"),
        ));
    }
    Ok(outbound)
}
