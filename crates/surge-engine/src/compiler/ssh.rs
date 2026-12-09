use super::common::{
    can_use_local_keys, node_error, node_message, nonempty_param, required_param,
    strict_bool_param, validate_server,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use surge_conf::{ProxyNode, SurgeConfig};

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";

pub(super) fn compile(
    node: &ProxyNode,
    config: &SurgeConfig,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    if node.params.contains_key("private-key") && !can_use_local_keys(node) {
        return Err(node_error(
            node,
            "远程订阅不能引用本地 [Keystore] 密钥区块。",
        ));
    }
    if node.params.contains_key("private-key-path") || node.params.contains_key("private_key_path")
    {
        return Err(node_error(node, "SSH 私钥必须通过 [Keystore] 引用。"));
    }
    let server = validate_server(node, true)?;
    let user = required_param(node, "username")?;
    let mut outbound = json!({
        "type": "ssh", "tag": node.name, "server": server, "server_port": node.port, "user": user,
    });
    if let Some(password) = node
        .params
        .get("password")
        .filter(|value| !value.trim().is_empty())
    {
        outbound["password"] = json!(password);
    }
    if node.params.contains_key("private-key") {
        compile_private_key(node, config, &mut outbound, warnings)?;
    }
    if outbound.get("password").is_none() && outbound.get("private_key").is_none() {
        return Err(node_error(node, "需要非空的 password 或 private-key。"));
    }
    if let Some(raw) = node.params.get("server-fingerprint") {
        let keys = raw
            .split([';', ','])
            .map(authorized_key)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                node_error(
                    node,
                    "server-fingerprint 必须为完整的 SSH 主机公钥，不能使用哈希指纹。",
                )
            })?;
        outbound["host_key"] = json!(keys);
    } else {
        warnings.push(node_message(node, "未固定 SSH 主机密钥。"));
    }
    if let Some(version) = node.params.get("client-version") {
        if !version.starts_with("SSH-2.0-")
            || version.len() > 253
            || version.chars().any(char::is_control)
            || version.len() == "SSH-2.0-".len()
        {
            return Err(node_error(
                node,
                "client-version 必须为有效的 SSH-2.0 标识，且不能超过 253 字节。",
            ));
        }
        outbound["client_version"] = json!(version);
    }
    if !strict_bool_param(node, "udp-relay", true)? {
        warnings.push(node_message(
            node,
            "SSH 仅承载 TCP，已忽略 udp-relay=false。",
        ));
    }
    Ok(outbound)
}

fn compile_private_key(
    node: &ProxyNode,
    config: &SurgeConfig,
    outbound: &mut Value,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let name = nonempty_param(node, "private-key")
        .ok_or_else(|| node_error(node, "private-key 必须引用 [Keystore] 中的密钥。"))?;
    let entry = config
        .keystores
        .get(&name.to_lowercase())
        .ok_or_else(|| node_error(node, "找不到对应的 [Keystore] 密钥。"))?;
    let invalid = || {
        node_error(
            node,
            "[Keystore] 的 Base64 私钥格式无效或加密方式不受支持。",
        )
    };
    if !matches!(entry.kind.as_str(), "" | "pem" | "openssh-private-key") {
        return Err(node_error(node, "[Keystore] 的私钥类型不受支持。"));
    }
    let data = STANDARD.decode(&entry.base64).map_err(|_| invalid())?;
    let (pem, encrypted) = if data.starts_with(OPENSSH_MAGIC) {
        let encrypted = openssh_encrypted(&data).ok_or_else(invalid)?;
        let encoded = STANDARD.encode(&data);
        let mut pem = String::from(OPENSSH_BEGIN);
        for offset in (0..encoded.len()).step_by(70) {
            pem.push('\n');
            pem.push_str(&encoded[offset..(offset + 70).min(encoded.len())]);
        }
        pem.push('\n');
        pem.push_str(OPENSSH_END);
        (pem, encrypted)
    } else {
        let pem = std::str::from_utf8(&data)
            .map_err(|_| invalid())?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        let encrypted = pem_encrypted(&pem).ok_or_else(invalid)?;
        (pem.trim().to_owned(), encrypted)
    };
    let passphrase = ["private-key-passphrase", "passphrase"]
        .into_iter()
        .find_map(|key| {
            node.params
                .get(key)
                .filter(|value| !value.trim().is_empty())
        })
        .or_else(|| {
            entry
                .passphrase
                .as_ref()
                .filter(|value| !value.trim().is_empty())
        });
    if encrypted {
        outbound["private_key_passphrase"] = json!(passphrase.ok_or_else(|| {
            node_error(node, "加密的 [Keystore] 私钥需要非空的 passphrase。")
        })?);
    } else if passphrase.is_some() {
        warnings.push(node_message(node, "SSH 私钥未加密，已忽略 passphrase。"));
    }
    outbound["private_key"] = json!(pem);
    Ok(())
}

fn ssh_u32(data: &mut &[u8]) -> Option<u32> {
    let (prefix, rest) = data.split_at_checked(4)?;
    *data = rest;
    Some(u32::from_be_bytes(prefix.try_into().ok()?))
}

fn ssh_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = ssh_u32(data)? as usize;
    let (value, rest) = data.split_at_checked(len)?;
    *data = rest;
    Some(value)
}

fn openssh_encrypted(data: &[u8]) -> Option<bool> {
    let mut data = data.strip_prefix(OPENSSH_MAGIC)?;
    let cipher = ssh_string(&mut data)?;
    let kdf = ssh_string(&mut data)?;
    let mut kdf_options = ssh_string(&mut data)?;
    if ssh_u32(&mut data)? != 1 {
        return None;
    }
    let public = ssh_string(&mut data)?;
    let mut private = ssh_string(&mut data)?;
    if public.is_empty() || private.is_empty() {
        return None;
    }
    match (cipher, kdf) {
        (b"none", b"none") if kdf_options.is_empty() && data.is_empty() => {
            (ssh_u32(&mut private)? == ssh_u32(&mut private)?).then_some(false)
        }
        (cipher, b"bcrypt")
            if cipher != b"none"
                && (1..=64).contains(&cipher.len())
                && cipher.iter().all(|b| b.is_ascii_graphic() && *b != b',') =>
        {
            let salt = ssh_string(&mut kdf_options)?;
            let rounds = ssh_u32(&mut kdf_options)?;
            let auth_len = match cipher {
                b"aes128-gcm@openssh.com"
                | b"aes256-gcm@openssh.com"
                | b"chacha20-poly1305@openssh.com" => 16,
                _ => 0,
            };
            (!salt.is_empty() && rounds > 0 && kdf_options.is_empty() && data.len() == auth_len)
                .then_some(true)
        }
        _ => None,
    }
}

fn pem_encrypted(pem: &str) -> Option<bool> {
    let (begin, body) = pem.trim().split_once('\n')?;
    let label = begin.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
    let (body, end) = body.rsplit_once('\n')?;
    if end != format!("-----END {label}-----") {
        return None;
    }
    if label == "OPENSSH PRIVATE KEY" {
        return openssh_encrypted(&STANDARD.decode(body.lines().collect::<String>()).ok()?);
    }
    if !matches!(
        label,
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" | "PRIVATE KEY"
    ) {
        return None;
    }
    if let Some(headers) = body.strip_prefix("Proc-Type: 4,ENCRYPTED\n") {
        let (dek_info, body) = headers.split_once("\n\n")?;
        let (cipher, iv) = dek_info.strip_prefix("DEK-Info: ")?.split_once(',')?;
        let block = match cipher {
            "AES-128-CBC" | "AES-192-CBC" | "AES-256-CBC" => 16,
            "DES-CBC" | "DES-EDE3-CBC" => 8,
            _ => return None,
        };
        let bytes = STANDARD.decode(body.lines().collect::<String>()).ok()?;
        return (label != "PRIVATE KEY"
            && iv.len() == block * 2
            && iv.bytes().all(|byte| byte.is_ascii_hexdigit())
            && !bytes.is_empty()
            && bytes.len() % block == 0)
            .then_some(true);
    }
    let bytes = STANDARD.decode(body.lines().collect::<String>()).ok()?;
    (bytes.starts_with(&[0x30]) && bytes.len() > 2).then_some(false)
}

fn authorized_key(raw: &str) -> Option<String> {
    let mut fields = raw.split_whitespace();
    let kind = fields.next()?;
    let encoded = fields.next()?;
    let bytes = STANDARD.decode(encoded).ok()?;
    let mut data = bytes.as_slice();
    if ssh_string(&mut data)? != kind.as_bytes() {
        return None;
    }
    let valid = match kind {
        "ssh-ed25519" => ssh_string(&mut data)?.len() == 32,
        "ssh-rsa" => {
            let exponent = ssh_string(&mut data)?;
            let modulus = ssh_string(&mut data)?;
            if *exponent.first()? >= 128 {
                return None;
            }
            let exponent = exponent.iter().try_fold(0u32, |value, &byte| {
                value.checked_mul(256)?.checked_add(u32::from(byte))
            })?;
            (3..=0xff_ffff).contains(&exponent)
                && exponent & 1 == 1
                && !modulus.is_empty()
                && modulus[0] < 128
                && modulus.iter().any(|&byte| byte != 0)
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let curve = kind.strip_prefix("ecdsa-sha2-")?;
            let size = match curve {
                "nistp256" => 32,
                "nistp384" => 48,
                _ => 66,
            };
            let wire_curve = ssh_string(&mut data)?;
            let point = ssh_string(&mut data)?;
            wire_curve == curve.as_bytes()
                && point.first() == Some(&4)
                && point.len() == 1 + 2 * size
        }
        _ => false,
    };
    (valid && data.is_empty()).then(|| format!("{kind} {encoded}"))
}
