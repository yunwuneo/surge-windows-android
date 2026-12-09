use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use surge_conf::parse_surge_conf_raw;

const UUID: &str = "61bb9eaa-c04c-455f-b829-fd47552b8f53";
// Test-only OpenSSH ed25519 fixture generated with ssh-keygen and the passphrase below.
const ENCRYPTED_SSH_FIXTURE: &str = concat!(
    "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDf8Qdirc0G",
    "Ky/1rNne/SzsAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC2rV9l8fX8SrJyiJ+w2",
    "xYVT6NcgWSF7xbtYOg7N99V8AAAAkE4pl99bEFjUxUxOuuMFQln1HT+f2EvxKcDeWlsZ2Ulo",
    "FOz2ZidSGW/x+lRqmgZaApcK60Q9CMuM0MYPcaOrvZxU37NFgI926XwBphgcr5NR3ziVuAcg",
    "BgJRhfTxyMtAXYZRT/0bkPnWJLcO+NcsnqFhPvcPNnEqCWVJ1vGpX+TKPQG/Gry0C+XDQ6TB",
    "fzyMpQ==",
);
const SSH_FIXTURE_PASSPHRASE: &str = "fixture-passphrase";

fn compile(profile: &str, target: CompileTarget) -> CompiledSingBoxPlan {
    compile_to_singbox(
        &parse_surge_conf_raw(profile),
        &CompileOptions {
            target,
            ..Default::default()
        },
    )
}

fn outbound<'a>(plan: &'a CompiledSingBoxPlan, tag: &str) -> Option<&'a Value> {
    plan.config_json["outbounds"]
        .as_array()?
        .iter()
        .find(|node| node["tag"] == tag)
}

fn endpoint<'a>(plan: &'a CompiledSingBoxPlan, tag: &str) -> Option<&'a Value> {
    plan.config_json["endpoints"]
        .as_array()?
        .iter()
        .find(|node| node["tag"] == tag)
}

fn ssh_string(data: &mut Vec<u8>, value: &[u8]) {
    data.extend((value.len() as u32).to_be_bytes());
    data.extend(value);
}

// RFC 8032's public test vector, serialized into an OpenSSH key fixture.
fn ssh_fixture() -> (String, String) {
    let seed = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let public = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let mut public_blob = Vec::new();
    ssh_string(&mut public_blob, b"ssh-ed25519");
    ssh_string(&mut public_blob, &public);
    let mut private = vec![0; 8]; // Matching OpenSSH check integers.
    private.extend(&public_blob);
    ssh_string(&mut private, &[seed, public].concat());
    ssh_string(&mut private, b"fixture");
    let padding = (8 - private.len() % 8) as u8;
    private.extend(1..=padding);
    let mut envelope = b"openssh-key-v1\0".to_vec();
    ssh_string(&mut envelope, b"none");
    ssh_string(&mut envelope, b"none");
    ssh_string(&mut envelope, b"");
    envelope.extend(1u32.to_be_bytes());
    ssh_string(&mut envelope, &public_blob);
    ssh_string(&mut envelope, &private);
    (
        STANDARD.encode(envelope),
        format!("ssh-ed25519 {}", STANDARD.encode(public_blob)),
    )
}

fn wireguard_section() -> String {
    let private = STANDARD.encode([1; 32]);
    let public = STANDARD.encode([2; 32]);
    let psk = STANDARD.encode([3; 32]);
    format!(
        r#"[WireGuard Travel]
private-key = {private}
self-ip = 10.0.0.9/24
self-ip-v6 = 2001:db8::9
mtu = 1420
prefer-ipv6 = true
dns-server = 192.0.2.53
peer = (public-key={public}, endpoint=alias.example:51820, allowed-ips=0.0.0.0/0, ::/0, preshared-key={psk}, keepalive=25, client-id=1,2,3)
"#
    )
}

fn extended_protocol_profile() -> String {
    let (private_key, host_key) = ssh_fixture();
    format!(
        r#"{}
[General]
ipv6 = true
[Host]
alias.example = canonical.example
static.example = 192.0.2.8
*.wild.example = 192.0.2.20
wild.example = canonical.example
exact.wild.example = canonical.example
[Proxy]
Wg = wireguard, section-name=TRAVEL, underlying-proxy=Hop
Hop = ss, 192.0.2.9, 443, encrypt-method=aes-256-gcm, password=fixture
Wrapped = ss, alias.example, 443, encrypt-method=aes-256-gcm, password=fixture, shadow-tls-password=outer-fixture, shadow-tls-sni=cover.example, underlying-proxy=Wg, udp-relay=true
WrappedTrojan = trojan, static.example, 443, password=fixture, shadow-tls-sni=cover.example, skip-cert-verify=true
WrappedVmess = vmess, alias.example, 443, username={UUID}, ws=true, shadow-tls-version=3, shadow-tls-password=outer-fixture
WrappedVless = vless, alias.example, 443, username={UUID}, shadow-tls-version=1
Standalone = shadow-tls, alias.example, 443, sni=standalone.example, password=outer-fixture, version=3, client-fingerprint=chrome, udp-relay=false
SSH = ssh, static.example, 22, username=fixture, private-key=TRAVEL-KEY, server-fingerprint="{host_key}; {host_key}", client-version=SSH-2.0-fixture, udp-relay=false
SSHPassword = ssh, alias.example, 22, username=fixture, password=fixture
SSHEncrypted = ssh, static.example, 22, username=fixture, private-key=encrypted-key, private-key-passphrase={SSH_FIXTURE_PASSPHRASE}
[Proxy Group]
Travel = select, Wg, Wrapped
[Keystore]
travel-key = type=openssh-private-key, base64={private_key}
encrypted-key = type=openssh-private-key, base64={ENCRYPTED_SSH_FIXTURE}
{}
[Rule]
DOMAIN,wg.example,Wg
FINAL,Travel
"#,
        protocol_profile(),
        wireguard_section()
    )
}

#[test]
fn host_aliases_rewrite_endpoints_and_keep_original_sni() {
    let raw = r#"
[Host]
Alias.Example = Middle.Example
middle.example = Target.Example
static-alias.example = static.example
*.example.net = wildcard-target.example
*.specific.example.net = 192.0.2.9
exact.specific.example.net = exact-target.example
static.example = 2001:db8::9, 192.0.2.5 192.0.2.6
ipv6-only.example = 2001:db8::1
loop-A.example = loop-B.example
loop-b.example = LOOP-a.example.
custom.example = server:syslib
depth0.example = depth1.example
depth1.example = depth2.example
depth2.example = depth3.example
depth3.example = depth4.example
depth4.example = depth5.example
depth5.example = depth6.example
depth6.example = depth7.example
depth7.example = depth8.example
depth8.example = depth9.example
depth9.example = 192.0.2.10
invalid.example = 192.168.1.999
specific.example.net = apex-target.example
[Proxy]
Alias = https, ALIAS.example, 443
Static = trojan, static-alias.example, 443, password=fixture
Wildcard = anytls, sub.example.net, 443, password=fixture
Specific = hy2, sub.specific.example.net, 443, password=fixture
Exact = https, exact.specific.example.net, 443, sni=explicit.example
IPv6 = https, ipv6-only.example, 443
Loop = https, loop-a.example, 443
Custom = https, custom.example, 443
AtLimit = socks5, depth1.example, 1080
OverLimit = socks5, depth0.example, 1080
Invalid = socks5, invalid.example, 1080
"#;
    for ipv6 in [false, true] {
        let profile = format!("[General]\nipv6={ipv6}\n{raw}");
        let plan = compile(&profile, CompileTarget::Desktop);
        let node = |tag| outbound(&plan, tag).unwrap();
        assert_eq!(node("Alias")["server"], "Target.Example");
        assert_eq!(node("Alias")["tls"]["server_name"], "ALIAS.example");
        assert_eq!(node("Wildcard")["server"], "wildcard-target.example");
        assert_eq!(node("Specific")["server"], "192.0.2.9");
        assert_eq!(
            node("Specific")["tls"]["server_name"],
            "sub.specific.example.net"
        );
        assert_eq!(node("Exact")["server"], "exact-target.example");
        assert_eq!(node("Exact")["tls"]["server_name"], "explicit.example");
        assert_eq!(node("Loop")["server"], "loop-a.example");
        assert_eq!(node("Custom")["server"], "custom.example");
        assert_eq!(node("AtLimit")["server"], "192.0.2.10");
        assert_eq!(node("OverLimit")["server"], "depth0.example");
        assert_eq!(node("Invalid")["server"], "invalid.example");
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("[Host] 需要有效")));
        assert_eq!(node("Static")["tls"]["server_name"], "static-alias.example");
        assert!(node("Static").get("domain_resolver").is_none());
        let expected_resolver = if ipv6 {
            assert_eq!(node("IPv6")["server"], "2001:db8::1");
            assert_eq!(node("Static")["server"], "2001:db8::9");
            assert!(node("IPv6").get("domain_resolver").is_none());
            json!("dns-local")
        } else {
            assert_eq!(node("IPv6")["server"], "ipv6-only.example");
            assert_eq!(node("Static")["server"], "192.0.2.5");
            assert!(plan
                .warnings
                .iter()
                .any(|warning| warning.contains("仅包含 IPv6")));
            json!({ "server": "dns-local", "strategy": "ipv4_only" })
        };
        for tag in ["Alias", "Wildcard", "Exact", "Loop", "Custom"] {
            assert_eq!(node(tag)["domain_resolver"], expected_resolver);
        }
        assert!(plan.warnings.iter().any(|warning| warning.contains("循环")));
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("超过 8 层")));
        assert_eq!(
            plan.config_json["dns"]["servers"][2]["predefined"]["static.example"],
            json!(["2001:db8::9", "192.0.2.5", "192.0.2.6"])
        );
        assert_dns_alias_overrides_wildcard(&plan, "specific.example.net");
    }
}

fn assert_dns_alias_overrides_wildcard(plan: &CompiledSingBoxPlan, suffix: &str) {
    let dns = &plan.config_json["dns"];
    assert!(dns["servers"][2]["predefined"].get(suffix).is_none());
    let suffix_match = json!([format!(".{suffix}")]);
    let rule = dns["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| {
            rule["action"] == "predefined" && rule["rules"][0]["domain_suffix"] == suffix_match
        })
        .unwrap();
    assert_eq!(rule["type"], "logical");
    assert_eq!(rule["mode"], "and");
    assert_eq!(
        rule["rules"][1],
        json!({ "domain": [format!("exact.{suffix}")], "invert": true })
    );
}

#[test]
fn plaintext_transports_keep_the_host_when_the_dial_address_is_replaced() {
    let raw = format!(
        r#"
[Host]
origin.example = 192.0.2.5
[Proxy]
Vm = vmess, origin.example, 443, username={UUID}, ws=true, ws-headers="X-Fixture:value"
Vl = vless, origin.example, 443, username={UUID}, ws=true, ws-http-upgrade=true
Wrapped = vless, wrapped.example, 443, username={UUID}, ws=true, shadow-tls-version=1
Upgrade = vmess, wrapped.example, 443, username={UUID}, ws=true, ws-http-upgrade=true, shadow-tls-version=1
Explicit = vmess, origin.example, 443, username={UUID}, ws=true, ws-headers="hOsT:explicit.example"
ExplicitUpgrade = vless, origin.example, 443, username={UUID}, ws=true, ws-http-upgrade=true, ws-headers="HOST:explicit.example"
Secure = vless, origin.example, 443, username={UUID}, ws=true, tls=true
Unchanged = vmess, normal.example, 443, username={UUID}, ws=true
"#
    );
    let plan = compile(&raw, CompileTarget::Desktop);
    let node = |tag| outbound(&plan, tag).unwrap();
    assert_eq!(node("Vm")["server"], "192.0.2.5");
    assert_eq!(
        node("Vm")["transport"]["headers"],
        json!({"Host": "origin.example", "X-Fixture": "value"})
    );
    assert_eq!(node("Vl")["transport"]["host"], "origin.example");
    assert!(node("Wrapped").get("server").is_none());
    assert_eq!(
        node("Wrapped")["transport"]["headers"]["Host"],
        "wrapped.example"
    );
    assert_eq!(node("Upgrade")["transport"]["host"], "wrapped.example");
    assert_eq!(
        node("Explicit")["transport"]["headers"],
        json!({"hOsT": "explicit.example"})
    );
    assert_eq!(
        node("ExplicitUpgrade")["transport"]["host"],
        "explicit.example"
    );
    for tag in ["Secure", "Unchanged"] {
        assert!(node(tag)["transport"].get("headers").is_none());
    }
}

fn protocol_profile() -> String {
    format!(
        r#"
[Proxy]
HyNative = hy2, node.example, password=fixture, port-hopping="443; 20000-50000, 65535", port-hopping-interval=2s, upload-bandwidth=500 Kbps, download-bandwidth=1 Gbps, salamander-password=fixture-native, server-cert-fingerprint-sha256={}, client-fingerprint=chrome-130, udp-relay=false, sni=hy.example, alpn=h3
HyGeneric = hysteria2, node.example, 443, password=fixture, obfs=salamander, obfs-password=fixture-generic, download-bandwidth=5000 Kbps, port-hopping-interval=30
Tuic = tuic-v5, node.example, 443, uuid={UUID}, token=fixture, congestion-controller=new-reno, udp-relay-mode=quic, reduce-rtt=1, heartbeat=500ms, client-fingerprint=edge-130, alpn=h3, udp-relay=false
Any = anytls, node.example, 443, password=fixture, idle-session-check-interval=30, idle-session-timeout=1m, min-idle-session=0, client-fingerprint=firefox-128, udp-relay=false
VMess = vmess, node.example, 443, username={UUID}, grpc=true, grpc-mode=multi, grpc-service-name=VmessService, udp-relay=false
Trojan = trojan, node.example, 443, password=fixture, ws=true, ws-http-upgrade=true, ws-headers="Host:front.example|X-Legacy=valid", client-fingerprint=chromium-155, udp-relay=false
TrojanGrpc = trojan, node.example, 443, password=fixture, grpc=true, grpc-service-name=TrojanService, alpn=h2
HTTPS = https, node.example, 443, client-fingerprint=safari-18, alpn=http/1.1, skip-cert-verify=true
Socks = socks5, node.example, 1080, fixture-user, fixture-password, udp-relay=false
Shadowsocks = ss, node.example, 443, encrypt-method=aes-256-gcm, password=fixture, obfs=tls
[Rule]
FINAL,DIRECT
"#,
        ["AA"; 32].join(":")
    )
}

#[test]
fn upgraded_protocols_emit_dual_kernel_fields() {
    let profile = protocol_profile();
    for target in [CompileTarget::Desktop, CompileTarget::android_libbox()] {
        let plan = compile(&profile, target);
        let node = |tag| outbound(&plan, tag).unwrap();
        let hy = node("HyNative");
        assert_eq!(
            hy["server_ports"],
            json!(["443:443", "20000:50000", "65535:65535"])
        );
        assert!(hy.get("server_port").is_none());
        assert!(hy.get("hop_interval_max").is_none());
        assert_eq!(hy["hop_interval"], "2s");
        assert_eq!(hy["up_mbps"], 1);
        assert_eq!(hy["down_mbps"], 1000);
        assert_eq!(
            hy["obfs"],
            json!({"type": "salamander", "password": "fixture-native"})
        );
        assert_eq!(hy["tls"]["insecure"], true);
        assert_eq!(hy["tls"]["server_name"], "hy.example");
        assert_eq!(hy["tls"]["alpn"], json!(["h3"]));
        assert!(hy["tls"].get("certificate_sha256").is_none());
        assert!(hy["tls"].get("utls").is_none());
        assert_eq!(hy["network"], "tcp");
        let generic = node("HyGeneric");
        assert_eq!(generic["server_port"], 443);
        assert_eq!(generic["down_mbps"], 5);
        assert_eq!(generic["obfs"]["password"], "fixture-generic");
        assert!(generic.get("up_mbps").is_none());
        assert!(generic.get("hop_interval").is_none());

        let tuic = node("Tuic");
        assert_eq!(tuic["password"], "fixture");
        assert_eq!(tuic["congestion_control"], "new_reno");
        assert_eq!(tuic["udp_relay_mode"], "quic");
        assert_eq!(tuic["zero_rtt_handshake"], true);
        assert_eq!(tuic["heartbeat"], "500ms");
        assert_eq!(tuic["network"], "tcp");
        assert!(tuic["tls"].get("utls").is_none());
        let any = node("Any");
        assert_eq!(any["idle_session_check_interval"], "30s");
        assert_eq!(any["idle_session_timeout"], "1m");
        assert_eq!(any["min_idle_session"], 0);
        assert_eq!(any["tls"]["utls"]["fingerprint"], "firefox");
        assert!(any.get("network").is_none());
        assert_eq!(
            node("VMess")["transport"],
            json!({"type": "grpc", "service_name": "VmessService"})
        );
        assert_eq!(node("VMess")["network"], "tcp");
        assert!(node("VMess").get("tls").is_none());
        assert_eq!(
            node("Trojan")["transport"],
            json!({
                "type": "httpupgrade", "path": "/", "host": "front.example", "headers": {"X-Legacy": "valid"}
            })
        );
        assert_eq!(node("Trojan")["network"], "tcp");
        assert_eq!(
            node("TrojanGrpc")["transport"]["service_name"],
            "TrojanService"
        );
        assert_eq!(node("HTTPS")["tls"]["utls"]["fingerprint"], "safari");
        assert_eq!(node("HTTPS")["tls"]["insecure"], true);
        assert_eq!(node("Socks")["version"], "5");
        assert_eq!(node("Socks")["network"], "tcp");
        assert_eq!(node("Shadowsocks")["plugin"], "obfs-local");
        let warnings = plan.warnings.join("\n");
        for expected in [
            "小于 5 秒",
            "向上取整",
            "insecure=true",
            "忽略 port-hopping-interval",
            "QUIC",
            "gun",
            "已忽略 udp-relay=false",
            "使用 chrome",
            "使用 safari",
        ] {
            assert!(warnings.contains(expected), "{expected}: {warnings}");
        }
        assert!(!warnings.contains("AA:AA"));
        assert!(!warnings.contains("fixture"));
        assert!(!warnings.contains(UUID));
        assert!(!warnings.contains("chrome-130"));
    }
}

#[test]
fn hysteria2_accepts_compact_pins_and_canonicalizes_bandwidth_and_duration() {
    let fingerprint = "abcdef01".repeat(8);
    let plan = compile(
        &format!(
            "[Proxy]\nNode = hy2, node.example, 443, password=fixture, port-hopping=8443, port-hopping-interval=1m30s, download-bandwidth=100 Mbps, upload-bandwidth=100Mbps, server-cert-fingerprint-sha256={fingerprint}"
        ),
        CompileTarget::Desktop,
    );
    let node = outbound(&plan, "Node").unwrap();
    assert_eq!(node["server_ports"], json!(["8443:8443"]));
    assert!(node.get("server_port").is_none());
    assert_eq!(node["hop_interval"], "1m30s");
    assert_eq!(node["down_mbps"], 100);
    assert_eq!(node["up_mbps"], 100);
    assert_eq!(node["tls"]["insecure"], true);
    assert!(plan
        .warnings
        .iter()
        .all(|warning| !warning.contains(&fingerprint)));
}

#[test]
fn invalid_protocol_values_fail_closed_without_leaking_values_or_partial_warnings() {
    for (body, error) in [
        ("hy2, node.example, 443", "password"),
        ("hy2, node.example, 443, password=fixture, port-hopping=5-", "port-hopping"),
        ("hy2, node.example, 0, password=fixture, port-hopping=88-66", "port-hopping"),
        ("hy2, node.example, 443, password=fixture, port-hopping=443;", "port-hopping"),
        ("hy2, node.example, 443, password=fixture, port-hopping=0", "port-hopping"),
        ("hy2, node.example, 443, password=fixture, port-hopping=443, port-hopping-interval=0", "port-hopping-interval"),
        ("hy2, node.example, 443, password=fixture, download-bandwidth=1001 Gbps", "download-bandwidth"),
        ("hy2, node.example, 443, password=fixture, download-bandwidth=1000000.0000000000000001 Mbps", "download-bandwidth"),
        ("hy2, node.example, 443, password=fixture, download-bandwidth=0 Mbps", "download-bandwidth"),
        ("hy2, node.example, 443, password=fixture, download-bandwidth=-5 Mbps", "download-bandwidth"),
        ("hy2, node.example, 443, password=fixture, salamander-password=private-native, obfs=salamander, obfs-password=private-generic", "冲突"),
        ("hy2, node.example, 443, password=fixture, salamander-password=private-native, obfs=none", "冲突"),
        ("hy2, node.example, 443, password=fixture, obfs-password=private-generic", "obfs-password"),
        ("hy2, node.example, 443, password=fixture, obfs=gecko, obfs-password=private-generic", "obfs"),
        ("hy2, node.example, 443, password=fixture, obfs=salamander", "混淆密码"),
        ("hy2, node.example, 443, password=fixture, upload-bandwidth=500 Kbps, server-cert-fingerprint-sha256=private-fingerprint", "server-cert-fingerprint-sha256"),
        ("hy2, node.example, 443, password=fixture, client-fingerprint=private-fingerprint", "client-fingerprint"),
        ("hy2, node.example, 443, password=fixture, skip-cert-verify=private-bool", "skip-cert-verify"),
        ("hy2, node.example, 443, password=fixture, server-cert-verify-name=private-name", "server-cert-verify-name"),
        ("hy2, node.example, 443, password=fixture, client-cert=private-cert", "client-cert"),
        ("hy2, node.example, 443, password=fixture, ech-config=private-config", "ech-config"),
        ("tuic, node.example, 443, token=private-token", "TUIC v4"),
        ("tuic, node.example, 443, uuid=00000000-0000-0000-0000-000000000000", "uuid"),
        ("anytls, node.example, 443, password=fixture, min-idle-session=-1", "min-idle-session"),
        ("anytls, node.example, 443, password=fixture, min-idle-session=+1", "min-idle-session"),
        ("anytls, node.example, 443, password=fixture, min-idle-session=65536", "min-idle-session"),
        ("anytls, node.example, 443, password=fixture, idle-session-timeout=1d", "idle-session-timeout"),
        ("anytls, node.example, 443, password=fixture, idle-session-check-interval=1.2.3s", "idle-session-check-interval"),
        ("trojan, node.example, 443, password=\" \"", "password"),
        ("vmess, node.example, 443, username=private-uuid", "uuid"),
        ("ss, node.example, 443, password=fixture", "encrypt-method"),
        ("ss, node.example, 443, encrypt-method=aes-256-gcm", "password"),
        ("ss, node.example, 443, encrypt-method=aes-256-gcm, password=fixture, obfs=private-obfs", "obfs"),
        ("http, node.example, 443, tls=true, client-cert=private-cert", "client-cert"),
        ("http, node.example, 443, client-cert=private-cert", "client-cert"),
        ("http, node.example, 443, encryption=private-encryption", "encryption"),
        ("socks5-tls, node.example, 1080", "SOCKS5 出站不支持 TLS"),
        ("socks5, node.example, 1080, tls=true", "SOCKS5 出站不支持 TLS"),
    ] {
        let plan = compile(&format!("[Proxy]\nNode = {body}"), CompileTarget::Desktop);
        assert!(outbound(&plan, "Node").is_none(), "{error}");
        assert_eq!(plan.warnings.len(), 1, "{error}: {:?}", plan.warnings);
        assert!(plan.warnings[0].contains(error), "{:?}", plan.warnings);
        assert!(!plan.warnings[0].contains("private-"));
        assert!(!plan.warnings[0].contains("fixture"));
    }
    for (count, accepted) in [(128, true), (129, false)] {
        let ports = vec!["443"; count].join(";");
        let plan = compile(
            &format!(
                "[Proxy]\nNode = hy2, node.example, 0, password=fixture, port-hopping={ports}"
            ),
            CompileTarget::Desktop,
        );
        assert_eq!(outbound(&plan, "Node").is_some(), accepted);
    }
}

#[test]
fn wireguard_and_shadowtls_share_policy_and_detour_resolution() {
    let plan = compile(&extended_protocol_profile(), CompileTarget::Desktop);
    let wg = endpoint(&plan, "Wg").unwrap();
    assert!(outbound(&plan, "Wg").is_none());
    assert_eq!(wg["type"], "wireguard");
    assert_eq!(wg["address"], json!(["10.0.0.9/24", "2001:db8::9/128"]));
    assert_eq!(wg["mtu"], 1420);
    assert_eq!(wg["detour"], "Hop");
    assert_eq!(
        wg["domain_resolver"],
        json!({"server":"dns-local","strategy":"prefer_ipv6"})
    );
    assert!(wg.get("system").is_none() && wg.get("dns").is_none());
    let peer = &wg["peers"][0];
    assert_eq!(peer["address"], "canonical.example");
    assert_eq!(peer["port"], 51820);
    assert_eq!(peer["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
    assert_eq!(peer["persistent_keepalive_interval"], 25);
    assert_eq!(peer["reserved"], json!([1, 2, 3]));
    assert_eq!(peer["pre_shared_key"], STANDARD.encode([3; 32]));
    assert!(outbound(&plan, "GLOBAL").unwrap()["outbounds"]
        .as_array()
        .unwrap()
        .contains(&json!("Wg")));
    assert_eq!(
        outbound(&plan, "Travel").unwrap()["outbounds"],
        json!(["Wg", "Wrapped"])
    );
    assert!(plan.config_json["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["outbound"] == "Wg"));
    assert!(plan.active_outbound_tags.contains(&"Wg".to_owned()));

    for (tag, version) in [
        ("Wrapped", 2),
        ("WrappedTrojan", 1),
        ("WrappedVmess", 3),
        ("WrappedVless", 1),
    ] {
        let inner = outbound(&plan, tag).unwrap();
        let hidden = inner["detour"].as_str().unwrap();
        let outer = outbound(&plan, hidden).unwrap();
        for field in ["server", "server_port", "domain_resolver"] {
            assert!(inner.get(field).is_none());
        }
        assert_eq!(outer["type"], "shadowtls");
        assert_eq!(outer["version"], version);
        assert_eq!(outer.get("password").is_some(), version != 1);
        assert_eq!(outer["tls"]["insecure"], false);
        assert!(!outbound(&plan, "GLOBAL").unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .contains(&json!(hidden)));
        assert!(!plan.active_outbound_tags.iter().any(|tag| tag == hidden));
    }
    assert_eq!(outbound(&plan, "Wrapped").unwrap()["network"], "tcp");
    let outer = outbound(&plan, "__shadowtls::Wrapped").unwrap();
    assert_eq!(outer["server"], "canonical.example");
    assert_eq!(outer["domain_resolver"], "dns-local");
    assert_eq!(outer["tls"]["server_name"], "cover.example");
    assert_eq!(outer["detour"], "Wg");
    let outer = outbound(&plan, "__shadowtls::WrappedTrojan").unwrap();
    assert_eq!(outer["server"], "192.0.2.8");
    assert!(outer.get("domain_resolver").is_none());
    assert_eq!(
        outbound(&plan, "WrappedTrojan").unwrap()["tls"]["insecure"],
        true
    );
    let standalone = outbound(&plan, "Standalone").unwrap();
    assert_eq!(standalone["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(standalone["tls"]["enabled"], true);
    assert!(standalone.get("network").is_none());
}

#[test]
fn detour_cycle_through_endpoint_and_companion_is_removed() {
    let raw = format!(
        r#"[Proxy]
Wg = wireguard, section-name=Travel, underlying-proxy=Layered
Layered = ss, alias.example, 443, encrypt-method=aes-256-gcm, password=fixture, shadow-tls-sni=cover.example, underlying-proxy=Cyclic
__shadowtls::Layered = https, 192.0.2.10, 443
InternalReference = https, 192.0.2.11, 443, underlying-proxy=__shadowtls::Layered:3
[Proxy Group]
Cyclic = select, Wg
__shadowtls::Layered:2 = select, Wg
{}"#,
        wireguard_section()
    );
    let plan = compile(&raw, CompileTarget::Desktop);
    assert_eq!(endpoint(&plan, "Wg").unwrap()["detour"], "Layered");
    assert_eq!(
        outbound(&plan, "Layered").unwrap()["detour"],
        "__shadowtls::Layered:3"
    );
    assert!(outbound(&plan, "__shadowtls::Layered:3")
        .unwrap()
        .get("detour")
        .is_none());
    assert!(outbound(&plan, "InternalReference")
        .unwrap()
        .get("detour")
        .is_none());
    assert_eq!(
        plan.warnings
            .iter()
            .filter(|warning| warning.contains("underlying-proxy"))
            .count(),
        2
    );
}

#[test]
fn wireguard_validates_keys_interfaces_and_peers() {
    let profile = |section: &str| {
        compile(&format!("[Host]\nalias.example = 192.0.2.5\n[Proxy]\nWg = wireguard, section-name=Travel\n{section}"),
            CompileTarget::Desktop)
    };
    let section = wireguard_section();
    for id in ["1/2/3", "1,2,3", "AQID"] {
        let plan = profile(&section.replace("client-id=1,2,3", &format!("client-id={id}")));
        let wg = endpoint(&plan, "Wg").unwrap();
        assert_eq!(wg["address"], json!(["10.0.0.9/24"]));
        assert_eq!(wg["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(wg["peers"][0]["address"], "192.0.2.5");
        assert!(wg.get("domain_resolver").is_none());
        assert!(plan.warnings.iter().any(|w| w.contains("prefer-ipv6")));
    }
    for (from, to, field) in [
        (
            STANDARD.encode([1; 32]),
            STANDARD.encode([0; 32]),
            "private-key",
        ),
        (
            STANDARD.encode([2; 32]),
            "sensitive-public-key".into(),
            "public-key",
        ),
        (
            STANDARD.encode([3; 32]),
            "sensitive-psk".into(),
            "preshared-key",
        ),
        ("self-ip = 10.0.0.9/24\n".into(), "".into(), "本地 IP"),
        (
            "endpoint=alias.example:51820".into(),
            "endpoint=[::1]:0".into(),
            "endpoint",
        ),
        (
            "allowed-ips=0.0.0.0/0, ::/0, ".into(),
            "".into(),
            "allowed-ips",
        ),
        (
            "client-id=1,2,3".into(),
            "client-id=1,2,256".into(),
            "client-id",
        ),
        ("keepalive=25".into(), "keepalive=0".into(), "keepalive"),
        ("mtu = 1420".into(), "mtu = 200".into(), "mtu"),
        (
            "mtu = 1420".into(),
            "mtu = sensitive-mtu".into(),
            "格式错误",
        ),
    ] {
        let plan = profile(&section.replace(&from, &to));
        assert!(plan.config_json.get("endpoints").is_none(), "{field}");
        assert_eq!(plan.warnings.len(), 1, "{field}");
        assert!(
            plan.warnings[0].contains(field),
            "{field}: {:?}",
            plan.warnings
        );
        assert!(!plan.warnings[0].contains("sensitive-"));
    }
    let plan = profile(
        &section
            .replace("endpoint=alias.example:51820", "endpoint=[2001:db8::1]:123")
            .replace(
                "allowed-ips=0.0.0.0/0, ::/0",
                "allowed-ips=192.0.2.3, 2001:db8::4",
            ),
    );
    let peer = &endpoint(&plan, "Wg").unwrap()["peers"][0];
    assert_eq!(peer["address"], "2001:db8::1");
    assert_eq!(
        peer["allowed_ips"],
        json!(["192.0.2.3/32", "2001:db8::4/128"])
    );
}

#[test]
fn shadowtls_rejects_invalid_combinations_and_stays_out_of_dns_selection() {
    for raw in [
        "ssh, example.test, 22, username=user, password=fixture, shadow-tls-sni=cover.example",
        "wireguard, section-name=fixture, shadow-tls-password=fixture",
        "hy2, example.test, 443, password=fixture, shadow-tls-version=1",
        "ss, example.test, 443, password=fixture, encrypt-method=aes-256-gcm, obfs=tls, shadow-tls-password=fixture",
        "ss, example.test, 443, password=fixture, encrypt-method=aes-256-gcm, shadow-tls-version=3",
        "trojan, example.test, 443, password=fixture, grpc-mode=multi, shadow-tls-version=invalid-fixture",
        "shadowtls, example.test, 443, version=3",
        "shadowtls, example.test, 443, tls=false",
        "shadowtls, example.test, 443, server-cert-fingerprint-sha256=invalid-fixture",
    ] {
        let plan = compile(&format!("[Proxy]\nNode = {raw}"), CompileTarget::Desktop);
        assert!(outbound(&plan, "Node").is_none());
        assert!(outbound(&plan, "__shadowtls::Node").is_none());
        assert_eq!(plan.warnings.len(), 1);
        assert!(!plan.warnings[0].contains("fixture"));
    }
    let raw = r#"[Proxy]
Bare = shadowtls, example.test, 443
Full = https, example.test, 443
[Proxy Group]
Mixed = select, Invalid, Bare, Full
Automatic = url-test, Bare, Full
Switchable = select, Full, Bare
[Rule]
FINAL,Mixed"#;
    let plan = compile(raw, CompileTarget::Desktop);
    let bare = outbound(&plan, "Bare").unwrap();
    assert_eq!(bare["version"], 1);
    assert!(bare.get("password").is_none());
    assert_eq!(outbound(&plan, "Mixed").unwrap()["default"], "Bare");
    assert_eq!(plan.config_json["dns"]["servers"][1]["detour"], "Full");
}

#[test]
fn inline_shadowsocks_shadowtls_rejects_unsupported_security_options() {
    let wrapped =
        "ss, example.test, 443, encrypt-method=aes-256-gcm, password=fixture, shadow-tls-version=1";
    for key in [
        "server-cert-fingerprint-sha256",
        "client-cert",
        "ech-config",
    ] {
        let plan = compile(
            &format!("[Proxy]\nNode = {wrapped}, {key}=sensitive-value"),
            CompileTarget::Desktop,
        );
        assert!(outbound(&plan, "Node").is_none());
        assert!(outbound(&plan, "__shadowtls::Node").is_none());
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].contains(key));
        assert!(!plan.warnings[0].contains("sensitive-value"));
    }
    let raw = format!(
        "[Proxy]\nNode = {wrapped}, skip-cert-verify=true, client-fingerprint=chrome, shadow-tls-password=outer-fixture\nStandalone = shadowtls, example.test, 443, version=1, password=fixture"
    );
    let plan = compile(&raw, CompileTarget::Desktop);
    assert!(outbound(&plan, "Node").is_some());
    assert_eq!(
        outbound(&plan, "__shadowtls::Node").unwrap()["tls"]["insecure"],
        false
    );
    assert!(outbound(&plan, "Standalone")
        .unwrap()
        .get("password")
        .is_none());
    for key in [
        "skip-cert-verify",
        "client-fingerprint",
        "shadow-tls-password",
        "Standalone",
    ] {
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains(key) && warning.contains("忽略")));
    }
}

#[test]
fn ssh_keys_are_checked_and_local_keystores_are_not_available_to_subscriptions() {
    let (private, public) = ssh_fixture();
    let profile = |params: &str, key: &str| {
        format!("[Proxy]\nSsh = ssh, ssh.example, 22, username=fixture, {params}\n[Keystore]\nKey = type=openssh-private-key, base64={key}\n{}", wireguard_section())
    };
    let params = format!("private-key=key, server-fingerprint={public}, {public}, client-version=SSH-2.0-fixture, udp-relay=false");
    let plan = compile(&profile(&params, &private), CompileTarget::Desktop);
    let ssh = outbound(&plan, "Ssh").unwrap();
    assert_eq!(ssh["type"], "ssh");
    assert_eq!(ssh["user"], "fixture");
    assert_eq!(ssh["client_version"], "SSH-2.0-fixture");
    assert_eq!(ssh["host_key"], json!([public, public]));
    assert!(ssh.get("network").is_none() && ssh.get("private_key_path").is_none());
    let pem = ssh["private_key"].as_str().unwrap();
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(pem.ends_with("\n-----END OPENSSH PRIVATE KEY-----"));
    assert!(pem
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----"))
        .all(|line| line.len() <= 70));
    let pem_wrapped = STANDARD.encode(format!("\r\n\r\n{}\r\n", pem.replace('\n', "\r\n")));
    let plan = compile(&profile(&params, &pem_wrapped), CompileTarget::Desktop);
    assert_eq!(outbound(&plan, "Ssh").unwrap()["private_key"], pem);

    for (params, field) in [
        ("private-key=missing", "Keystore"),
        (
            "password=fixture, private-key-path=sensitive-path",
            "Keystore",
        ),
        (
            "password=fixture, server-fingerprint=SHA256:sensitive-hash",
            "server-fingerprint",
        ),
        (
            "password=fixture, server-fingerprint=11:22:33:44",
            "server-fingerprint",
        ),
        (
            "password=fixture, server-fingerprint=ssh-ed25519 dGVzdA==",
            "server-fingerprint",
        ),
        (
            "password=fixture, server-fingerprint=\"\"",
            "server-fingerprint",
        ),
        (
            "password=fixture, client-version=sensitive-version",
            "client-version",
        ),
    ] {
        let plan = compile(&profile(params, &private), CompileTarget::Desktop);
        assert!(outbound(&plan, "Ssh").is_none());
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].contains(field));
        assert!(!plan.warnings[0].contains("sensitive-"));
    }

    let url = "https://profile/";
    let mut conf = parse_surge_conf_raw(&format!(
        "{}\n[Proxy Group]\nRemote = select, DIRECT, policy-path={url}",
        profile(&params, &private)
    ));
    let remote = "[Proxy]\nRemoteKey = ssh, ssh.example, 22, username=fixture, password=fixture, private-key=key\nRemotePassword = ssh, ssh.example, 22, username=fixture, password=fixture\nRemoteWg = wireguard, section-name=Travel";
    let source = crate::remote_cache::sanitize_url_label(url);
    assert_eq!(source, "profile");
    let subscription = surge_conf::parse_proxy_list_text(remote, &source).proxies;
    assert!(subscription.iter().all(|node| !node.allow_local_keys));
    let parsed_locally = parse_surge_conf_raw(remote).proxies;
    assert!(parsed_locally
        .iter()
        .all(|node| node.source == "profile" && node.allow_local_keys));
    for external in [subscription, parsed_locally] {
        let resolved =
            surge_conf::resolve_surge_config(&conf, &BTreeMap::from([(url.to_owned(), external)]));
        let plan = compile_to_singbox(&resolved, &CompileOptions::default());
        assert!(outbound(&plan, "Ssh").is_some());
        assert!(outbound(&plan, "RemotePassword").is_some());
        assert!(outbound(&plan, "RemoteKey").is_none());
        assert!(endpoint(&plan, "RemoteWg").is_none());
        assert_eq!(
            plan.warnings
                .iter()
                .filter(|w| w.contains("远程订阅"))
                .count(),
            2
        );
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("未固定 SSH 主机密钥")));
    }
    conf.apply_sgmodule_raw(remote, &BTreeMap::new());
    let plan = compile_to_singbox(&conf, &CompileOptions::default());
    assert!(outbound(&plan, "RemoteKey").is_some());
    assert!(endpoint(&plan, "RemoteWg").is_some());
}

#[test]
fn encrypted_ssh_keys_require_a_passphrase_and_prefer_node_credentials() {
    let raw = format!(
        "[Proxy]\nSsh = ssh, ssh.example, 22, username=fixture, password=fixture, private-key=Key\n[Keystore]\nKey = type=openssh-private-key, base64={ENCRYPTED_SSH_FIXTURE}"
    );
    let plan = compile(&raw, CompileTarget::Desktop);
    assert!(outbound(&plan, "Ssh").is_none());
    assert_eq!(plan.warnings.len(), 1);
    assert!(plan.warnings[0].contains("passphrase"));
    let from_keystore = format!("{raw}, private-key-passphrase={SSH_FIXTURE_PASSPHRASE}");
    let plan = compile(&from_keystore, CompileTarget::Desktop);
    assert_eq!(
        outbound(&plan, "Ssh").unwrap()["private_key_passphrase"],
        SSH_FIXTURE_PASSPHRASE
    );
    let from_node = from_keystore.replace(
        "private-key=Key",
        "private-key=Key, private-key-passphrase=node-passphrase",
    );
    let plan = compile(&from_node, CompileTarget::Desktop);
    assert_eq!(
        outbound(&plan, "Ssh").unwrap()["private_key_passphrase"],
        "node-passphrase"
    );
    let config = parse_surge_conf_raw(&from_node);
    assert!(!format!("{:?}", config.proxies[0]).contains("node-passphrase"));
    let data_dir = tempfile::tempdir().unwrap();
    let summary = crate::runtime::SurgeRuntime::new(data_dir.path().to_path_buf(), &from_node)
        .unwrap()
        .current_profile_summary();
    assert!(!summary.parsed.proxies[0]
        .params
        .contains_key("private-key-passphrase"));
    let preview: Value = serde_json::from_str(&summary.compiled_singbox_json).unwrap();
    let ssh = preview["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["tag"] == "Ssh")
        .unwrap();
    assert_eq!(ssh["private_key_passphrase"], "<redacted>");
}

#[test]
fn wireguard_rejects_an_ipv4_lookalike_peer_endpoint() {
    let section = wireguard_section().replace("alias.example:51820", "192.168.1.999:51820");
    let plan = compile(
        &format!("[Proxy]\nWg = wireguard, section-name=Travel\n{section}"),
        CompileTarget::Desktop,
    );
    assert!(endpoint(&plan, "Wg").is_none());
    assert!(plan
        .warnings
        .iter()
        .any(|warning| warning.contains("endpoint")));
}

#[test]
fn wildcard_static_host_fallback_resolve_exempts_exact_alias_for_ip_rules() {
    let conf = "\
[Host]
exact.static.example = 192.0.2.10
*.wild.example = 192.0.2.20
exact.wild.example = canonical.example
[Proxy]
Node = trojan, edge.example, 443, password=fixture
[Rule]
IP-CIDR,192.0.2.0/24,Node
FINAL,DIRECT
";
    let plan = compile(conf, CompileTarget::Desktop);
    let resolve_rules: Vec<_> = plan.config_json["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["action"] == "resolve" && rule["server"] == "dns-local")
        .collect();
    assert_eq!(resolve_rules.len(), 1);
    let fallback = resolve_rules[0];
    assert_eq!(fallback["type"], "logical");
    assert_eq!(fallback["mode"], "or");
    assert_eq!(fallback["invert"], true);
    let branches = fallback["rules"].as_array().unwrap();
    assert_eq!(
        branches[0]["domain"],
        json!(["exact.static.example", "wild.example"])
    );
    assert_eq!(branches[1]["type"], "logical");
    assert_eq!(branches[1]["mode"], "and");
    assert_eq!(
        branches[1]["rules"][0]["domain_suffix"],
        json!([".wild.example"])
    );
    assert_eq!(
        branches[1]["rules"][1]["domain"],
        json!(["exact.wild.example"])
    );
    assert_eq!(branches[1]["rules"][1]["invert"], true);
}

#[test]
#[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
fn real_kernel_checks_upgraded_outbounds() {
    let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upgraded.json");
    for target in [CompileTarget::Desktop, CompileTarget::android_libbox()] {
        let plan = compile(&extended_protocol_profile(), target.clone());
        for name in [
            "HyNative",
            "HyGeneric",
            "Tuic",
            "Any",
            "VMess",
            "Trojan",
            "Standalone",
            "Wrapped",
            "WrappedTrojan",
            "WrappedVmess",
            "WrappedVless",
            "SSH",
            "SSHPassword",
            "SSHEncrypted",
        ] {
            assert!(
                outbound(&plan, name).is_some(),
                "{name}: {:?}",
                plan.warnings
            );
        }
        assert!(endpoint(&plan, "Wg").is_some(), "{:?}", plan.warnings);
        assert_eq!(outbound(&plan, "HyNative").unwrap()["hop_interval"], "2s");
        assert_dns_alias_overrides_wildcard(&plan, "wild.example");
        std::fs::write(&path, serde_json::to_vec(&plan.config_json).unwrap()).unwrap();
        let checked = std::process::Command::new(&binary)
            .arg("check")
            .arg("-c")
            .arg(&path)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{target:?}: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
}
