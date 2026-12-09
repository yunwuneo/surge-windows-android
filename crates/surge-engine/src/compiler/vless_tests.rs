use super::*;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use surge_conf::parse_surge_conf_raw;

const UUID: &str = "45a2aa48-b6ff-421d-abbf-fcabbee0ef03";
const PUBLIC_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn fixture(params: &str) -> ProxyNode {
    parse_surge_conf_raw(&format!(
        "[Proxy]\nNode = vless, node.example.test, 443, username={UUID}, {params}"
    ))
    .proxies
    .remove(0)
}

fn compile_node(
    node: &ProxyNode,
    target: &CompileTarget,
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let compiled = compile_proxy_node(
        node,
        &SurgeConfig::default(),
        &HostTable::default(),
        &json!("dns-local"),
        target,
        None,
    )?
    .expect("VLESS outbound");
    warnings.extend(compiled.warnings);
    let CompiledPrimary::Outbound(outbound) = compiled.primary else {
        panic!("VLESS must compile to an outbound");
    };
    Ok(outbound)
}

fn compile(params: &str) -> (Value, Vec<String>) {
    let mut warnings = Vec::new();
    let value = compile_node(&fixture(params), &CompileTarget::Desktop, &mut warnings)
        .unwrap_or_else(|error| panic!("{params}: {error}"));
    (value, warnings)
}

fn rejects(params: &str, key: &str) {
    let mut warnings = Vec::new();
    let err = compile_node(&fixture(params), &CompileTarget::Desktop, &mut warnings).unwrap_err();
    assert!(err.contains(key), "{params}: {err}");
    assert!(err.contains("Node") && err.contains("DIRECT"));
    assert!(warnings.is_empty(), "{params}: {warnings:?}");
}

#[test]
fn vless_transports_and_tls_matrix() {
    let reality_vision =
        format!("reality-public-key={PUBLIC_KEY}, tls=false, flow=xtls-rprx-vision");
    let reality_grpc = format!("reality-public-key={PUBLIC_KEY}, grpc=true");
    for (params, transport, tls, reality, vision) in [
        ("", None, false, false, false),
        ("tls=true, flow=xtls-rprx-vision", None, true, false, true),
        (&reality_vision, None, true, true, true),
        (&reality_grpc, Some("grpc"), true, true, false),
        ("tls=true, ws=true", Some("ws"), true, false, false),
        ("ws=true", Some("ws"), false, false, false),
        (
            "tls=1, ws=TRUE, ws-http-upgrade=1",
            Some("httpupgrade"),
            true,
            false,
            false,
        ),
        (
            "tls=0, ws=true, ws-http-upgrade=true",
            Some("httpupgrade"),
            false,
            false,
            false,
        ),
    ] {
        let (outbound, warnings) = compile(params);
        assert_eq!(outbound["type"], "vless");
        assert_eq!(outbound["uuid"], UUID);
        assert_eq!(outbound["server"], "node.example.test");
        assert_eq!(outbound["server_port"], 443);
        assert_eq!(outbound["domain_resolver"], "dns-local");
        assert_eq!(outbound["packet_encoding"], "xudp");
        assert_eq!(outbound["transport"]["type"].as_str(), transport);
        assert_eq!(outbound.get("tls").is_some(), tls);
        assert_eq!(
            outbound["tls"]["reality"]["enabled"].as_bool(),
            reality.then_some(true)
        );
        assert_eq!(
            outbound["flow"].as_str(),
            vision.then_some("xtls-rprx-vision")
        );
        assert_eq!(
            warnings.iter().any(|warning| warning.contains("tls=false")),
            params == reality_vision
        );
        if tls {
            assert_eq!(outbound["tls"]["server_name"], "node.example.test");
        }
        if reality {
            assert_eq!(
                outbound["tls"]["utls"],
                json!({"enabled": true, "fingerprint": "chrome"})
            );
        }
    }
}

#[test]
fn vless_uuid_validation_and_v5_vectors() {
    for (input, expected) in [
        ("45A2AA48-B6FF-421D-ABBF-FCABBEE0EF03", UUID),
        (UUID, UUID),
        ("example", "feb54431-301b-52bb-a6dd-e1e93e81bb9e"),
        ("a", "35b65f33-a679-5e76-af3c-273ea349ede4"),
        (
            "abcdefghijklmnopqrstuvwxyz1234",
            "b795612b-05f4-5cfd-ad79-b26593d79f42",
        ),
        (
            "甲乙丙丁戊己庚辛壬癸",
            "25ce2ec2-649b-5abb-bd30-c58d8a9e99ce",
        ),
        ("\" a \"", "2ed3b0c5-2c44-5a5a-baa1-99c99567f3c7"),
    ] {
        assert_eq!(
            compile(&format!("username={input}")).0["uuid"],
            expected,
            "{input}"
        );
    }
    for input in [
        "45a2aa48b6ff421dabbffcabbee0ef03",
        "00000000-0000-0000-0000-000000000000",
        "abcdefghijklmnopqrstuvwxyz12345",
        "甲乙丙丁戊己庚辛壬癸甲",
        "",
        "\" \"",
    ] {
        rejects(&format!("username={input}"), "username");
    }
    let mut node = fixture("uuid=private-uuid");
    node.params.remove("username");
    for fallback in ["uuid", "password"] {
        node.params
            .insert(fallback.into(), "private-fallback".into());
        let err = compile_node(&node, &CompileTarget::Desktop, &mut Vec::new()).unwrap_err();
        assert!(err.contains("username") && err.contains(fallback));
        assert!(!err.contains("private"));
        node.params.remove(fallback);
    }
}

#[test]
fn vless_rejects_invalid_transport_combinations_and_booleans() {
    for (parameters, key) in [
        ("tls=ture", "tls"),
        ("skip-cert-verify=maybe", "skip-cert-verify"),
        ("ws=", "ws"),
        ("ws-http-upgrade=on", "ws-http-upgrade"),
        ("grpc=off", "grpc"),
        ("xhttp=yes", "xhttp"),
        ("udp-relay=invalid", "udp-relay"),
        ("ws-http-upgrade=true", "ws-http-upgrade"),
        ("ws=true, grpc=true", "互斥"),
        ("ws=true, xhttp=true", "互斥"),
        ("grpc=true, xhttp=true", "互斥"),
        ("xhttp=true", "xhttp"),
        ("grpc=true", "tls"),
        ("flow=xtls-rprx-vision", "flow"),
        ("tls=true, flow=xtls-rprx-vision, ws=true", "flow"),
        ("tls=true, flow=xtls-rprx-vision, grpc=true", "flow"),
        ("tls=true, flow=XTLS-RPRX-VISION", "flow"),
    ] {
        rejects(parameters, key);
    }
    for ws in ["ws=true", "ws=true, ws-http-upgrade=true"] {
        rejects(&format!("{ws}, reality-public-key={PUBLIC_KEY}"), "ws");
    }
    let (_, warnings) = compile("xhttp-path=/private-path");
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("xhttp-*") && !warnings[0].contains("private-path"));
    assert!(compile("xhttp=false, xhttp-path=/private-path")
        .1
        .is_empty());
    assert!(compile("xhttp-path=").1.is_empty());

    let (outbound, warnings) = compile("tls=true, flow=xtls-rprx-vision-udp443, udp-relay=false");
    assert_eq!(outbound["flow"], "xtls-rprx-vision");
    assert_eq!(outbound["packet_encoding"], "xudp");
    assert!(outbound.get("network").is_none());
    assert!(warnings.iter().any(|warning| warning.contains("UDP/443")));
    assert!(warnings.iter().any(|warning| warning.contains("udp-relay")));
}

#[test]
fn vless_reality_key_encodings_and_short_id() {
    let bytes = [255u8; 32];
    let canonical = URL_SAFE_NO_PAD.encode(bytes);
    for key in [
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        canonical.clone(),
    ] {
        let outbound = compile(&format!(
            "reality-public-key={key}, reality-short-id=ABCDEF0123456789"
        ))
        .0;
        let reality = &outbound["tls"]["reality"];
        assert_eq!(reality["public_key"], canonical);
        assert_eq!(reality["short_id"], "abcdef0123456789");
    }
    for key in [
        "".into(),
        STANDARD_NO_PAD.encode([7u8; 31]),
        STANDARD_NO_PAD.encode([7u8; 33]),
        format!("{canonical}=="),
        format!("{canonical}===="),
        format!("+{}", &canonical[1..]),
        format!("{}9", &canonical[..42]),
        format!("_ {}", &canonical[2..]),
        format!("\" {canonical}\""),
        format!("{}=_", &canonical[..42]),
        STANDARD.encode([0u8; 32]),
    ] {
        rejects(&format!("reality-public-key={key}"), "reality-public-key");
    }
    rejects("reality-short-id=", "reality-public-key");
    rejects("reality-short-id=a1", "reality-public-key");
    let outbound = compile(&format!(
        "reality-public-key={PUBLIC_KEY}, reality-short-id="
    ))
    .0;
    assert!(outbound["tls"]["reality"].get("short_id").is_none());
    let outbound = compile(&format!(
        "reality-public-key={PUBLIC_KEY}, reality-short-id=AA"
    ))
    .0;
    assert_eq!(outbound["tls"]["reality"]["short_id"], "aa");
    for id in ["ABC", "1234567890abcdef12", "0x1234", "GG"] {
        rejects(
            &format!("reality-public-key={PUBLIC_KEY}, reality-short-id={id}"),
            "reality-short-id",
        );
    }
}

#[test]
fn vless_unsupported_security_settings_skip_the_node() {
    for params in [
        "",
        "encryption=",
        "encryption=NONE",
        "server-cert-fingerprint-sha256=",
    ] {
        assert!(compile(params).1.is_empty());
    }
    for key in [
        "encryption",
        "reality-mldsa65-verify",
        "server-cert-fingerprint-sha256",
        "server-cert-verify-name",
        "client-cert",
        "ech-config",
    ] {
        for tls in ["false", "true"] {
            rejects(&format!("tls={tls}, {key}=private-security-value"), key);
        }
    }
    rejects(
        "skip-cert-verify=true, server-cert-fingerprint-sha256=",
        "server-cert-fingerprint-sha256",
    );
}

#[test]
fn vless_fingerprints_map_and_validate_even_without_tls() {
    for (input, expected, warn) in [
        ("apple-26", "safari", false),
        ("CHROMIUM-155", "chrome", false),
        ("chromium", "chrome", false),
        ("auto", "chrome", false),
        ("apple-27", "safari", true),
        ("chromium-156", "chrome", true),
        ("apple-9999", "safari", true),
    ] {
        let (outbound, warnings) = compile(&format!("tls=true, client-fingerprint={input}"));
        assert_eq!(outbound["tls"]["utls"]["fingerprint"], expected);
        assert_eq!(!warnings.is_empty(), warn);
    }
    for input in [
        "chrome",
        "firefox",
        "edge",
        "safari",
        "ios",
        "android",
        "360",
        "qq",
        "random",
        "randomized",
    ] {
        let (outbound, warnings) = compile(&format!("tls=true, client-fingerprint={input}"));
        assert_eq!(outbound["tls"]["utls"]["fingerprint"], input);
        assert!(warnings.is_empty());
    }
    for input in ["360", "qq"] {
        let (_, warnings) = compile(&format!(
            "reality-public-key={PUBLIC_KEY}, client-fingerprint={input}"
        ));
        assert!(warnings[0].contains("TLS 1.3"));
    }
    for input in ["apple-foo", "chromium-", "apple-12345", "apple-１２"] {
        rejects(&format!("client-fingerprint={input}"), "client-fingerprint");
    }
    let (outbound, warnings) = compile("client-fingerprint=chrome");
    assert!(outbound.get("tls").is_none());
    assert!(warnings[0].contains("client-fingerprint"));
    let (outbound, warnings) = compile("client-fingerprint=apple-27");
    assert!(outbound.get("tls").is_none());
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("未启用 TLS"));
    for params in [
        "tls=true",
        "tls=true, client-fingerprint=none",
        "tls=true, client-fingerprint=",
    ] {
        let (outbound, warnings) = compile(params);
        assert!(outbound["tls"].get("utls").is_none());
        assert!(warnings.is_empty());
    }
    rejects(
        &format!("reality-public-key={PUBLIC_KEY}, client-fingerprint=none"),
        "client-fingerprint",
    );
}

#[test]
fn vless_validates_server_sni_and_alpn() {
    let mut node = fixture(r#"tls=true, sni=, alpn=" h2,, http/1.1, ""#);
    node.server = " [2001:db8::1] ".into();
    let outbound = compile_node(&node, &CompileTarget::Desktop, &mut Vec::new()).unwrap();
    assert_eq!(outbound["server"], "2001:db8::1");
    assert_eq!(outbound["tls"]["server_name"], "2001:db8::1");
    assert_eq!(outbound["tls"]["insecure"], false);
    assert_eq!(outbound["tls"]["alpn"], json!(["h2", "http/1.1"]));
    assert!(outbound.get("domain_resolver").is_none());

    for server in [
        "[bad]",
        "2001:db8::1]",
        "[2001:db8::1",
        "node[.test",
        "example.test:8443",
        "bad::host::1",
        "",
        "node test",
        "x/a",
        "x?a",
        "x#a",
        "x\\a",
        "x@a",
        "x\u{7f}a",
    ] {
        node.server = server.into();
        assert!(
            compile_node(&node, &CompileTarget::Desktop, &mut Vec::new())
                .unwrap_err()
                .contains("server")
        );
    }
    node.port = 0;
    assert!(
        compile_node(&node, &CompileTarget::Desktop, &mut Vec::new())
            .unwrap_err()
            .contains("port")
    );
    for params in [
        "sni=an invalid name",
        "sni=bad/path",
        "sni=bad?name",
        "sni=bad#name",
        "sni=bad\\name",
        "sni=user@example.test",
        "sni=[2001:db8::1]",
    ] {
        rejects(params, "sni");
    }
    for alpn in [
        "an invalid value".to_owned(),
        "x\u{7f}x".to_owned(),
        "x".repeat(256),
    ] {
        rejects(&format!("alpn={alpn}"), "alpn");
    }
    assert!(compile("alpn=h2").1[0].contains("alpn"));
    assert!(compile("tls=true, grpc=true, alpn=http/1.1").1[0].contains("h2"));
    assert!(compile("tls=true, grpc=true, alpn=h2").1.is_empty());
    let (outbound, warnings) = compile(&format!(
        "reality-public-key={PUBLIC_KEY}, skip-cert-verify=true, sni=198.51.100.9"
    ));
    assert!(outbound["tls"].get("insecure").is_none());
    assert!(warnings
        .iter()
        .any(|warning| warning.contains("skip-cert-verify")));
    assert!(warnings.iter().any(|warning| warning.contains("sni")));
    assert_eq!(
        compile("tls=true, skip-cert-verify=true").0["tls"]["insecure"],
        true
    );
}

#[test]
fn vless_grpc_options_warn_for_target_limitations() {
    rejects("grpc=false, grpc-mode=invalid", "grpc-mode");
    rejects(
        "grpc=true, tls=true, grpc-service-name=bad\u{7f}name",
        "grpc-service-name",
    );
    rejects(
        "grpc=true, tls=true, grpc-authority=bad\u{7f}name",
        "grpc-authority",
    );
    let (outbound, warnings) =
        compile("tls=true, grpc=true, grpc-mode=MULTI, grpc-authority=NODE.EXAMPLE.TEST");
    assert_eq!(outbound["transport"], json!({"type": "grpc"}));
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("gun"));
    let params = "tls=true, grpc=true, grpc-mode=GUN, grpc-authority=private.example, grpc-service-name=/a/b";
    let (outbound, warnings) = compile(params);
    assert_eq!(outbound["transport"]["service_name"], "/a/b");
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("grpc-authority"));
    assert!(!warnings[0].contains("private.example"));

    let mut warnings = Vec::new();
    let android = compile_node(
        &fixture(params),
        &CompileTarget::android_libbox(),
        &mut warnings,
    )
    .unwrap();
    assert_eq!(outbound, android);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("libbox 1.12.12")
                && warning.contains("grpc-service-name"))
    );
    assert!(warnings.iter().all(|warning| !warning.contains("/a/b")));
}

#[test]
fn vless_ws_and_httpupgrade_share_strict_headers() {
    for (prefix, transport_type) in [("", "ws"), ("ws-http-upgrade=true,", "httpupgrade")] {
        let (outbound, warnings) = compile(&format!(
            "{prefix} ws=true, ws-path=, ws-headers=(hOsT: [2001:db8::2]:8443 | | X-Test: old | x-TEST: new:colon)"
        ));
        assert!(warnings.is_empty());
        let transport = &outbound["transport"];
        assert_eq!(transport["type"], transport_type);
        assert_eq!(transport["path"], "/");
        assert_eq!(transport["headers"]["x-TEST"], "new:colon");
        assert!(transport["headers"].get("X-Test").is_none());
        if transport_type == "ws" {
            assert_eq!(transport["headers"]["hOsT"], "[2001:db8::2]:8443");
            assert!(transport.get("host").is_none());
        } else {
            assert_eq!(transport["host"], "[2001:db8::2]:8443");
            assert!(transport["headers"].get("hOsT").is_none());
        }

        for host in [
            "example.test",
            "example.test:443",
            "192.0.2.1",
            "[2001:db8::1]",
        ] {
            let params = format!(
                "{prefix} ws=true, ws-headers={{Host: {host}|HOST: {}}}",
                host.to_ascii_uppercase()
            );
            assert!(compile(&params).1.is_empty());
        }
        for headers in [
            "Host: one.test|HOST: two.test",
            "Host:",
            "Host: [bad]:443",
            "Host: bad name",
            "Host: user@domain.test",
            "Host: domain.test/path",
            "Host: domain.test:65536",
            "Host: domain.test:0",
            "Host: [2001:db8::1]:0",
            "Host: 中文.example.test",
            "Host: unbracketed::1",
            "invalid",
            "bad key: x",
            "bad@key: x",
            "X-Test: value\u{0}",
            "X-Test: first\u{7f}part",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Content-Length: 1",
            "Transfer-Encoding: chunked",
        ] {
            rejects(
                &format!("{prefix} ws=true, ws-headers={headers}"),
                "ws-headers",
            );
        }
        for control_headers in ["{X-Test: first\r\nsecond}", "\r\n", "Host: a.test|\r\n"] {
            let mut node = fixture(&format!("{prefix} ws=true"));
            node.params
                .insert("ws-headers".into(), control_headers.into());
            assert!(
                compile_node(&node, &CompileTarget::Desktop, &mut Vec::new())
                    .unwrap_err()
                    .contains("ws-headers")
            );
        }
        rejects(&format!("{prefix} ws=true, ws-path=relative"), "ws-path");
        rejects(
            &format!("{prefix} ws=true, ws-path=/path with spaces"),
            "ws-path",
        );
    }
}

#[test]
fn vless_rejected_nodes_discard_warnings_and_keep_diagnostics_redacted() {
    let raw = format!(
        r#"
[Proxy]
Rejected = vless, example.test, 443, username={UUID}, tls=true, flow=xtls-rprx-vision-udp443, udp-relay=private-invalid-bool
Unsupported = vless, example.test, 443, username={UUID}, ech-config=private-ech-config
BadReality = vless, example.test, 443, username={UUID}, reality-public-key={PUBLIC_KEY}, reality-short-id=private-short-id
BadKey = vless, example.test, 443, username={UUID}, reality-public-key=private-key
Encrypted = vless, example.test, 443, username={UUID}, encryption=private-encryption
MalformedWS = vless, example.test, 443, username={UUID}, ws=true, ws-headers=Host: private-host|HOST: another-host
MalformedPath = vless, example.test, 443, username={UUID}, ws=true, ws-path=private-path
MalformedGrpc = vless, example.test, 443, username={UUID}, tls=true, grpc=true, grpc-service-name=private-service{ctrl}
MalformedUser = vless, example.test, 443, username=private-id-which-is-longer-than-max
Warn = vless, example.test, 443, username={UUID}, tls=true, grpc=true, grpc-authority=private-authority, underlying-proxy=private-hop
[Proxy Group]
Group = select, Rejected
[Rule]
FINAL,Group
"#,
        ctrl = '\u{7f}'
    );
    let config = parse_surge_conf_raw(&raw);
    let plan = compile_to_singbox(&config, &CompileOptions::default());
    let warnings = plan.warnings.join("\n");
    assert!(!warnings.contains("private-") && !warnings.contains("another-host"));
    assert!(!warnings.contains(UUID) && !warnings.contains(PUBLIC_KEY));
    assert!(!warnings.contains("UDP/443"));
    for expected in [
        "udp-relay",
        "ech-config",
        "reality-short-id",
        "reality-public-key",
        "encryption",
        "ws-headers",
        "ws-path",
        "grpc-service-name",
        "username",
        "grpc-authority",
        "underlying-proxy",
    ] {
        assert!(warnings.contains(expected), "{expected}: {warnings}");
    }
    assert_eq!(plan.config_json["route"]["final"], "DIRECT");
    assert!(plan.active_outbound_tags.iter().any(|tag| tag == "Warn"));
    assert!(!plan
        .active_outbound_tags
        .iter()
        .any(|tag| tag == "Rejected"));
}

#[test]
#[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
fn real_kernel_checks_vless_outbounds() {
    let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
    let profile = parse_surge_conf_raw(&format!(
        r#"
[Proxy]
Hop = socks5, 192.0.2.1, 1080
RealityVision = vless, reality.example.test, 443, username={UUID}, reality-public-key={PUBLIC_KEY}, reality-short-id=0123abcd, flow=xtls-rprx-vision
RealityGrpc = vless, reality.example.test, 443, username={UUID}, reality-public-key={PUBLIC_KEY}, grpc=true, grpc-service-name=GunService
HttpUpgrade = vless, node.example.test, 443, username={UUID}, tls=true, ws=true, ws-http-upgrade=true, ws-path=/upgrade, ws-headers=(hOsT: upgrade.example.test|X-Test: fixture)
Websocket = vless, node.example.test, 443, username={UUID}, tls=true, ws=true, ws-headers=(Host: ws.example.test)
Vision = vless, node.example.test, 443, username={UUID}, tls=true, flow=xtls-rprx-vision
RealityAlpn = vless, reality.example.test, 443, username=example, reality-public-key={PUBLIC_KEY}, alpn="h2,http/1.1"
Detour = vless, node.example.test, 443, username={UUID}, underlying-proxy=Hop
[Rule]
FINAL,Detour
"#
    ));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vless.json");
    for target in [CompileTarget::Desktop, CompileTarget::android_libbox()] {
        let plan = compile_to_singbox(
            &profile,
            &CompileOptions {
                target: target.clone(),
                ..Default::default()
            },
        );
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        assert_eq!(
            plan.config_json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|node| node["type"] == "vless")
                .count(),
            7
        );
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
