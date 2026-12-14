use serde_json::json;
use surge_engine::compiler::compile_linux_profile;

const SECRET: &str = "test-controller-secret";

#[test]
fn linux_preserves_explicit_routing_with_fixed_loopback_inbounds() {
    let profile = "[General]\nhttp-listen = 0.0.0.0:8080\nsocks5-listen = 0.0.0.0:8081\n\
        [Proxy]\nRelay = socks5, 192.0.2.2, 1080\n\
        Hop = http, 192.0.2.3, 8080, underlying-proxy=Relay\n\
        [Proxy Group]\nInner = select, Hop, DIRECT\nOuter = select, Inner, Relay\n\
        [Rule]\nIP-CIDR,127.0.0.1/32,Outer,no-resolve\n\
        DOMAIN,blocked.test,REJECT\nFINAL,Outer\n";
    let plan = compile_linux_profile(profile, false, SECRET).unwrap();
    let root = &plan.config_json;
    assert_eq!(plan.mixed_listen, "127.0.0.1:6152");
    assert_eq!(plan.controller_addr, "127.0.0.1:19090");
    assert_eq!(
        root["experimental"]["clash_api"],
        json!({"external_controller": "127.0.0.1:19090", "secret": SECRET, "default_mode": "rule"})
    );
    assert_eq!(
        root["inbounds"],
        json!([
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 6152, "set_system_proxy": false},
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 6153}
        ])
    );
    assert_eq!(root["route"]["find_process"], false);
    assert_eq!(root["route"]["auto_detect_interface"], false);
    assert!(root["route"].get("default_mark").is_none());
    assert!(root["route"].get("rule_set").is_none());
    assert_eq!(root["route"]["final"], "Outer");
    let rules = root["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().all(|rule| rule.get("ip_is_private").is_none()));
    assert!(rules.contains(&json!({"ip_cidr": ["127.0.0.1/32"], "outbound": "Outer"})));
    assert!(rules.contains(&json!({"domain": ["blocked.test"], "action": "reject"})));
    let outbounds = root["outbounds"].as_array().unwrap();
    let outbound = |tag| {
        outbounds
            .iter()
            .find(|outbound| outbound["tag"] == tag)
            .unwrap()
    };
    assert_eq!(outbound("Outer")["default"], "Inner");
    assert_eq!(outbound("Inner")["default"], "Hop");
    assert_eq!(outbound("Hop")["detour"], "Relay");
    assert!(plan
        .warnings
        .iter()
        .any(|warning| warning.starts_with("L2:")));
}

#[test]
fn linux_tun_uses_the_service_interface_and_mark() {
    let plan = compile_linux_profile("[Rule]\nFINAL,DIRECT\n", true, SECRET).unwrap();
    let root = &plan.config_json;
    let tun = root["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|inbound| inbound["type"] == "tun")
        .unwrap();
    assert_eq!(
        *tun,
        json!({
            "type": "tun", "tag": "tun-in", "interface_name": "surgetun0",
            "address": ["172.19.0.1/30"], "stack": "system", "mtu": 1500,
            "auto_route": false, "auto_redirect": false
        })
    );
    assert_eq!(root["route"]["default_mark"], 0x5355);
    assert_eq!(root["route"]["auto_detect_interface"], false);
    assert_eq!(root["route"]["find_process"], false);
}

#[test]
#[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
fn linux_compiled_profile_passes_sing_box_check() {
    let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
    let plan = compile_linux_profile("[Rule]\nFINAL,DIRECT\n", true, SECRET).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("candidate.json");
    std::fs::write(&config_path, serde_json::to_vec(&plan.config_json).unwrap()).unwrap();
    let output = std::process::Command::new(binary)
        .arg("check")
        .arg("-c")
        .arg(config_path)
        .current_dir(directory.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn linux_rejects_unsupported_tun_scope_when_enabling_tun() {
    let profile = "[General]\nipv6 = true\ntun-included-routes = 192.0.2.0/24\n\
        tun-excluded-routes = 198.51.100.0/24\n[Rule]\nFINAL,DIRECT\n";
    let plan = compile_linux_profile(profile, false, SECRET).unwrap();
    assert_eq!(plan.warnings.len(), 2);
    let error = compile_linux_profile(profile, true, SECRET)
        .unwrap_err()
        .to_string();
    assert!(error.contains("L2: Linux M1 本机 TUN 仅支持 IPv4"));
    assert!(error.contains("L3: Linux M1 不支持自定义 TUN 路由"));
    assert!(error.contains("L4: Linux M1 不支持自定义 TUN 路由"));
}

#[test]
fn linux_refuses_invalid_rules_and_policy_dependencies() {
    for (profile, line, cause) in [
        (
            "[Proxy]\nNode = trojan, node.test, 443\n[Rule]\nFINAL,Node\n",
            4,
            "FINAL",
        ),
        (
            "[Proxy]\nNode = socks5, node.test, 1080, interface=eth0\n[Rule]\nFINAL,Node\n",
            2,
            "不支持的参数",
        ),
        ("[Rule]\nFINAL,Missing\n", 2, "FINAL"),
        ("[Rule]\nDOMAIN,private.test,Missing\nFINAL,DIRECT\n", 2, "规则引用"),
        ("[Rule]\nDEST-PORT,99999,DIRECT\nFINAL,DIRECT\n", 2, "无法编译"),
        ("[Rule]\nDOMAIN,private.test,DIRECT\n", 2, "显式 FINAL"),
        ("[Rule]\nFINAL,DIRECT\nFINAL,REJECT\n", 3, "最后一条规则"),
        (
            "[Proxy Group]\nInner = select, Missing, DIRECT\nOuter = select, Inner\n[Rule]\nFINAL,Outer\n",
            5,
            "无法完整解析",
        ),
        (
            "[Proxy Group]\nA = select, B, DIRECT\nB = select, A, DIRECT\n[Rule]\nFINAL,A\n",
            2,
            "形成循环",
        ),
        (
            "[Proxy]\nRelay = socks5, 192.0.2.2, 1080, underlying-proxy=Missing\n[Rule]\nFINAL,Relay\n",
            2,
            "underlying-proxy",
        ),
        (
            "[Proxy]\nRelay = socks5, 192.0.2.2, 1080, underlying-proxy=Group\n\
             [Proxy Group]\nGroup = select, Relay, DIRECT\n[Rule]\nFINAL,Group\n",
            2,
            "underlying-proxy",
        ),
    ] {
        let error = compile_linux_profile(profile, false, SECRET).unwrap_err().to_string();
        assert!(
            error.lines().any(|message| message.starts_with(&format!("L{line}:")) && message.contains(cause)),
            "expected L{line} to identify {cause} in {error}"
        );
    }
}

#[test]
fn linux_diagnostics_include_m0_rule_line_and_omit_sensitive_values() {
    let fixture = include_str!("fixtures/m0/baseline.conf");
    let error = compile_linux_profile(fixture, false, SECRET)
        .unwrap_err()
        .to_string();
    assert!(error.contains("L32: 规则引用未知、未编译或无法完整解析的策略出口"));
    assert!(!error.contains("fixture-only"));
    assert!(!error.contains("rules.m0.test"));

    let profile = "#!MANAGED-CONFIG https://alice:subscription-password@private.test/rules\n\
        [Proxy]\nhttps://private-node.test/password = socks5, node.test, 1080, tls=true\n\
        [Proxy Group]\nGroup = select, DIRECT, policy-path=https://private-group.test/password\n\
        [Rule]\nDOMAIN-SET,https://private-rules.test/list?token=rule-password,DIRECT\n\
        FINAL,https://private-policy.test/password\n";
    let error = compile_linux_profile(profile, false, SECRET)
        .unwrap_err()
        .to_string();
    for line in [1, 3, 5, 7, 8] {
        assert!(error.contains(&format!("L{line}:")), "{error}");
    }
    for sensitive in ["https://", "private-", "alice", "password", SECRET] {
        assert!(!error.contains(sensitive), "{error}");
    }
}

#[test]
fn linux_does_not_import_platform_rules_scripts_or_invalid_text() {
    for (profile, cause) in [
        ("   ", "L1: 配置为空"),
        ("unstructured text", "L1: 配置段"),
        (
            "[General]\nunknown = true\n[Rule]\nFINAL,DIRECT",
            "L2: Linux M1 不支持",
        ),
        ("[Script]\n[Rule]\nFINAL,DIRECT", "L1: Linux M1 不支持脚本"),
        ("[MITM]\n[Rule]\nFINAL,DIRECT", "L1: Linux M1 不支持 MITM"),
        (
            "[Rule]\nPROCESS-PATH,/bin/sleep,DIRECT\nFINAL,DIRECT",
            "L2: Linux M1 不支持进程",
        ),
        (
            "[Rule]\nAND,((DOMAIN,blocked.test),(PACKAGE-NAME,example.app)),REJECT\nFINAL,DIRECT",
            "L2: PACKAGE-NAME",
        ),
    ] {
        let error = compile_linux_profile(profile, false, SECRET)
            .unwrap_err()
            .to_string();
        assert!(error.contains(cause), "{error}");
    }
}

#[test]
fn linux_validates_protocol_params_unquoted_proxy_parens_and_merged_dns_servers() {
    // Socks5 rejects TLS params; HTTP/HTTPS/WireGuard reject udp-relay.
    for (profile, line) in [
        (
            "[Proxy]\nNode = socks5, 192.0.2.2, 1080, sni=node.test\n[Rule]\nFINAL,Node\n",
            2,
        ),
        (
            "[Proxy]\nNode = socks5, 192.0.2.2, 1080, skip-cert-verify=true\n[Rule]\nFINAL,Node\n",
            2,
        ),
        (
            "[Proxy]\nNode = http, 192.0.2.2, 8080, udp-relay=true\n[Rule]\nFINAL,Node\n",
            2,
        ),
        (
            "[Proxy]\nNode = https, 192.0.2.2, 8443, udp-relay=false\n[Rule]\nFINAL,Node\n",
            2,
        ),
        (
            "[Proxy]\nWG = wireguard, section-name=TestWG, udp-relay=true\n\
             [WireGuard TestWG]\n\
             private-key = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             self-ip = 10.0.0.2\n\
             peer = (public-key = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=, allowed-ips = 0.0.0.0/0, endpoint = 192.0.2.2:51820)\n\
             [Rule]\nFINAL,WG\n",
            2,
        ),
    ] {
        let error = compile_linux_profile(profile, false, SECRET)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("L{line}: 代理含有当前协议不支持的参数")),
            "unexpected error: {error}"
        );
    }

    // Unquoted parentheses inside a proxy password are accepted, while unbalanced rule parentheses are rejected.
    let proxy_with_parens = "[Proxy]\n\
        Node = trojan, 192.0.2.2, 443, password=sec(ret\n\
        Node2 = socks5, 192.0.2.3, 1080, password=a)b, udp-relay=true\n\
        [Rule]\nFINAL,Node\n";
    compile_linux_profile(proxy_with_parens, false, SECRET).unwrap();

    let proxy_unclosed_quote =
        "[Proxy]\nNode = trojan, 192.0.2.2, 443, password=\"unclosed\n[Rule]\nFINAL,Node\n";
    let quote_err = compile_linux_profile(proxy_unclosed_quote, false, SECRET)
        .unwrap_err()
        .to_string();
    assert!(quote_err.contains("L2: 策略定义无效"), "{quote_err}");

    let rule_unbalanced_paren = "[Rule]\nAND,((DOMAIN,example.com),DIRECT\nFINAL,DIRECT\n";
    let rule_err = compile_linux_profile(rule_unbalanced_paren, false, SECRET)
        .unwrap_err()
        .to_string();
    assert!(
        rule_err.contains("L2: 规则的括号或引号不匹配"),
        "{rule_err}"
    );

    // Multi-line dns-server with %APPEND% system is valid when a static IP remains in merged dns_servers.
    let merged_dns =
        "[General]\ndns-server = 1.1.1.1\ndns-server = %APPEND% system\n[Rule]\nFINAL,DIRECT\n";
    let plan = compile_linux_profile(merged_dns, false, SECRET).unwrap();
    assert!(plan.warnings.iter().any(|w| w.starts_with("L3:")));

    // Overwriting static DNS with system-only (without %APPEND%) is still rejected.
    let replaced_dns =
        "[General]\ndns-server = 1.1.1.1\ndns-server = system\n[Rule]\nFINAL,DIRECT\n";
    let dns_err = compile_linux_profile(replaced_dns, false, SECRET)
        .unwrap_err()
        .to_string();
    assert!(
        dns_err.contains("L3: dns-server 需要至少一个静态 IP 地址"),
        "{dns_err}"
    );
}
