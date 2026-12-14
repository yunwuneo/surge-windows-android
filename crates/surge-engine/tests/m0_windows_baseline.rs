use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use surge_conf::{
    evaluate_rules, parse_surge_conf, DiagnosticSeverity, ProxyGroupKind, RuleEvalInput,
};
use surge_engine::{
    compile_to_singbox, CompileOptions, CompileTarget, OutboundMode, SurgeRuntime, TelemetryStore,
};

const PROFILE: &str = include_str!("fixtures/m0/baseline.conf");
const MODULE: &str = include_str!("fixtures/m0/override.sgmodule");

fn desktop_options() -> CompileOptions {
    CompileOptions {
        target: CompileTarget::Desktop,
        ..CompileOptions::default()
    }
}

fn outbound<'a>(plan: &'a Value, tag: &str) -> &'a Value {
    plan["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["tag"] == tag)
        .unwrap_or_else(|| panic!("missing outbound {tag}"))
}

fn route_rule<'a>(plan: &'a Value, field: &str, value: &str) -> &'a Value {
    plan["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule[field] == json!([value]))
        .unwrap_or_else(|| panic!("missing route rule {field}={value}"))
}

#[test]
fn m0_desktop_compiles_policies_modes_dns_and_routes() {
    let config = parse_surge_conf(PROFILE);
    let compiled = compile_to_singbox(&config, &desktop_options());
    let plan = &compiled.config_json;
    assert_eq!(plan["route"]["final"], "M0 Select");
    assert_eq!(plan["route"]["find_process"], true);
    assert_eq!(plan["route"]["auto_detect_interface"], true);
    assert_eq!(
        plan["route"]["default_domain_resolver"],
        json!({
            "server": "dns-local", "strategy": "ipv4_only"
        })
    );
    assert_eq!(
        &plan["route"]["rules"].as_array().unwrap()[..3],
        &[
            json!({"action": "sniff"}),
            json!({"protocol": "dns", "action": "hijack-dns"}),
            json!({"ip_is_private": true, "outbound": "DIRECT"}),
        ]
    );
    assert_eq!(
        plan["inbounds"][0],
        json!({
            "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
            "listen_port": 6152, "set_system_proxy": false
        })
    );
    assert_eq!(
        route_rule(plan, "domain", "direct.m0.test")["outbound"],
        "DIRECT"
    );
    assert_eq!(
        route_rule(plan, "domain_suffix", "through.m0.test")["outbound"],
        "M0 Select"
    );
    assert_eq!(
        route_rule(plan, "domain", "blocked.m0.test")["action"],
        "reject"
    );
    assert_eq!(
        route_rule(plan, "ip_cidr", "192.0.2.0/24")["outbound"],
        "DIRECT"
    );
    assert_eq!(
        route_rule(plan, "process_name", "M0Fixture.exe")["outbound"],
        "DIRECT"
    );
    assert!(!plan["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["action"] == "resolve" && rule["server"] == "dns-local"));

    let select = outbound(plan, "M0 Select");
    assert_eq!(select["outbounds"], json!(["M0 Relay", "DIRECT"]));
    assert_eq!(select["default"], "M0 Relay");
    let relay = outbound(plan, "M0 Relay");
    assert_eq!(relay["type"], "http");
    assert_eq!(relay["server"], "127.0.0.1");
    assert_eq!(relay["server_port"], 47201);

    assert_eq!(
        plan["dns"]["servers"][0],
        json!({
            "type": "udp", "tag": "dns-local", "server": "127.0.0.1", "server_port": 53
        })
    );
    assert_eq!(
        plan["dns"]["servers"][1],
        json!({
            "type": "https", "tag": "dns-remote", "server": "127.0.0.1",
            "server_port": 47202, "domain_resolver": "dns-local", "path": "/dns-query",
            "detour": "M0 Select"
        })
    );
    assert_eq!(plan["dns"]["servers"][2]["type"], "hosts");
    assert_eq!(
        plan["dns"]["servers"][2]["predefined"]["direct.m0.test"],
        json!(["127.0.0.1"])
    );
    let dns_rules = plan["dns"]["rules"].as_array().unwrap();
    for rule in [
        json!({"domain": ["direct.m0.test"], "server": "dns-local", "action": "route"}),
        json!({"domain_suffix": ["through.m0.test"], "server": "dns-remote", "action": "route"}),
    ] {
        assert!(dns_rules.contains(&rule), "{rule}");
    }
    let wildcard = &dns_rules[1];
    assert_eq!(wildcard["domain_suffix"], json!([".static.m0.test"]));
    assert_eq!(wildcard["action"], "predefined");
    assert_eq!(
        wildcard["answer"],
        json!(["*.static.m0.test. 60 IN A 127.0.0.1"])
    );
    assert_eq!(plan["dns"]["final"], "dns-remote");

    let switched = compile_to_singbox(
        &config,
        &CompileOptions {
            selected_policies: BTreeMap::from([
                ("M0 Select".into(), "DIRECT".into()),
                ("M0 Block".into(), "DIRECT".into()),
            ]),
            ..desktop_options()
        },
    );
    assert_eq!(
        outbound(&switched.config_json, "M0 Select")["default"],
        "DIRECT"
    );
    assert_eq!(
        route_rule(&switched.config_json, "domain", "blocked.m0.test")["outbound"],
        "M0 Block"
    );

    let global = compile_to_singbox(
        &config,
        &CompileOptions {
            outbound_mode: OutboundMode::Global,
            selected_policies: BTreeMap::from([("GLOBAL".into(), "M0 Relay".into())]),
            ..desktop_options()
        },
    );
    assert_eq!(global.config_json["route"]["final"], "GLOBAL");
    assert_eq!(
        global.config_json["experimental"]["clash_api"]["default_mode"],
        "global"
    );
    assert_eq!(
        outbound(&global.config_json, "GLOBAL")["default"],
        "M0 Relay"
    );
    assert_eq!(
        global.config_json["dns"]["servers"][1]["detour"],
        "M0 Relay"
    );
    assert_eq!(
        global.config_json["route"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    let direct = compile_to_singbox(
        &config,
        &CompileOptions {
            outbound_mode: OutboundMode::Direct,
            ..desktop_options()
        },
    );
    assert_eq!(direct.config_json["route"]["final"], "DIRECT");
    assert_eq!(
        direct.config_json["experimental"]["clash_api"]["default_mode"],
        "direct"
    );
    assert_eq!(
        direct.config_json["route"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(direct.config_json["dns"]["rules"], json!([]));
    assert_eq!(direct.config_json["dns"]["final"], "dns-local");
}

#[test]
fn m0_desktop_freezes_downgrades_and_user_visible_diagnostics() {
    let config = parse_surge_conf(PROFILE);
    let compiled = compile_to_singbox(&config, &desktop_options());
    let plan = &compiled.config_json;
    assert!(config.diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == DiagnosticSeverity::Warning
            && diagnostic.line_number == 10
            && diagnostic.section == "Proxy"
            && diagnostic.message.contains("Snell")
    }));
    for (tag, original_kind) in [
        ("M0 Balance", ProxyGroupKind::LoadBalance),
        ("M0 Subnet", ProxyGroupKind::Subnet),
    ] {
        let group = config
            .proxy_groups
            .iter()
            .find(|group| group.name == tag)
            .unwrap();
        assert_eq!(group.kind, original_kind);
        assert_eq!(outbound(plan, tag)["type"], "selector");
        assert!(!compiled
            .warnings
            .iter()
            .any(|warning| warning.contains(tag)));
    }
    assert_eq!(
        outbound(plan, "M0 Probe"),
        &json!({
            "type": "urltest", "tag": "M0 Probe", "outbounds": ["DIRECT"],
            "url": "http://127.0.0.1:47203/probe", "interval": "10s", "tolerance": 25,
            "interrupt_exist_connections": false
        })
    );
    for tag in ["M0 Snell", "M0 SOCKS TLS", "M0 Old TUIC"] {
        assert!(!compiled
            .active_outbound_tags
            .iter()
            .any(|active| active == tag));
    }
    assert_eq!(
        route_rule(plan, "domain", "missing-node.m0.test")["outbound"],
        "DIRECT"
    );
    let input = RuleEvalInput {
        url_or_host: "missing-node.m0.test".into(),
        ..RuleEvalInput::default()
    };
    assert_eq!(
        evaluate_rules(&config, &input, &BTreeMap::new()).final_leaf_policy,
        "M0 Snell"
    );

    for fragments in [
        &["[General] http-listen", "6152"][..],
        &["M0 Snell", "不支持该协议", "可能回退到 DIRECT"],
        &["M0 SOCKS TLS", "不支持 TLS", "已跳过该节点"],
        &["M0 Old TUIC", "TUIC v4", "已跳过该节点"],
        &["L35", "PACKAGE-NAME", "已跳过"],
        &["L36", "geoip-cn.srs", "已跳过"],
        &["L37", "GeoIp", "已跳过"],
        &["L38", "RULE-SET", "rules.m0.test/fixture.list", "尚未缓存"],
    ] {
        assert!(
            compiled
                .warnings
                .iter()
                .any(|warning| { fragments.iter().all(|fragment| warning.contains(fragment)) }),
            "missing {fragments:?} in {:?}",
            compiled.warnings
        );
    }
    assert!(!compiled.warnings.join("\n").contains("fixture-only"));
    assert!(plan["route"].get("rule_set").is_none());
    assert!(!plan["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule.get("package_name").is_some()));
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TraceCase {
    host: String,
    line: usize,
    source: String,
    raw: String,
    chain: Vec<String>,
    kernel_rule: String,
}

#[tokio::test]
async fn m0_desktop_merges_modules_and_reports_profile_and_module_rule_sources() {
    let temp = tempfile::tempdir().unwrap();
    let runtime = SurgeRuntime::new(temp.path().to_path_buf(), PROFILE).unwrap();
    let args = BTreeMap::from([("host".into(), "module.m0.test".into())]);
    let summary = runtime
        .apply_sgmodule_to_active(MODULE, args)
        .await
        .unwrap();
    assert_eq!(summary.raw_content, PROFILE);
    assert_eq!(
        std::fs::read_to_string(temp.path().join("profiles/default.conf")).unwrap(),
        PROFILE
    );
    assert_eq!(summary.parsed.applied_modules[0].name, "M0 Module");
    let preview: Value = serde_json::from_str(&summary.compiled_singbox_json).unwrap();
    assert_eq!(
        route_rule(&preview, "domain", "module.m0.test")["outbound"],
        "DIRECT"
    );
    assert!(summary
        .compiler_warnings
        .iter()
        .any(|w| w.contains("L35") && w.contains("PACKAGE-NAME")));
    let rules = preview["route"]["rules"].as_array().unwrap();
    let (module_direct, module_reject) = (&rules[rules.len() - 2], rules.last().unwrap());
    assert_eq!(module_direct["domain"], json!(["module.m0.test"]));
    assert_eq!(module_reject["domain"], json!(["direct.m0.test"]));
    assert_eq!(module_reject["action"], "reject");

    let cases: Vec<TraceCase> =
        serde_json::from_str(include_str!("fixtures/m0/trace.json")).unwrap();
    let store = TelemetryStore::new();
    let selected = BTreeMap::new();
    for case in cases {
        let trace = runtime.test_rule(RuleEvalInput {
            url_or_host: case.host.clone(),
            ..RuleEvalInput::default()
        });
        let matched = trace.matched_rule.unwrap();
        assert_eq!(
            (matched.line_number, matched.source, matched.raw),
            (case.line, case.source.clone(), case.raw.clone())
        );
        assert_eq!(trace.policy_chain, case.chain, "{}", case.host);

        // Replay a synthetic Clash frame through the normal request visibility path.
        let frame = serde_json::from_value(json!({
            "connections": [{
                "id": case.host,
                "start": "2025-01-01T00:00:00Z",
                "rule": case.kernel_rule,
                "chains": case.chain.iter().rev().collect::<Vec<_>>(),
                "metadata": {
                    "host": case.host, "type": "HTTP", "network": "tcp",
                    "sourceIP": "127.0.0.1", "destinationPort": "80"
                }
            }]
        }))
        .unwrap();
        store.clear_requests();
        store.ingest_clash_frame(frame, &summary.parsed, &selected, &BTreeMap::new());
        let snapshot = store.snapshot();
        let request = &snapshot.requests[0];
        assert_eq!(request.target_host, case.host);
        assert_eq!(request.matched_rule_line, Some(case.line));
        assert_eq!(request.matched_rule_source, case.source);
        assert_eq!(request.matched_rule_raw, case.raw);
        assert_eq!(request.policy_chain, case.chain);
        assert_eq!(
            request.kernel_rule.as_deref(),
            Some(case.kernel_rule.as_str())
        );
    }

    let module = runtime.list_applied_modules().pop().unwrap();
    let disabled = runtime
        .toggle_applied_module(&module.id, false)
        .await
        .unwrap();
    assert!(disabled.parsed.applied_modules.is_empty());
    let trace = runtime.test_rule(RuleEvalInput {
        url_or_host: "module.m0.test".into(),
        ..RuleEvalInput::default()
    });
    let matched = trace.matched_rule.unwrap();
    assert_eq!(
        (matched.source.as_str(), matched.line_number),
        ("profile", 40)
    );
}
