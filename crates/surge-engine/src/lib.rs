pub mod compiler;
pub mod driver;
pub mod installer;
#[cfg(feature = "observability")]
pub mod observability;
pub mod platform;
pub mod remote_cache;
pub mod ruleset;
pub mod runtime;
pub mod telemetry;

pub use compiler::{
    compile_linux_profile, compile_linux_server, compile_to_singbox, is_valid_dns_probe_domain,
    validate_linux_server_profile, CompileOptions, CompileTarget, CompiledSingBoxPlan,
    LanListenEndpoint, LinuxCompatibilityIssue, LinuxServerCompileOptions, LinuxValidationReport,
    LoopbackAuthInbound, MitmCompileBridge, OutboundMode, DEFAULT_WATCHDOG_DNS_PROBE_DOMAIN,
};
pub use driver::{
    redact_singbox_stderr, DriverFuture, ExternalKernelBridge, ExternalKernelDriver, InlineModule,
    InlineRuleSet, KernelDriver, KernelRunningState, KernelStartRequest, LinuxDataPlaneSpec,
    LinuxMitmSpec, ProcessKernelDriver, MAX_LINUX_PROFILE_BYTES, MAX_LINUX_RULESETS_COUNT,
    MAX_LINUX_RULESETS_TOTAL_BYTES,
};
pub use installer::{locate_singbox_binary, probe_kernel_status, KernelStatus};
pub use platform::{
    default_platform_hooks, AndroidPlatformHooks, AndroidVpnBridge, CaTrustStatus,
    PlatformNetworkHooks, SystemProxyState, TunDescriptor, TunPreparation,
};
pub use remote_cache::{
    sanitize_url_label, ExternalResourceItem, ExternalResourceKind, ExternalResourceRefreshResult,
    ExternalResourceRefreshTrigger, ExternalResourceSyncStatus, ExternalResourcesSnapshot,
    ExternalResourcesSummary, RefreshFilter, RemoteFetchGuard, RemoteFetchProxy,
    RuleSetEntryBreakdown,
};
pub use runtime::{
    AppliedModuleRecord, CaExportPayload, MitmCaInfo, MitmRuntimeStatus, ProfileSummary,
    RuntimeEvent, RuntimeStatus, SurgeRuntime, SurgeRuntimeOptions,
};
pub use surge_mitm::{
    HttpHeaderSummary, HttpInspectionInfo, HttpPipelineStep, HttpPipelineStepKind,
    HttpPipelineStepOutcome, PersistentStoreEntrySummary, RawHeaderEntry, ScriptHookKind,
    ScriptLogEntry, ScriptLogsSnapshot, ScriptNotificationRecord, ScriptRunOutcome,
};
pub use telemetry::{
    CapturedBodyPayload, RequestStatus, TelemetrySnapshot, TelemetryStore, TrackedRequest,
    TrafficPoint,
};

fn write_atomic(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use surge_conf::parse_surge_conf;

    #[test]
    fn compiles_surge_conf_to_modern_singbox_1_12_schema() {
        let raw = include_str!("../../../profiles/default.conf");
        let parsed = parse_surge_conf(raw);

        let mut selections = BTreeMap::new();
        selections.insert("AdGuard".to_string(), "REJECT".to_string());
        selections.insert("Proxy".to_string(), "DIRECT".to_string());

        let plan = compile_to_singbox(
            &parsed,
            &CompileOptions {
                selected_policies: selections,
                tun_enabled: true,
                ..Default::default()
            },
        );

        let root = &plan.config_json;
        // Verify modern DNS server typing (`type: "udp"` / `"https"`, no legacy `address`)
        let servers = root["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["type"], "https");
        assert_eq!(servers[1]["type"], "https");

        // Verify modern `route` schema (`default_domain_resolver`, `find_process`, `action: "sniff"`, `action: "reject"`)
        let resolver = serde_json::json!({ "server": "dns-local", "strategy": "ipv4_only" });
        assert_eq!(root["route"]["default_domain_resolver"], resolver);
        assert_eq!(root["route"]["find_process"], true);
        let rules = root["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");

        // Verify AdGuard (selected REJECT) compiled into native `action: "reject"` without deprecated `block` outbound
        let has_reject_action = rules.iter().any(|r| {
            r.get("action").and_then(|a| a.as_str()) == Some("reject")
                && r.get("domain_suffix")
                    .and_then(|d| d.as_array())
                    .map(|arr| arr.iter().any(|v| v == "doubleclick.net"))
                    .unwrap_or(false)
        });
        assert!(has_reject_action);

        let outbounds = root["outbounds"].as_array().unwrap();
        assert!(!outbounds.iter().any(|o| o["type"] == "block"));
        assert!(outbounds
            .iter()
            .any(|o| o["tag"] == "HK-Premium-01" && o["domain_resolver"] == resolver));

        // Verify TUN inbound present when enabled
        let inbounds = root["inbounds"].as_array().unwrap();
        assert!(inbounds
            .iter()
            .any(|i| i["type"] == "tun" && i["auto_route"] == true));
    }

    #[test]
    fn demo_traffic_enriches_with_exact_surge_rule_lines() {
        let raw = include_str!("../../../profiles/default.conf");
        let parsed = parse_surge_conf(raw);
        let selections = BTreeMap::new();
        let store = TelemetryStore::new();

        for _ in 0..5 {
            store.tick_demo_traffic(&parsed, &selections);
        }

        let snap = store.snapshot();
        assert!(!snap.requests.is_empty());
        assert!(snap.requests.iter().all(|r| r.matched_rule_line.is_some()));
    }

    #[test]
    fn compiles_shadowsocks_simple_obfs_and_skips_direct_only_dns_detour() {
        let conf = r#"
[Proxy]
JP-IEPL = ss, jp.example.org, 10023, encrypt-method=aes-128-gcm, password=secret, obfs=http, obfs-host=cdn.example.com, udp-relay=true

[Proxy Group]
Home = select, DIRECT
Proxies = select, JP-IEPL, DIRECT

[Rule]
FINAL,Proxies
"#;
        let parsed = parse_surge_conf(conf);
        let plan = compile_to_singbox(&parsed, &CompileOptions::default());
        let root = &plan.config_json;

        let outbounds = root["outbounds"].as_array().unwrap();
        let ss = outbounds.iter().find(|o| o["tag"] == "JP-IEPL").unwrap();
        assert_eq!(ss["type"], "shadowsocks");
        assert_eq!(ss["plugin"], "obfs-local");
        assert_eq!(ss["plugin_opts"], "obfs=http;obfs-host=cdn.example.com");

        // `dns-remote` should skip the DIRECT-only `Home` group and detour through `Proxies`
        let servers = root["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[1]["detour"], "Proxies");
    }

    #[test]
    fn omits_remote_dns_detour_for_direct_only_profiles() {
        for profile in [
            "[Rule]\nFINAL,DIRECT\n",
            "[Proxy Group]\nHome = select, DIRECT\n[Rule]\nFINAL,Home\n",
        ] {
            let config = parse_surge_conf(profile);
            let plan = compile_to_singbox(&config, &CompileOptions::default());
            let remote_dns = &plan.config_json["dns"]["servers"][1];
            assert_eq!(remote_dns["tag"], "dns-remote");
            assert!(remote_dns.get("detour").is_none());
        }
    }

    #[test]
    fn drops_nested_groups_without_outbounds_and_keeps_unique_tags() {
        let profile = "[Proxy]\nGroup = socks5, node.example, 1080\n\
            [Proxy Group]\nFirst = select, Second\nSecond = select, Third\nThird = select, REJECT\n\
            Group = select, DIRECT\nSupported = select, Group, First\n\
            [Rule]\nFINAL,Supported\n";
        let plan = compile_to_singbox(&parse_surge_conf(profile), &CompileOptions::default());
        let outbounds = plan.config_json["outbounds"].as_array().unwrap();
        assert_eq!(
            outbounds
                .iter()
                .filter(|outbound| outbound["tag"] == "Group")
                .count(),
            1
        );
        assert_eq!(
            outbounds
                .iter()
                .find(|outbound| outbound["tag"] == "Group")
                .unwrap()["type"],
            "selector"
        );
        assert!(!outbounds.iter().any(|outbound| matches!(
            outbound["tag"].as_str(),
            Some("First" | "Second" | "Third")
        )));
        let supported = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "Supported")
            .unwrap();
        assert_eq!(supported["outbounds"], serde_json::json!(["Group"]));
    }

    #[test]
    fn compiles_direct_members_and_selections_case_insensitively() {
        let config = parse_surge_conf(
            "[Proxy]\nNode = socks5, node.example, 1080\n\
             [Proxy Group]\nGroup = select, Node, direct, DiReCt\n\
             [Rule]\nFINAL,Group",
        );
        let plan = compile_to_singbox(
            &config,
            &CompileOptions {
                selected_policies: BTreeMap::from([
                    ("Group".into(), "DiReCt".into()),
                    ("GLOBAL".into(), "direct".into()),
                ]),
                ..Default::default()
            },
        );
        let outbounds = plan.config_json["outbounds"].as_array().unwrap();
        let group = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "Group")
            .unwrap();
        let global = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "GLOBAL")
            .unwrap();
        assert_eq!(group["outbounds"], serde_json::json!(["Node", "DIRECT"]));
        assert_eq!(group["default"], "DIRECT");
        assert_eq!(global["default"], "DIRECT");
    }

    #[test]
    fn redacts_uncached_remote_rule_diagnostics() {
        let profile = "[Rule]\nRULE-SET,https://alice:secret@example.com/T9br2zJCQ85q4hJZhz3f3/remote.list?token=subscription-secret,DIRECT\n\
             DOMAIN-SET,https://example.com/sub/minitok/remote.list,DIRECT\n\
             DOMAIN-SET,https://example.com/%41pi/shortkey,DIRECT";
        let plan = compile_to_singbox(&parse_surge_conf(profile), &CompileOptions::default());
        let warning = plan.warnings.join("\n");
        assert!(warning.contains("example.com/•••/remote.list"));
        assert!(warning.contains("example.com/sub/•••/remote.list"));
        for secret in [
            "alice",
            "secret",
            "T9br2zJCQ85q4hJZhz3f3",
            "minitok",
            "shortkey",
        ] {
            assert!(!warning.contains(secret));
        }
    }

    #[test]
    fn upgrades_known_ip_dns_servers_and_preserves_other_udp_resolvers() {
        use serde_json::json;

        for address in ["223.5.5.5", "223.6.6.6", "1.12.12.12", "120.53.53.53"] {
            let config = parse_surge_conf(&format!(
                "[General]\ndns-server = 192.168.116.2, {address}\n"
            ));
            let plan = compile_to_singbox(&config, &CompileOptions::default());
            assert_eq!(
                plan.config_json["dns"]["servers"][0],
                json!({
                    "type": "https", "tag": "dns-local", "server": address,
                    "server_port": 443, "path": "/dns-query"
                })
            );
        }
        for address in ["192.168.116.2", "8.8.8.8"] {
            let config = parse_surge_conf(&format!("[General]\ndns-server = {address}\n"));
            let plan = compile_to_singbox(&config, &CompileOptions::default());
            assert_eq!(
                plan.config_json["dns"]["servers"][0],
                json!({
                    "type": "udp", "tag": "dns-local", "server": address, "server_port": 53
                })
            );
        }
    }

    #[test]
    fn compiles_remote_rule_and_domain_sets_before_resolving_geoip() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let rs_path = tmp_dir.path().join("rs-google.json");
        let srs_path = tmp_dir.path().join("geoip-cn.srs");
        std::fs::write(
            &rs_path,
            r#"{"version":3,"rules":[{"domain_suffix":["google.com"]}]}"#,
        )
        .unwrap();
        std::fs::write(&srs_path, b"dummy").unwrap();

        let conf = r#"
[Proxy]
JP-01 = ss, jp.example.org, 10023, encrypt-method=aes-128-gcm, password=secret, obfs=http, obfs-host=cdn.example.com

[Proxy Group]
Google = select, JP-01, DIRECT

[Rule]
RULE-SET,"https://example.com/Google.list",Google
DOMAIN-SET,https://example.com/Domains.list,DIRECT
GEOIP,CN,DIRECT
FINAL,Google
"#;
        let parsed = parse_surge_conf(conf);
        let mut remote_rule_sets = BTreeMap::new();
        remote_rule_sets.insert(
            "https://example.com/Google.list".to_string(),
            rs_path.clone(),
        );
        let domains_url = "https://example.com/Domains.list";
        remote_rule_sets.insert(domains_url.to_string(), rs_path.clone());

        let plan = compile_to_singbox(
            &parsed,
            &CompileOptions {
                local_geoip_cn_srs: Some(srs_path),
                remote_rule_sets,
                ..Default::default()
            },
        );

        let rules = plan.config_json["route"]["rules"].as_array().unwrap();
        let google_idx = rules
            .iter()
            .position(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("Google"))
            .expect("Google RULE-SET rule must be compiled");
        let resolve_idx = rules
            .iter()
            .position(|r| r.get("action").and_then(|v| v.as_str()) == Some("resolve"))
            .expect("resolve action must be inserted before GEOIP,CN");
        let domains_tag = crate::ruleset::ruleset_tag_for_url(domains_url);
        let domains_idx = rules
            .iter()
            .position(|rule| rule["rule_set"][0] == domains_tag)
            .expect("DOMAIN-SET must be compiled");
        assert_eq!(rules[domains_idx]["outbound"], "DIRECT");
        assert_eq!(
            rules[resolve_idx],
            serde_json::json!({
                "action": "resolve", "server": "dns-local", "strategy": "ipv4_only"
            })
        );
        let geoip_idx = rules
            .iter()
            .position(|r| {
                r.get("rule_set")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().any(|x| x == "geoip-cn"))
                    .unwrap_or(false)
            })
            .expect("geoip-cn rule must be present");

        assert!(google_idx < resolve_idx);
        assert!(domains_idx < resolve_idx);
        assert_eq!(resolve_idx + 1, geoip_idx);
    }

    #[test]
    fn warns_when_geoip_cn_is_missing_and_preserves_ipv6_resolution() {
        let config = parse_surge_conf("[General]\nipv6 = true\n[Rule]\nGEOIP,CN,DIRECT\nIP-CIDR,192.0.2.0/24,DIRECT\nFINAL,DIRECT\n");
        let plan = compile_to_singbox(&config, &CompileOptions::default());
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("L4") && warning.contains("geoip-cn.srs")));
        let route = &plan.config_json["route"];
        assert_eq!(route["default_domain_resolver"], "dns-local");
        assert!(route.get("rule_set").is_none());
        let rules = route["rules"].as_array().unwrap();
        assert_eq!(
            rules[rules.len() - 2],
            serde_json::json!({ "action": "resolve", "server": "dns-local" })
        );
        assert_eq!(rules.last().unwrap()["ip_cidr"][0], "192.0.2.0/24");
    }
}
