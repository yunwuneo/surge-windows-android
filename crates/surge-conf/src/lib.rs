pub mod ast;
pub mod mitm;
pub mod parser;
pub mod rule_engine;

pub use ast::*;
pub use mitm::{
    expand_surge_captures, MitmHostAtom, MitmHostRule, MitmHostnameMatcher, MitmPortSpec,
};
pub use parser::{
    parse_proxy_list_text, parse_sgmodule_meta, parse_surge_conf, parse_surge_conf_raw,
    redact_mitm_ca_values, redact_profile_for_export, resolve_surge_config, restore_mitm_ca_values,
    split_surge_csv, wireguard_section_name,
};
pub use rule_engine::{
    evaluate_rules, evaluate_rules_with_rulesets, normalize_eval_target, resolve_policy_chain,
    CachedRuleSet, RuleEvalInput, RuleTraceResult,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const SAMPLE_CONF: &str = r#"
#!MANAGED-CONFIG https://sub.example.com/surge.conf interval=43200 strict=true

[General]
loglevel = info
dns-server = 223.5.5.5, 1.1.1.1
http-listen = 127.0.0.1:6152

[Proxy]
HK-SS = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
JP-Trojan = trojan, jp.example.com, 443, password=pass, sni=jp.example.com
Legacy-Snell = snell, snell.example.com, 9000, psk=abc, version=4

[Proxy Group]
Proxy = select, DIRECT, HK-SS, JP-Trojan
AI = select, Proxy, JP-Trojan

[Rule]
AND,((DOMAIN-SUFFIX,googleapis.com),(DEST-PORT,443)),Proxy
DOMAIN-SUFFIX,openai.com,AI
PROCESS-NAME,Telegram.exe,Proxy
IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
FINAL,Proxy,dns-failed

[MITM]
hostname = *.example.com
"#;

    #[test]
    fn omitted_hysteria2_port_does_not_consume_a_bare_hopping_token() {
        let node = "Hop = hy2, edge.example, port-hopping=443, 8443, password=fixture";
        let local = parse_surge_conf_raw(&format!("[Proxy]\n{node}"));
        let remote = parse_proxy_list_text(node, "profile");
        for (nodes, diagnostics) in [
            (&local.proxies, &local.diagnostics),
            (&remote.proxies, &remote.diagnostics),
        ] {
            assert_eq!(nodes[0].port, 0);
            assert_eq!(nodes[0].params["port-hopping"], "443");
            assert_eq!(nodes[0].params["password"], "fixture");
            assert_eq!(diagnostics.len(), 1);
            assert!(diagnostics[0].message.contains("额外位置参数"));
        }
        let ssh = parse_surge_conf_raw(
            "[Proxy]\nSsh = ssh, example.org, 22, server-fingerprint=ssh-ed25519 YQ==, =garbage, username=fixture",
        );
        assert!(!ssh.proxies[0].params.contains_key(""));
        assert_eq!(
            ssh.proxies[0].params["server-fingerprint"],
            "ssh-ed25519 YQ==,=garbage"
        );
        assert_eq!(ssh.proxies[0].params["username"], "fixture");
    }

    #[test]
    fn module_argument_locations_cover_credentials_and_preserve_safe_metadata() {
        let module = r#"
#!name=Credentials
#!arguments=ca:ca-value, pin:pin-value, identity:id-value, peer:peer-value, encoded:blob-value, unlock:unlock-value, a:a-value, b:b-value, c:c-value, d:d-value, e:e-value, f:f-value, g:g-value, h:h-value, visible:shown
[MITM] # section comment
ca-p12 = {{{ca}}}
ca-passphrase = "{{{pin}}}"
[WireGuard Travel]
PrIvAtE-kEy = {{{identity}}}
peer = (public-key=pub, preshared-key={{{peer}}}, endpoint=peer.example:51820)
[Keystore]
Ssh = type=pem, base64={{{encoded}}}, private-key-passphrase="{{{unlock}}}"
[Proxy]
Node = anytls, example.org, 443, password="{{{a}}}:{{{b}}}", obfs-password={{{c}}}, salamander-password={{{d}}}, shadow-tls-password={{{e}}}, private-key-passphrase={{{f}}}, passphrase={{{g}}}, token={{{h}}}, sni={{{visible}}} # token={{{visible}}}
"#;
        let mut config = parse_surge_conf_raw("");
        config.apply_sgmodule_raw(module, &BTreeMap::new());
        let defaults = &config.applied_modules[0].default_arguments;
        assert!(!defaults.contains_key("ca"));
        assert!(!defaults.contains_key("pin"));
        for key in [
            "identity", "peer", "encoded", "unlock", "a", "b", "c", "d", "e", "f", "g", "h",
        ] {
            assert_eq!(defaults[key], "<redacted>", "{key}");
        }
        assert_eq!(defaults["visible"], "shown");
        assert_eq!(config.proxies[0].params["password"], "a-value:b-value");
        assert!(config.proxies[0].allow_local_keys);
        let serialized = serde_json::to_value(&config.proxies[0]).unwrap();
        assert!(serialized.get("allowLocalKeys").is_none());
        let older: ProxyNode = serde_json::from_value(serialized).unwrap();
        assert!(!older.allow_local_keys);
    }

    #[test]
    fn parses_conf_and_reports_snell_warning() {
        let cfg = parse_surge_conf(SAMPLE_CONF);
        assert_eq!(
            cfg.managed.as_ref().unwrap().url,
            "https://sub.example.com/surge.conf"
        );
        assert_eq!(cfg.proxies.len(), 3);
        assert_eq!(cfg.proxy_groups.len(), 2);
        assert_eq!(cfg.rules.len(), 5);
        assert_eq!(cfg.diagnostics.len(), 1);
        assert!(cfg.diagnostics[0].message.contains("Snell"));
    }

    #[test]
    fn applies_sgmodule_with_arguments_and_inserts_before_final() {
        let mut cfg = parse_surge_conf(SAMPLE_CONF);
        let sgmodule = r#"
#!name=YouTube Unlock
#!desc=Route YouTube via custom policy
#!arguments=policy:JP-Trojan,extra_host:*.googlevideo.com

[Rule]
DOMAIN-SUFFIX,youtube.com,{{{policy}}}

[MITM]
hostname = %APPEND% {{{extra_host}}}
"#;

        let mut overrides = BTreeMap::new();
        overrides.insert("policy".to_string(), "HK-SS".to_string());
        cfg.apply_sgmodule(sgmodule, &overrides);

        assert_eq!(cfg.applied_modules.len(), 1);
        assert_eq!(cfg.rules.len(), 6);
        assert_eq!(cfg.rules[4].pattern, "youtube.com");
        assert_eq!(cfg.rules[4].policy, "HK-SS");
        assert_eq!(cfg.rules[5].kind, RuleKind::Final);
        assert_eq!(
            cfg.mitm.hostnames,
            vec!["*.example.com".to_string(), "*.googlevideo.com".to_string()]
        );
    }

    #[test]
    fn parses_remote_options_and_keeps_modules_raw_until_resolution() {
        let mut raw = parse_surge_conf_raw(
            "\u{feff}[Proxy Group]\nMain = select, include-all-proxies=1, hidden=true, no-alert=1, update-interval=0\n\
             [Rule]\nRULE-SET,https://example.com/a.list,Main,no-resolve,UPDATE-INTERVAL=\"90\"\n\
             DOMAIN-SET,https://example.com/b.list,Main,update-interval=0\nFINAL,Main\n",
        );
        assert!(raw.proxy_groups[0].proxies.is_empty());
        assert!(raw.proxy_groups[0].include_all_proxies);
        assert!(raw.proxy_groups[0].hidden);
        assert!(raw.proxy_groups[0].no_alert);
        assert_eq!(raw.proxy_groups[0].update_interval_secs, None);
        assert!(raw.rules[0].no_resolve);
        assert_eq!(
            raw.rules[0].options,
            ["no-resolve", "UPDATE-INTERVAL=\"90\""]
        );
        assert_eq!(raw.rules[0].update_interval_secs, Some(90));
        assert_eq!(raw.rules[1].update_interval_secs, None);
        assert_eq!(raw.diagnostics.len(), 2);
        assert!(raw
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning));
        raw.apply_sgmodule_raw(
            "\u{feff}#!name=Imported\n[Proxy]\nNode = socks5, example.org, 1080\n",
            &BTreeMap::new(),
        );
        assert_eq!(raw.applied_modules[0].name, "Imported");
        assert!(raw.proxy_groups[0].proxies.is_empty());
        let resolved = resolve_surge_config(&raw, &BTreeMap::new());
        assert_eq!(resolved.proxy_groups[0].proxies, ["Node"]);

        let mut older = serde_json::to_value(&raw).unwrap();
        let group = older["proxyGroups"][0].as_object_mut().unwrap();
        for field in [
            "includeAllProxies",
            "hidden",
            "noAlert",
            "updateIntervalSecs",
        ] {
            group.remove(field);
        }
        older["rules"][0]
            .as_object_mut()
            .unwrap()
            .remove("updateIntervalSecs");
        let older: SurgeConfig = serde_json::from_value(older).unwrap();
        assert!(!older.proxy_groups[0].include_all_proxies);
        assert_eq!(older.rules[0].update_interval_secs, None);
    }

    #[test]
    fn resolves_dynamic_members_by_original_name_and_does_not_import_fallbacks() {
        let first = "https://example.com/first?token=secret";
        let later = "https://example.com/later";
        let raw = parse_surge_conf_raw(&format!(
            "[Proxy]\nNode = direct\nNode [First] = direct\n[Proxy Group]\n\
             First = select, Explicit, Explicit, policy-path={first}, policy-regex-filter=^Node$\n\
             Shared = select, policy-path={first}, policy-regex-filter=^Node$\n\
             Parent = select, include-other-group=Shared, policy-regex-filter=^Node$\n\
             Later = select, policy-path={later}, include-all-proxies=true\n\
             Invalid = select, Explicit, policy-path={later}, policy-regex-filter=[\n\
             NoSource = select, policy-regex-filter=Node\n\
             LocalPath = select, policy-path=/private/path\n\
             CycleA = select, Explicit, include-other-group=CycleB\n\
             CycleB = select, include-other-group=CycleA\n\
             Missing = select, include-other-group=Unknown\n"
        ));
        let external = BTreeMap::from([
            (first.to_string(), parse_proxy_list_text("Node = socks5, first.example, 1080\nNode = socks5, ignored.example, 1080\nGLOBAL = direct\nShared = direct", "first").proxies),
            (later.to_string(), parse_proxy_list_text("Node = socks5, later.example, 1080", "later").proxies),
        ]);
        let result = resolve_surge_config(&raw, &external);
        let members = |name| {
            result
                .proxy_groups
                .iter()
                .find(|group| group.name == name)
                .unwrap()
                .proxies
                .as_slice()
        };
        assert_eq!(members("First"), ["Explicit", "Node [First] #2"]);
        assert_eq!(members("Shared"), ["Node [First] #2"]);
        assert_eq!(members("Parent"), ["Node [First] #2"]);
        assert_eq!(members("Later"), ["Node [Later]", "Node", "Node [First]"]);
        assert_eq!(members("Invalid"), ["Explicit"]);
        assert_eq!(members("NoSource"), ["DIRECT"]);
        assert_eq!(members("LocalPath"), ["DIRECT"]);
        assert_eq!(members("CycleA"), ["Explicit"]);
        assert_eq!(members("CycleB"), ["DIRECT"]);
        assert_eq!(members("Missing"), ["DIRECT"]);
        assert_eq!(result.proxies.len(), 5);
        assert_eq!(result.proxies[2].server, "first.example");
        assert_eq!(result.proxies[3].name, "Shared [First]");
        let diagnostics = serde_json::to_string(&result.diagnostics).unwrap();
        for warning in [
            "重名",
            "保留名称",
            "别名",
            "循环",
            "不存在",
            "HTTP(S)",
            "无效",
            "未配置动态",
        ] {
            assert!(diagnostics.contains(warning), "{warning}");
        }
        assert!(!diagnostics.contains("secret"));
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            serde_json::to_value(resolve_surge_config(&result, &external)).unwrap()
        );
    }

    #[test]
    fn reresolves_external_members_without_retaining_old_members_or_fallbacks() {
        let url = "https://example.com/nodes";
        let raw = parse_surge_conf_raw(&format!(
            "[Proxy Group]\nOuter = select, include-other-group=Middle\n\
             Middle = select, include-other-group=Inner\n\
             Inner = select, policy-path={url}"
        ));
        let mut resolved = raw.clone();
        for (body, names, member) in [
            ("", vec![], "DIRECT"),
            ("A = socks5, a.example, 1080", vec!["A"], "A"),
            ("B = socks5, b.example, 1080", vec!["B"], "B"),
            ("", vec![], "DIRECT"),
        ] {
            let nodes = parse_proxy_list_text(body, "subscription").proxies;
            let sources = BTreeMap::from([(url.to_owned(), nodes)]);
            resolved = resolve_surge_config(&resolved, &sources);
            assert_eq!(
                resolved
                    .proxies
                    .iter()
                    .map(|node| node.name.as_str())
                    .collect::<Vec<_>>(),
                names
            );
            assert!(resolved
                .proxy_groups
                .iter()
                .all(|group| group.proxies == [member]));
            assert_eq!(
                serde_json::to_value(&resolved).unwrap(),
                serde_json::to_value(resolve_surge_config(&raw, &sources)).unwrap()
            );
        }
    }

    #[test]
    fn parses_plain_proxy_lists_with_bom_and_inline_comments() {
        let result = parse_proxy_list_text(
            concat!(
                "\u{feff}// heading\r\n",
                r#"Edge = trojan, edge.example, 443, password="a\" # inside" # outside"#,
                "\r\n",
                "Office = socks5, office.example, 1080 ; comment\r\n",
                "Home = direct // comment\r\n"
            ),
            "subscription",
        );
        assert!(result.diagnostics.is_empty());
        assert_eq!(result.proxies[0].params["password"], r#"a\" # inside"#);
        assert_eq!(result.proxies[1].port, 1080);
        assert_eq!(result.proxies[2].protocol, ProxyProtocol::Direct);
    }

    #[test]
    fn parses_vless_and_preserves_quoted_and_padded_parameters() {
        let line = r#"Node = vless, [2001:db8::1], 443, username=" a ", reality-public-key=fixture=, ws-headers="(Host: example.test|X-Test: a=b)", alpn="h2,http/1.1""#;
        let profile = parse_surge_conf_raw(&format!("[Proxy]\n{line}"));
        assert!(profile.diagnostics.is_empty());
        let node = &profile.proxies[0];
        assert_eq!(node.protocol, ProxyProtocol::Vless);
        assert_eq!(node.protocol.label(), "VLESS");
        assert_eq!(serde_json::to_value(&node.protocol).unwrap(), "vless");
        assert_eq!(node.params["username"], " a ");
        assert_eq!(node.params["reality-public-key"], "fixture=");
        assert_eq!(
            node.params["ws-headers"],
            "(Host: example.test|X-Test: a=b)"
        );
        assert_eq!(node.params["alpn"], "h2,http/1.1");

        let list = parse_proxy_list_text(line, "subscription");
        assert!(list.diagnostics.is_empty());
        assert_eq!(list.proxies[0].protocol, ProxyProtocol::Vless);
        let invalid = parse_proxy_list_text(
            "BadAddress = vless, example.test/private-marker, 443\nBadPort = vless, example.test, 0",
            "subscription",
        );
        assert!(invalid.proxies.is_empty());
        assert!(invalid
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("private-marker")));
    }

    #[test]
    fn vless_extra_positionals_are_warned_about_without_echoing_values() {
        let line = "Node = vless, example.test, 443, username=private-id, alpn=h2,private-extra";
        let profile = parse_surge_conf_raw(&format!("[Proxy]\n{line}"));
        let list = parse_proxy_list_text(line, "subscription");
        for diagnostics in [&profile.diagnostics, &list.diagnostics] {
            assert_eq!(diagnostics.len(), 1);
            let warning = &diagnostics[0];
            assert_eq!(warning.severity, DiagnosticSeverity::Warning);
            assert!(warning.message.contains("alpn"));
            assert!(warning.message.contains("Node"));
            assert!(!warning.message.contains("private"));
        }
        assert_eq!(profile.proxies[0].params["alpn"], "h2");
        assert_eq!(list.proxies[0].params["alpn"], "h2");
    }

    #[test]
    fn parses_wireguard_and_keystore_with_secret_fields_redacted() {
        let mut config = parse_surge_conf_raw(
            r#"[WireGuard  Travel.Link ]
private-key = private-key-fixture=
self-ip = 192.0.2.1
self-ip-v6 = 2001:db8::1
dns-server = 192.0.2.53, 192.0.2.54 2001:db8::53
mtu = 1400
prefer-ipv6 = true
peer = (public-key = public-fixture=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = [2001:db8::2]:51820, preshared-key = psk-fixture=, keepalive = 25, client-id = 1/2/3)
peer = (public-key = other-fixture=, endpoint = peer.example:51820)
[Keystore]
Key = type=openssh-private-key, base64=key-base64-fixture==, passphrase="keystore-passphrase-fixture"
"#,
        );
        assert!(config.diagnostics.is_empty(), "{:?}", config.diagnostics);
        let section = &config.wireguard_sections["travel.link"];
        assert_eq!(section.section_name, "Travel.Link");
        assert_eq!(section.source, "profile");
        assert_eq!(section.line_number, 1);
        assert_eq!(section.private_key.as_deref(), Some("private-key-fixture="));
        assert_eq!(section.self_ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(section.self_ip_v6.as_deref(), Some("2001:db8::1"));
        assert_eq!(
            section.dns_server,
            ["192.0.2.53", "192.0.2.54", "2001:db8::53"]
        );
        assert_eq!(section.mtu, Some(1400));
        assert_eq!(section.prefer_ipv6, Some(true));
        assert_eq!(section.peers.len(), 2);
        let peer = &section.peers[0];
        assert_eq!(peer.public_key, "public-fixture=");
        assert_eq!(peer.allowed_ips, ["0.0.0.0/0", "::/0"]);
        assert_eq!(peer.endpoint, "[2001:db8::2]:51820");
        assert_eq!(peer.preshared_key.as_deref(), Some("psk-fixture="));
        assert_eq!(peer.keepalive, Some(25));
        assert_eq!(peer.client_id.as_deref(), Some("1/2/3"));
        assert_eq!(config.keystores["key"].kind, "openssh-private-key");
        assert_eq!(config.keystores["key"].base64, "key-base64-fixture==");

        for view in [
            format!("{config:?}"),
            serde_json::to_string(&config).unwrap(),
        ] {
            for secret in [
                "private-key-fixture",
                "psk-fixture",
                "key-base64-fixture",
                "keystore-passphrase-fixture",
            ] {
                assert!(!view.contains(secret));
            }
        }
        config.apply_sgmodule_raw(
            "#!name=Override\n[wIREgUARD travel.link]\npeer = (public-key=replace-fixture=, endpoint=example.test:1000)\n[Keystore]\nkEY = type=openssh-private-key, base64=replaced==",
            &BTreeMap::new(),
        );
        let section = &config.wireguard_sections["travel.link"];
        assert_eq!(section.source, "module:Override");
        assert!(section.private_key.is_none());
        assert_eq!(section.peers.len(), 1);
        assert_eq!(section.peers[0].public_key, "replace-fixture=");
        assert_eq!(config.keystores["key"].source, "module:Override");
        assert_eq!(config.keystores["key"].base64, "replaced==");
        assert!(wireguard_section_name("WireGuard ").is_none());
        assert!(wireguard_section_name("WireGuard bad\u{7f}name").is_none());

        let mut old = serde_json::to_value(&config).unwrap();
        let fields = old.as_object_mut().unwrap();
        fields.remove("wireguardSections");
        fields.remove("keystores");
        let restored: SurgeConfig = serde_json::from_value(old).unwrap();
        assert!(restored.wireguard_sections.is_empty());
        assert!(restored.keystores.is_empty());
    }

    #[test]
    fn parses_new_protocols_and_checks_remote_hopping_ports() {
        let items = r#"Shadow = shadow-tls, edge.example, 443
SSH = ssh, ssh.example, 22
Omitted = hy2, edge.example, port-hopping="443,20000-50000"
Zero = hysteria2, edge.example, 0, port-hopping=443;8443
Extra = hy2, edge.example, 443, port-hopping=443,private-extra
BadText = hy2, edge.example, private-port, port-hopping=443
BadRange = hy2, edge.example, 70000, port-hopping=443
BadHost = hy2, edge.example:123, 0, port-hopping=443
ZeroNoHop = hy2, edge.example, 0
Old = snell, edge.example, 443"#;
        let profile = parse_surge_conf_raw(&format!("[Proxy]\n{items}"));
        for bad in ["BadText", "BadRange"] {
            assert!(!profile.proxies.iter().any(|node| node.name == bad));
        }
        assert!(profile
            .diagnostics
            .iter()
            .any(|d| d.message.contains("暂未启用 Snell")));
        let list = parse_proxy_list_text(items, "subscription");
        assert_eq!(
            list.proxies
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["Shadow", "SSH", "Omitted", "Zero", "Extra", "Old"]
        );
        for (node, label, json) in [
            (&list.proxies[0], "ShadowTLS", "shadowtls"),
            (&list.proxies[1], "SSH", "ssh"),
        ] {
            assert_eq!(node.protocol.label(), label);
            assert_eq!(serde_json::to_value(&node.protocol).unwrap(), json);
        }
        assert_eq!(list.proxies[2].port, 0);
        assert_eq!(list.proxies[2].params["port-hopping"], "443,20000-50000");
        assert_eq!(list.proxies[3].port, 0);
        assert!(list
            .diagnostics
            .iter()
            .any(|d| d.message.contains("port-hopping")));
        for diagnostic in profile.diagnostics.iter().chain(&list.diagnostics) {
            assert!(!diagnostic.message.contains("private-"));
        }
    }

    #[test]
    fn proxy_list_rejects_foreign_formats_and_redacts_invalid_lines() {
        for (body, expected) in [
            (
                "<!DOCTYPE html>\n<html>\nFake = socks5, example.org, 1080",
                "HTML",
            ),
            ("Fake = direct\n<?xml version=\"1.0\"?>", "XML"),
            ("<catalog>\nFake = direct", "XML"),
            ("[{\"Simulated\":\"socks5, example.org, 1080\"}]", "JSON"),
            ("{}\nFake = direct", "JSON"),
            ("---\nproxies:\nFake = direct", "Clash YAML"),
            ("\"proxies\": |\n  Fake = direct", "Clash YAML"),
            ("payload: |\n  Fake = direct", "Clash YAML"),
            ("dG9rZW4=\n", "Base64"),
        ] {
            let result = parse_proxy_list_text(body, "subscription");
            assert!(result.proxies.is_empty());
            assert_eq!(result.diagnostics[0].severity, DiagnosticSeverity::Error);
            assert!(result.diagnostics[0].message.contains(expected));
        }
        let result = parse_proxy_list_text(
            "\u{feff}[General]\nFake = direct\n[Proxy]\n\
             Valid = socks5, example.org, 1080, password=node-credential\n\
             Legacy = ssh, example.org, 22, password=private-credential\n\
             Garbage = unknown, example.org, 1080, uuid=private-uuid\n\
             Empty = trojan, , 443, password=private-password\n\
             = ss, example.org, 1\nZero = http, example.org, 0\n\
             source-secret-without-equals\n[Rule]\nOther = direct\n",
            "subscription",
        );
        assert_eq!(
            result
                .proxies
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["Valid", "Legacy"]
        );
        assert_eq!(result.proxies[1].protocol, ProxyProtocol::Ssh);
        let diagnostics = serde_json::to_string(&result.diagnostics).unwrap();
        for secret in [
            "private-credential",
            "private-uuid",
            "private-password",
            "source-secret",
        ] {
            assert!(!diagnostics.contains(secret));
        }
    }

    #[test]
    fn malformed_profile_diagnostics_omit_original_lines() {
        let config = parse_surge_conf_raw(
            "[Proxy]\nproxy-private\n[Proxy Group]\ngroup-private\n[Rule]\nrule-private\nRULE-SET,https://example.com/rules?token=subscription-private",
        );
        assert_eq!(
            config
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.line_number)
                .collect::<Vec<_>>(),
            [2, 4, 6, 7]
        );
        let diagnostics = serde_json::to_string(&config.diagnostics).unwrap();
        for secret in [
            "proxy-private",
            "group-private",
            "rule-private",
            "subscription-private",
        ] {
            assert!(!diagnostics.contains(secret));
        }
    }

    #[test]
    fn evaluates_logical_domain_ip_and_process_rules() {
        let cfg = parse_surge_conf(SAMPLE_CONF);
        let mut selections = BTreeMap::new();
        selections.insert("AI".to_string(), "JP-Trojan".to_string());
        selections.insert("Proxy".to_string(), "HK-SS".to_string());

        let ai_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "https://api.openai.com/v1/responses".to_string(),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(ai_trace.matched_rule.unwrap().pattern, "openai.com");
        assert_eq!(ai_trace.policy_chain, vec!["AI", "JP-Trojan"]);
        assert_eq!(ai_trace.final_leaf_policy, "JP-Trojan");

        let and_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "storage.googleapis.com:443".to_string(),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(and_trace.matched_rule.unwrap().kind, RuleKind::And);
        assert_eq!(and_trace.final_leaf_policy, "HK-SS");

        let proc_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "149.154.167.50:443".to_string(),
                process_path: Some(
                    r"C:\Users\zewen\AppData\Roaming\Telegram Desktop\Telegram.exe".to_string(),
                ),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(proc_trace.matched_rule.unwrap().kind, RuleKind::ProcessName);
        assert_eq!(proc_trace.final_leaf_policy, "HK-SS");
    }

    #[test]
    fn evaluates_each_cached_ruleset_matcher_and_preserves_surge_lines() {
        let rules_url = "https://example.com/rules.list";
        let domains_url = "https://example.com/domains.list";
        let config = parse_surge_conf(&format!(
            "[Rule]\nDOMAIN,override.example,DIRECT\nRULE-SET,{rules_url},Rules\nDOMAIN-SET,{domains_url},Domains\nFINAL,DIRECT\n"
        ));
        let rulesets = BTreeMap::from([
            (
                rules_url.to_string(),
                CachedRuleSet {
                    domains: ["exact.example".into(), "override.example".into()].into(),
                    domain_suffixes: ["suffix.example".into()].into(),
                    domain_keywords: vec!["marker".into()],
                    ip_cidrs: vec![
                        "203.0.113.0/24".parse().unwrap(),
                        "2001:db8::/32".parse().unwrap(),
                    ],
                    process_names: vec!["Client.exe".into()],
                    package_names: Vec::new(),
                },
            ),
            (
                domains_url.to_string(),
                CachedRuleSet::new(
                    vec!["Domain-Set.Example".into()],
                    vec![" .Sub.Example".into()],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                ),
            ),
        ]);
        let selections = BTreeMap::new();
        for (host, resolved_ip, process_path, line, kind) in [
            ("override.example", None, None, 2, RuleKind::Domain),
            (
                "https://EXACT.example./path",
                None,
                None,
                3,
                RuleKind::RuleSet,
            ),
            ("child.suffix.example", None, None, 3, RuleKind::RuleSet),
            ("has-MARKER.example", None, None, 3, RuleKind::RuleSet),
            (
                "unknown.example",
                Some("203.0.113.5"),
                None,
                3,
                RuleKind::RuleSet,
            ),
            ("2001:db8::1", None, None, 3, RuleKind::RuleSet),
            (
                "unknown.example",
                None,
                Some(r"C:\Apps\client.EXE"),
                3,
                RuleKind::RuleSet,
            ),
            ("domain-set.example", None, None, 4, RuleKind::DomainSet),
            ("child.sub.example", None, None, 4, RuleKind::DomainSet),
            ("notsuffix.example", None, None, 5, RuleKind::Final),
        ] {
            let input = RuleEvalInput {
                url_or_host: host.into(),
                resolved_ip: resolved_ip.map(str::to_string),
                process_path: process_path.map(str::to_string),
                ..Default::default()
            };
            let result = evaluate_rules_with_rulesets(&config, &input, &selections, &rulesets);
            let matched = result.matched_rule.unwrap();
            assert_eq!((matched.line_number, matched.kind), (line, kind), "{host}");
        }
        let input = RuleEvalInput {
            url_or_host: "exact.example".into(),
            ..Default::default()
        };
        assert_eq!(
            evaluate_rules(&config, &input, &selections)
                .matched_rule
                .unwrap()
                .line_number,
            5
        );
    }

    #[test]
    fn redacts_nested_brace_chained_and_cross_syntax_module_arguments() {
        let module = "\
#!name=SecretChain
#!arguments=a:{{{b}}}, b:chained-secret, c:brace-secret, kv:password=inline-secret
[Proxy]
N1 = trojan, edge.example, 443, password={{{a}}}
N2 = trojan, edge.example, 443, password={{{{c}}}}
N3 = trojan, edge.example, 443, {{{kv}}}
";
        let mut config = parse_surge_conf_raw("[General]\n");
        config.apply_sgmodule_raw(module, &BTreeMap::new());
        let applied = &config.applied_modules[0].default_arguments;
        for key in ["a", "b", "c", "kv"] {
            assert_eq!(
                applied.get(key).map(String::as_str),
                Some("<redacted>"),
                "expected argument `{key}` to be redacted, got {:?}",
                applied
            );
        }
    }

    #[test]
    fn export_redaction_strips_all_credential_vectors_including_commented_headers() {
        let raw = "\
#!MANAGED-CONFIG https://subuser:subpass@sub.example.com/profile.conf?token=SUPERTOK&auth=AUTHVAL&keep=1#secret=FRAGSEC
[General]
loglevel = info

[Proxy] # prod
SS1 = custom, 1.2.3.4, 8388, aes-256-gcm, SS_POS_SECRET, http://dl.example.com/ss.module
HTTP1 = http, 1.2.3.5, 8080, HTTP_USER_SEC, HTTP_PASS_SEC, tls=true
SOCKS1 = socks5-tls, 1.2.3.6, 1080, SOCKS_USER_SEC, SOCKS_PASS_SEC
Trojan1 = trojan, 1.2.3.7, 443, password=TROJAN_PW_SEC, sni=edge.example.com

[Proxy Group] # groups
Sub = select, policy-path=https://u1:p1@sub.example.com/nodes?api_key=POLICY_KEY_SEC&flag=ok

[WireGuard Office] # wg
private-key = WG_PRIV_KEY_SEC=
self-ip = 10.0.0.2
peer = (public-key = PUBKEY_KEEP, allowed-ips = \"0.0.0.0/0\", endpoint = 203.0.113.1:51820, preshared-key = WG_PSK_SEC=)

[Keystore] # k
client-cert = type=pkcs12, base64=PKCS12_B64_SEC, private-key-passphrase=P12_PASSPHRASE_SEC, passphrase=ALT_PASS_SEC

[Rule] # rules
RULE-SET,https://ruser:rpass@rules.example.com/list?token=RULE_TOK_SEC,DIRECT
DOMAIN-SET,https://rules.example.com/dom?sig=DOM_SIG_SEC,DIRECT
AND,((DOMAIN-SET,https://rules.example.com/nested?secret=NEST_SEC),(DEST-PORT,443)),DIRECT
FINAL,DIRECT

[Header Rewrite] # headers
http-request ^https://api\\.example\\.com header-replace Authorization \"Bearer HEADER_AUTH_SEC\"
http-request ^https://api\\.example\\.com header-add Cookie \"sid=COOKIE_SEC\"
http-request ^https://api\\.example\\.com header-replace X-Api-Key API_KEY_HDR_SEC
http-request ^https://api\\.example\\.com header-add X-Trace-Id keep-trace-123

[Script] # scripts
s1 = type=http-request, pattern=.*, script-path=https://suser:spass@js.example.com/a.js?access_token=SCRIPT_TOK_SEC
";
        let redacted = redact_profile_for_export(raw);
        for leaked in [
            "subuser",
            "subpass",
            "SUPERTOK",
            "AUTHVAL",
            "FRAGSEC",
            "SS_POS_SECRET",
            "HTTP_USER_SEC",
            "HTTP_PASS_SEC",
            "SOCKS_USER_SEC",
            "SOCKS_PASS_SEC",
            "TROJAN_PW_SEC",
            "u1:p1",
            "POLICY_KEY_SEC",
            "WG_PRIV_KEY_SEC",
            "WG_PSK_SEC",
            "PKCS12_B64_SEC",
            "P12_PASSPHRASE_SEC",
            "ALT_PASS_SEC",
            "ruser",
            "rpass",
            "RULE_TOK_SEC",
            "DOM_SIG_SEC",
            "NEST_SEC",
            "HEADER_AUTH_SEC",
            "COOKIE_SEC",
            "API_KEY_HDR_SEC",
            "suser",
            "spass",
            "SCRIPT_TOK_SEC",
        ] {
            assert!(
                !redacted.contains(leaked),
                "export redaction leaked `{leaked}`:\n{redacted}"
            );
        }
        // Non-sensitive values must remain intact for usability.
        assert!(redacted.contains("PUBKEY_KEEP"), "{redacted}");
        assert!(redacted.contains("keep=1"), "{redacted}");
        assert!(redacted.contains("keep-trace-123"), "{redacted}");
        assert!(redacted.contains("sni=edge.example.com"), "{redacted}");
        assert!(redacted.contains("<redacted>"), "{redacted}");
    }

    #[test]
    fn redact_profile_export_redacts_uppercase_and_mixed_case_embedded_urls() {
        let raw = r#"
[Rule]
AND,((RULE-SET,HTTPS://upperu:upperp@sub.example.com/list?token=UP_TOK_1&keep=yes),(DOMAIN-SUFFIX,example.com)),DIRECT
OR,((DOMAIN-SET,HtTp://mixu:mixp@sub.example.com/dom?sig=MIX_SIG_2),(PROTOCOL,TCP)),DIRECT
FINAL,DIRECT
"#;
        let redacted = redact_profile_for_export(raw);
        for secret in ["upperu", "upperp", "UP_TOK_1", "mixu", "mixp", "MIX_SIG_2"] {
            assert!(
                !redacted.contains(secret),
                "case-insensitive URL redaction leaked `{secret}`:\n{redacted}"
            );
        }
        assert!(redacted.contains("keep=yes"), "{redacted}");
        assert!(redacted.contains("<redacted>"), "{redacted}");
    }

    #[test]
    fn mitm_hostname_matcher_canonicalizes_ipv4_mapped_and_rejects_unspecified() {
        let matcher = MitmHostnameMatcher::new(
            &[
                "*".to_owned(),
                "-192.168.1.2:0".to_owned(),
                "-[::ffff:10.20.30.40]:0".to_owned(),
            ],
            true,
        );
        for blocked in [
            "0.0.0.0",
            "::",
            "[::]",
            "::ffff:0.0.0.0",
            "[::ffff:0.0.0.0]",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "192.168.1.2",
            "::ffff:192.168.1.2",
            "[::ffff:192.168.1.2]",
            "10.20.30.40",
            "::ffff:10.20.30.40",
        ] {
            assert!(
                !matcher.matches(blocked, 443),
                "{blocked} must be excluded from MITM"
            );
            assert!(
                !matcher.allows_plaintext(blocked, 8443),
                "{blocked} must be excluded from plaintext MITM"
            );
        }
        assert!(matcher.matches("93.184.216.34", 443));
        assert!(matcher.matches("api.example.com", 443));
    }
}
