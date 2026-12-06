use regex::Regex;
use std::collections::BTreeMap;
use surge_conf::{
    expand_surge_captures, parse_surge_conf, resolve_surge_config, DiagnosticSeverity,
    HeaderRewriteAction, HeaderRewriteScope, MapLocalDataType, MitmHostAtom, MitmHostnameMatcher,
    MitmPortSpec, ScriptEntry, ScriptKind, SurgeConfig, UrlRewriteMode,
};

#[test]
fn parses_mitm_settings_without_serializing_or_logging_ca_secrets() {
    let config = parse_surge_conf(
        "[MITM]\nenable=false\nh2=1\ntcp-connection=true\nskip-server-cert-verify=true\n\
         ca-p12=private-p12\nca-passphrase=private-passphrase\nhostname=*.example.com, -excluded.example.com",
    );
    let mitm = &config.mitm;
    assert!(!mitm.enable);
    assert!(mitm.h2 && mitm.tcp_connection && mitm.skip_server_cert_verify);
    assert!(mitm.has_ca_p12 && mitm.has_ca_passphrase);
    assert_eq!(mitm.ca_p12.as_deref(), Some("private-p12"));
    assert_eq!(mitm.ca_passphrase.as_deref(), Some("private-passphrase"));
    assert_eq!(config.diagnostics.len(), 1);
    assert_eq!(config.diagnostics[0].severity, DiagnosticSeverity::Info);
    assert!(config.diagnostics[0].message.contains("Root CA"));
    let snapshot = serde_json::to_value(&config).unwrap();
    assert_eq!(snapshot["mitm"]["hasCaP12"], true);
    assert!(snapshot["mitm"].get("caP12").is_none());
    assert!(snapshot["mitm"].get("caPassphrase").is_none());
    assert!(!snapshot.to_string().contains("private-"));
    assert!(!format!("{config:?}").contains("private-"));

    let mut old = snapshot;
    old.as_object_mut().unwrap().remove("headerRewrites");
    old.as_object_mut().unwrap().remove("mapLocals");
    old["mitm"].as_object_mut().unwrap().remove("enable");
    let restored: SurgeConfig = serde_json::from_value(old).unwrap();
    assert!(restored.mitm.enable);
    assert!(restored.header_rewrites.is_empty() && restored.map_locals.is_empty());
}

#[test]
fn module_ca_arguments_are_used_without_leaving_defaults_in_the_serialized_config() {
    let mut config = SurgeConfig::default();
    config.apply_sgmodule(
        "#!arguments=blob:private-blob, password:private-pass, host:public.example\n\
         #!arguments-desc=Imported certificate\n[MITM]\nca-p12={{{blob}}}\n\
         ca-passphrase={{{password}}}\nhostname={{{host}}}",
        &BTreeMap::new(),
    );
    assert_eq!(config.mitm.ca_p12.as_deref(), Some("private-blob"));
    assert_eq!(config.mitm.ca_passphrase.as_deref(), Some("private-pass"));
    let wire = serde_json::to_value(&config).unwrap();
    assert_eq!(
        wire["appliedModules"][0]["argumentsDesc"],
        "Imported certificate"
    );
    assert_eq!(
        wire["appliedModules"][0]["defaultArguments"],
        serde_json::json!({"host": "public.example"})
    );
    assert!(!wire.to_string().contains("private-"));
}

#[test]
fn parses_nine_rewrite_modes_and_surge_capture_expansion() {
    let config = parse_surge_conf(
        r#"[URL Rewrite]
"^https://one.example/(a b)" "https://two.example/$1 tail" header
^https://one.example/(a) https://two.example/$1foo 302
^https://one.example/permanent /destination 307
^https://one.example/reject reject
^https://one.example/empty reject-200
^https://one.example/img - reject-img
^https://one.example/dict reject-dict
^https://one.example/array reject-array
^https://one.example/gif reject-tinygif
^https://one.example/default https://two.example/path
"#,
    );
    assert!(config.diagnostics.is_empty());
    assert_eq!(config.url_rewrites.len(), 10);
    let modes = config
        .url_rewrites
        .iter()
        .map(|entry| entry.mode.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        modes,
        [
            "header",
            "302",
            "307",
            "reject",
            "reject-200",
            "reject-img",
            "reject-dict",
            "reject-array",
            "reject-tinygif",
            "header"
        ]
    );
    for keyword in modes {
        let mode = UrlRewriteMode::from_keyword(keyword).unwrap();
        assert_eq!(serde_json::to_value(mode).unwrap(), keyword);
    }
    assert_eq!(config.url_rewrites[0].pattern, "^https://one.example/(a b)");
    assert_eq!(
        config.url_rewrites[0].replacement,
        "https://two.example/$1 tail"
    );
    assert_eq!(config.url_rewrites[6].replacement, "-");
    assert_eq!(
        config.url_rewrites[9].replacement,
        "https://two.example/path"
    );

    let pattern = Regex::new(r"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)?").unwrap();
    let groups = pattern.captures("abcdefghij").unwrap();
    assert_eq!(
        expand_surge_captures("$1foo/$0/$10/${10}/${11}/${99}/$$/${x}/$é/$", &groups),
        "afoo/abcdefghij/a0/j///$/${x}/$é/$"
    );
}

#[test]
fn parses_header_rewrites_map_local_and_script_variants() {
    let config = parse_surge_conf(
        r#"[Header Rewrite]
^https://one.example header-add X-Example an unquoted value
http-response "https://one.example/ (x)" header-replace-regex X-Example "^(one two)$" "$1 suffix"
http-request . header-replace X-Example an  exact  tail
http-response . header-del X-Delete
[Map Local]
"^https://one.example/ quoted" data-type=text data="say \"hello\"" status-code=202 header="X-Test: A B|Set-Cookie: test=a:b"
/data data-type=base64 data=YQ==
/gif data-type=tiny-gif
/file data-type=file data="private path"
/invalid status-code=199
[Script]
Modern = type=http-response, pattern="^https://one.example/", script-path="https://user:private-path@one.example/s.js", requires-body=true, max-size=1024, timeout=2, argument="private-argument, two", debug=1, binary-body-mode=true, script-update-interval=100, enabled=false
Legacy = http-request, ^https://one.example/?query=value, script-path=https://one.example/old.js
Other = type=cron, pattern="*/10 * * * *", script-path=https://user:private-other@one.example/cron.js
Custom = type=custom-type
Bad = script-path=https://user:private-bad@one.example/bad.js
"#,
    );
    assert_eq!(config.header_rewrites.len(), 4);
    assert_eq!(
        config.header_rewrites[0].scope,
        HeaderRewriteScope::HttpRequest
    );
    assert_eq!(
        config.header_rewrites[0].value.as_deref(),
        Some("an unquoted value")
    );
    assert_eq!(
        config.header_rewrites[1].scope,
        HeaderRewriteScope::HttpResponse
    );
    assert_eq!(
        config.header_rewrites[1].action,
        HeaderRewriteAction::HeaderReplaceRegex
    );
    assert_eq!(
        config.header_rewrites[1].value_regex.as_deref(),
        Some("^(one two)$")
    );
    assert_eq!(
        config.header_rewrites[2].value.as_deref(),
        Some("an  exact  tail")
    );
    assert!(config.header_rewrites[3].value.is_none());
    assert_eq!(config.map_locals.len(), 4);
    assert_eq!(config.map_locals[0].data, "say \"hello\"");
    assert_eq!(config.map_locals[0].status_code, 202);
    assert_eq!(
        config.map_locals[0].headers,
        [
            ("X-Test".into(), "A B".into()),
            ("Set-Cookie".into(), "test=a:b".into())
        ]
    );
    assert_eq!(config.map_locals[1].data_type, MapLocalDataType::Base64);
    assert_eq!(config.map_locals[2].status_code, 200);
    assert_eq!(config.map_locals[3].data_type, MapLocalDataType::File);
    assert_eq!(config.scripts.len(), 4);
    let modern = &config.scripts[0];
    assert_eq!(modern.kind, ScriptKind::HttpResponse);
    assert_eq!(modern.script_type, "http-response");
    assert_eq!(modern.max_size, Some(1024));
    assert_eq!(modern.timeout_secs, Some(2));
    assert_eq!(modern.argument.as_deref(), Some("private-argument, two"));
    assert_eq!(modern.script_update_interval_secs, Some(100));
    assert!(modern.requires_body && modern.binary_body_mode && modern.debug && !modern.enabled);
    assert_eq!(
        config.scripts[1].pattern.as_deref(),
        Some("^https://one.example/?query=value")
    );
    assert!(config.scripts[1].enabled);
    assert_eq!(config.scripts[2].kind, ScriptKind::Cron);
    assert_eq!(
        config.scripts[3].kind,
        ScriptKind::Unsupported("custom-type".into())
    );
    assert_eq!(
        serde_json::to_value(&config.scripts[3].kind).unwrap(),
        "custom-type"
    );
    let diagnostics = serde_json::to_string(&config.diagnostics).unwrap();
    assert_eq!(config.diagnostics.len(), 5);
    assert!(diagnostics.contains("Phase 2B") && diagnostics.contains("200..=599"));
    assert!(!diagnostics.contains("private-"));

    let old: ScriptEntry =
        serde_json::from_value(serde_json::json!({"scriptType":"type=http-request"})).unwrap();
    assert!(old.enabled);
    assert_eq!(old.effective_kind(), ScriptKind::HttpRequest);
}

#[test]
fn module_precedence_is_ordered_and_scripts_override_by_name() {
    let mut config = parse_surge_conf(
        "[MITM]\nhostname=base.example\n[URL Rewrite]\nbase reject\n[Map Local]\nbase data=base\n\
         [Header Rewrite]\nbase header-del X-Base\n[Script]\nSame = http-request, base, script-path=a\nSame = http-response, newer, script-path=b",
    );
    assert_eq!(config.scripts.len(), 1);
    assert_eq!(config.scripts[0].pattern.as_deref(), Some("newer"));
    config.apply_sgmodule(
        r#"#!name=First
#!arguments=domain:default.example
#!arguments-desc=domain: Override the base hostname
[MITM]
hostname=%INSERT% {{{domain}}}
[URL Rewrite]
module-one reject
module-two reject
[Map Local]
module-one data=module
module-two data=module
[Header Rewrite]
module-one header-add X-Module value
[Script]
Same = type=http-request, pattern=module, script-path=c
"#,
        &BTreeMap::from([("domain".into(), "override.example".into())]),
    );
    config.apply_sgmodule_raw("#!name=Second\n[MITM]\nhostname=%APPEND% last.example\n[URL Rewrite]\nlast reject\n[Map Local]\nlast\n[Header Rewrite]\nlast header-del X-None", &BTreeMap::new());
    let config = resolve_surge_config(&config, &BTreeMap::new());
    assert_eq!(
        config.applied_modules[0].arguments_desc.as_deref(),
        Some("domain: Override the base hostname")
    );
    assert_eq!(
        config.mitm.hostnames,
        ["override.example", "base.example", "last.example"]
    );
    assert_eq!(
        config
            .url_rewrites
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect::<Vec<_>>(),
        ["module-one", "module-two", "last", "base"]
    );
    assert_eq!(
        config
            .map_locals
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect::<Vec<_>>(),
        ["module-one", "module-two", "last", "base"]
    );
    assert_eq!(
        config
            .header_rewrites
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect::<Vec<_>>(),
        ["base", "module-one", "last"]
    );
    assert_eq!(config.scripts.len(), 1);
    assert_eq!(config.scripts[0].source, "module:First");
    assert_eq!(config.scripts[0].pattern.as_deref(), Some("module"));
}

#[test]
fn matcher_enforces_deny_overrides_loopback_and_port_rules() {
    let patterns = [
        "*.example.com",
        "cache?.example.net:1234",
        "exact.example.net:0",
        "[2001:db8::1]:8443",
        "-excluded.example.com",
        "-secret.example.com:0",
    ]
    .map(str::to_string);
    let matcher = MitmHostnameMatcher::new(&patterns, false);
    for (host, port) in [
        ("A.B.Example.COM.", 443),
        ("x.example.com", 80),
        ("cache1.example.net", 1234),
        ("exact.example.net", 1234),
        ("[2001:DB8::1]", 8443),
    ] {
        assert!(matcher.matches(host, port), "{host}:{port}");
    }
    for (host, port) in [
        ("example.com", 443),
        ("badexample.com", 80),
        ("excluded.example.com", 443),
        ("secret.example.com", 80),
        ("x.example.com", 8443),
        ("cache11.example.net", 1234),
        ("cache1.example.net", 443),
        ("2001:db8::1", 443),
    ] {
        assert!(!matcher.matches(host, port), "{host}:{port}");
    }
    let (allow, deny) = matcher.compiled_rules();
    assert_eq!(
        allow[0].atom,
        MitmHostAtom::SubdomainSuffix("example.com".into())
    );
    assert_eq!(
        allow[1].atom,
        MitmHostAtom::WildcardRegex(r"^cache.\.example\.net$".into())
    );
    assert_eq!(allow[1].port, MitmPortSpec::Exact(1234));
    assert_eq!(deny[1].port, MitmPortSpec::Any);

    let wildcard =
        MitmHostnameMatcher::new(&["*".into(), "-excluded.example.com:443".into()], true);
    assert!(wildcard.matches("test.example.com", 8443));
    assert!(wildcard.matches("excluded.example.com", 80));
    assert!(!wildcard.matches("excluded.example.com", 443));
    for host in [
        "localhost",
        "Deep.LOCALHOST.",
        "127.1.2.3",
        "127.1",
        "[::1]",
        "::ffff:127.0.0.2",
    ] {
        assert!(!wildcard.matches(host, 443), "{host}");
    }
}

#[test]
fn plaintext_matcher_requires_only_a_nonexcluded_nonloopback_host() {
    let matcher = MitmHostnameMatcher::new(
        &["-excluded.test".into(), "-private.test:8443".into()],
        false,
    );
    assert!(matcher.allows_plaintext("Allowed.Test.", 80));
    assert!(!matcher.matches("Allowed.Test.", 80));
    assert!(!matcher.allows_plaintext(" ExClUdEd.Test. ", 80));
    assert!(!matcher.allows_plaintext("private.test", 8443));
    assert!(matcher.allows_plaintext("private.test", 80));
    for host in [
        " ",
        "LOCALHOST.",
        "api.localhost",
        "127.1.2.3",
        "[::1]",
        "::ffff:127.0.0.2",
    ] {
        assert!(!matcher.allows_plaintext(host, 80), "{host:?}");
    }
}
