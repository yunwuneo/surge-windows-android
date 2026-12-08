use super::serialized_label;
use std::collections::HashMap;
use surge_conf::{
    MitmConfig, ParseDiagnostic, ProxyGroup, ProxyNode, RuleEvalInput, RuleTraceResult,
    ScriptEntry, SgModuleMeta, SurgeRule,
};
use surge_engine::{sanitize_url_label, ProfileSummary};

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPolicyGroupSummary {
    pub name: String,
    pub kind: String,
    pub proxies: Vec<String>,
    pub selected_policy: Option<String>,
    pub hidden: bool,
    pub no_alert: bool,
    pub policy_path: Option<String>,
    pub test_url: Option<String>,
    pub interval_secs: Option<u64>,
    pub tolerance_ms: Option<u64>,
    pub line_number: u64,
    pub source: String,
}

impl From<(ProxyGroup, Option<String>)> for FfiPolicyGroupSummary {
    fn from((group, selected_policy): (ProxyGroup, Option<String>)) -> Self {
        Self {
            name: group.name,
            kind: serialized_label(group.kind),
            proxies: group.proxies,
            selected_policy,
            hidden: group.hidden,
            no_alert: group.no_alert,
            policy_path: group.policy_path.as_deref().map(sanitize_url_label),
            test_url: group.test_url,
            interval_secs: group.interval_secs,
            tolerance_ms: group.tolerance_ms,
            line_number: group.line_number as u64,
            source: group.source,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiProxyNodeSummary {
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub line_number: u64,
    pub source: String,
}

impl From<ProxyNode> for FfiProxyNodeSummary {
    fn from(node: ProxyNode) -> Self {
        Self {
            name: node.name,
            protocol: node.protocol.label().into(),
            server: node.server,
            port: node.port,
            line_number: node.line_number as u64,
            source: node.source,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRuleEvalInput {
    pub url_or_host: String,
    pub resolved_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub protocol: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub package_name: Option<String>,
    pub src_ip: Option<String>,
}

impl From<FfiRuleEvalInput> for RuleEvalInput {
    fn from(input: FfiRuleEvalInput) -> Self {
        Self {
            url_or_host: input.url_or_host,
            resolved_ip: input.resolved_ip,
            dest_port: input.dest_port,
            protocol: input.protocol,
            process_name: input.process_name,
            process_path: input.process_path,
            package_name: input.package_name,
            src_ip: input.src_ip,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRuleTraceResult {
    pub normalized_domain: Option<String>,
    pub normalized_ip: Option<String>,
    pub dest_port: u16,
    pub protocol: String,
    pub matched_rule: Option<FfiRuleItem>,
    pub policy_chain: Vec<String>,
    pub final_leaf_policy: String,
    pub evaluated_count: u64,
    pub elapsed_micros: u64,
    pub notes: Vec<String>,
}

impl From<RuleTraceResult> for FfiRuleTraceResult {
    fn from(trace: RuleTraceResult) -> Self {
        Self {
            normalized_domain: trace.normalized_domain,
            normalized_ip: trace.normalized_ip,
            dest_port: trace.dest_port,
            protocol: trace.protocol,
            matched_rule: trace.matched_rule.map(Into::into),
            policy_chain: trace.policy_chain,
            final_leaf_policy: trace.final_leaf_policy,
            evaluated_count: trace.evaluated_count as u64,
            elapsed_micros: trace.elapsed_micros,
            notes: trace.notes,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRuleItem {
    pub id: u64,
    pub line_number: u64,
    pub raw: String,
    pub source: String,
    pub kind: String,
    pub pattern: String,
    pub policy: String,
    pub no_resolve: bool,
    pub options: Vec<String>,
    pub update_interval_secs: Option<u64>,
}

impl From<SurgeRule> for FfiRuleItem {
    fn from(rule: SurgeRule) -> Self {
        Self {
            id: rule.id as u64,
            line_number: rule.line_number as u64,
            raw: rule.raw,
            source: rule.source,
            kind: serialized_label(rule.kind),
            pattern: rule.pattern,
            policy: rule.policy,
            no_resolve: rule.no_resolve,
            options: rule.options,
            update_interval_secs: rule.update_interval_secs,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSgmoduleItem {
    pub name: String,
    pub desc: String,
    pub category: Option<String>,
    pub default_arguments: HashMap<String, String>,
    pub arguments_desc: Option<String>,
}

impl From<SgModuleMeta> for FfiSgmoduleItem {
    fn from(module: SgModuleMeta) -> Self {
        Self {
            name: module.name,
            desc: module.desc,
            category: module.category,
            default_arguments: module.default_arguments.into_iter().collect(),
            arguments_desc: module.arguments_desc,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMitmConfigSummary {
    pub enable: bool,
    pub skip_server_cert_verify: bool,
    pub tcp_connection: bool,
    pub h2: bool,
    pub has_ca_p12: bool,
    pub has_ca_passphrase: bool,
    pub hostnames: Vec<String>,
}

impl From<MitmConfig> for FfiMitmConfigSummary {
    fn from(config: MitmConfig) -> Self {
        Self {
            enable: config.enable,
            skip_server_cert_verify: config.skip_server_cert_verify,
            tcp_connection: config.tcp_connection,
            h2: config.h2,
            has_ca_p12: config.has_ca_p12,
            has_ca_passphrase: config.has_ca_passphrase,
            hostnames: config.hostnames,
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiRewriteItem {
    Url {
        pattern: String,
        mode: String,
        replacement: String,
        line_number: u64,
        source: String,
    },
    Header {
        pattern: String,
        scope: String,
        action: String,
        header_name: String,
        line_number: u64,
        source: String,
    },
    MapLocal {
        pattern: String,
        data_type: String,
        status_code: u16,
        line_number: u64,
        source: String,
    },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiScriptItem {
    pub name: String,
    pub script_type: String,
    pub pattern: Option<String>,
    pub script_path: String,
    pub requires_body: bool,
    pub line_number: u64,
    pub source: String,
    pub max_size: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub debug: bool,
    pub binary_body_mode: bool,
    pub script_update_interval_secs: Option<u64>,
    pub enabled: bool,
}

impl From<ScriptEntry> for FfiScriptItem {
    fn from(script: ScriptEntry) -> Self {
        Self {
            name: script.name,
            script_type: script.script_type,
            pattern: script.pattern,
            script_path: script.script_path,
            requires_body: script.requires_body,
            line_number: script.line_number as u64,
            source: script.source,
            max_size: script.max_size.map(|n| n as u64),
            timeout_secs: script.timeout_secs,
            debug: script.debug,
            binary_body_mode: script.binary_body_mode,
            script_update_interval_secs: script.script_update_interval_secs,
            enabled: script.enabled,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDiagnosticItem {
    pub severity: String,
    pub line_number: u64,
    pub section: String,
    pub message: String,
}

impl From<ParseDiagnostic> for FfiDiagnosticItem {
    fn from(diagnostic: ParseDiagnostic) -> Self {
        Self {
            severity: serialized_label(diagnostic.severity),
            line_number: diagnostic.line_number as u64,
            section: diagnostic.section,
            message: diagnostic.message,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiProfileSummary {
    pub name: String,
    pub raw_content: String,
    pub compiled_singbox_json: String,
    pub compiler_warnings: Vec<String>,
    pub profile_revision: u64,
    pub rules: Vec<FfiRuleItem>,
    pub sgmodules: Vec<FfiSgmoduleItem>,
    pub mitm: FfiMitmConfigSummary,
    pub rewrites: Vec<FfiRewriteItem>,
    pub scripts: Vec<FfiScriptItem>,
    pub diagnostics: Vec<FfiDiagnosticItem>,
}

impl From<ProfileSummary> for FfiProfileSummary {
    fn from(summary: ProfileSummary) -> Self {
        let config = summary.parsed;
        let rewrites = config
            .url_rewrites
            .into_iter()
            .map(|rule| FfiRewriteItem::Url {
                pattern: rule.pattern,
                mode: rule.mode,
                replacement: rule.replacement,
                line_number: rule.line_number as u64,
                source: rule.source,
            })
            .chain(
                config
                    .header_rewrites
                    .into_iter()
                    .map(|rule| FfiRewriteItem::Header {
                        pattern: rule.pattern,
                        scope: serialized_label(rule.scope),
                        action: serialized_label(rule.action),
                        header_name: rule.header_name,
                        line_number: rule.line_number as u64,
                        source: rule.source,
                    }),
            )
            .chain(
                config
                    .map_locals
                    .into_iter()
                    .map(|rule| FfiRewriteItem::MapLocal {
                        pattern: rule.pattern,
                        data_type: serialized_label(rule.data_type),
                        status_code: rule.status_code,
                        line_number: rule.line_number as u64,
                        source: rule.source,
                    }),
            )
            .collect();
        Self {
            name: summary.name,
            raw_content: summary.raw_content,
            compiled_singbox_json: summary.compiled_singbox_json,
            compiler_warnings: summary.compiler_warnings,
            profile_revision: summary.profile_revision,
            rules: config.rules.into_iter().map(Into::into).collect(),
            sgmodules: config.applied_modules.into_iter().map(Into::into).collect(),
            mitm: config.mitm.into(),
            rewrites,
            scripts: config.scripts.into_iter().map(Into::into).collect(),
            diagnostics: config.diagnostics.into_iter().map(Into::into).collect(),
        }
    }
}
