mod profile;
mod resources;
mod telemetry;

pub use profile::*;
pub use resources::*;
pub use telemetry::*;

use std::collections::HashMap;
use surge_engine::{
    CaTrustStatus, MitmCaInfo, MitmRuntimeStatus, OutboundMode, RuntimeEvent, RuntimeStatus,
    SurgeRuntime,
};
use surge_mitm::{
    PersistentStoreEntrySummary, ScriptLogEntry, ScriptNotificationRecord, ScriptRunOutcome,
};

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiControllerConfig {
    pub data_dir: String,
    pub default_conf_text: String,
    pub controller_addr: Option<String>,
    pub tun_stack: Option<String>,
    pub tun_mtu: Option<u16>,
    pub strict_route: bool,
    pub enable_http_proxy: bool,
    pub find_process: bool,
    pub exclude_packages: Vec<String>,
    pub include_packages: Vec<String>,
    pub initial_tun_enabled: bool,
    pub initial_mitm_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOutboundMode {
    Direct,
    Rule,
    Global,
}

impl From<FfiOutboundMode> for OutboundMode {
    fn from(mode: FfiOutboundMode) -> Self {
        match mode {
            FfiOutboundMode::Direct => Self::Direct,
            FfiOutboundMode::Rule => Self::Rule,
            FfiOutboundMode::Global => Self::Global,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRuntimeStatus {
    pub engine_running: bool,
    pub demo_mode: bool,
    pub outbound_mode: FfiOutboundMode,
    pub tun_enabled: bool,
    pub active_profile_name: String,
    pub mixed_listen: String,
    pub controller_addr: String,
    pub kernel_available: bool,
    pub kernel_version: Option<String>,
    pub geoip_srs_installed: bool,
    pub last_error: Option<String>,
    pub selected_policies: HashMap<String, String>,
    pub profile_revision: u64,
    pub external_resources_revision: u64,
    pub mitm: FfiMitmRuntimeStatus,
}

impl FfiRuntimeStatus {
    pub(crate) fn from_runtime(status: RuntimeStatus, runtime: &SurgeRuntime) -> Self {
        Self {
            engine_running: status.engine_running,
            demo_mode: status.demo_mode,
            outbound_mode: match status.outbound_mode {
                OutboundMode::Direct => FfiOutboundMode::Direct,
                OutboundMode::Rule => FfiOutboundMode::Rule,
                OutboundMode::Global => FfiOutboundMode::Global,
            },
            tun_enabled: status.tun_enabled,
            active_profile_name: status.active_profile_name,
            mixed_listen: status.mixed_listen,
            controller_addr: status.controller_addr,
            kernel_available: status.kernel.installed,
            kernel_version: status
                .kernel
                .version
                .map(|value| runtime.redact_controller_secret(value)),
            geoip_srs_installed: status.kernel.geoip_srs_installed,
            last_error: status
                .last_error
                .map(|value| runtime.redact_controller_secret(value)),
            selected_policies: status.selected_policies.into_iter().collect(),
            profile_revision: status.profile_revision,
            external_resources_revision: status.external_resources_revision,
            mitm: status.mitm.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiRuntimeEvent {
    EngineStatusChanged {
        status: FfiRuntimeStatus,
    },
    ProfileRevisionChanged {
        profile_revision: u64,
        active_profile_name: String,
        reason: String,
    },
    ExternalResourcesUpdated {
        snapshot: FfiExternalResourcesSnapshot,
        result: Option<FfiExternalResourceRefreshResult>,
    },
    MitmStatusChanged {
        mitm: FfiMitmRuntimeStatus,
    },
    ScriptLogsUpdated {
        revision: u64,
        error_count: u64,
    },
    ScriptNotification {
        script_name: String,
        title: String,
        subtitle: Option<String>,
        body: String,
        timestamp_ms: i64,
    },
    Error {
        operation: String,
        error: crate::SurgeFfiError,
    },
}

impl From<RuntimeEvent> for FfiRuntimeEvent {
    fn from(event: RuntimeEvent) -> Self {
        match event {
            RuntimeEvent::ProfileRevisionChanged {
                profile_revision,
                active_profile_name,
                reason,
            } => Self::ProfileRevisionChanged {
                profile_revision,
                active_profile_name,
                reason,
            },
            RuntimeEvent::ExternalResourcesUpdated { snapshot, result } => {
                Self::ExternalResourcesUpdated {
                    snapshot: snapshot.into(),
                    result: result.map(Into::into),
                }
            }
            RuntimeEvent::MitmStatusChanged { mitm } => {
                Self::MitmStatusChanged { mitm: mitm.into() }
            }
            RuntimeEvent::ScriptLogsUpdated {
                revision,
                error_count,
            } => Self::ScriptLogsUpdated {
                revision,
                error_count: error_count as u64,
            },
            RuntimeEvent::ScriptNotification {
                script_name,
                title,
                subtitle,
                body,
                timestamp,
            } => Self::ScriptNotification {
                script_name,
                title,
                subtitle,
                body,
                timestamp_ms: timestamp.timestamp_millis(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCaTrustStatus {
    Missing,
    Untrusted,
    Trusted,
    Expired,
    ManualRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMitmCaInfo {
    pub exists: bool,
    pub common_name: Option<String>,
    pub sha256_fingerprint: Option<String>,
    pub not_before_ms: Option<i64>,
    pub not_after_ms: Option<i64>,
    pub remaining_days: Option<i64>,
    pub key_algorithm: String,
    pub trust_status: FfiCaTrustStatus,
    pub trust_store_location: Option<String>,
}

impl From<MitmCaInfo> for FfiMitmCaInfo {
    fn from(info: MitmCaInfo) -> Self {
        Self {
            exists: info.exists,
            common_name: info.common_name,
            sha256_fingerprint: info.sha256_fingerprint,
            not_before_ms: info.not_before.map(|value| value.timestamp_millis()),
            not_after_ms: info.not_after.map(|value| value.timestamp_millis()),
            remaining_days: info.remaining_days,
            key_algorithm: info.key_algorithm,
            trust_status: match info.trust_status {
                CaTrustStatus::Missing => FfiCaTrustStatus::Missing,
                CaTrustStatus::Untrusted => FfiCaTrustStatus::Untrusted,
                CaTrustStatus::Trusted => FfiCaTrustStatus::Trusted,
                CaTrustStatus::Expired => FfiCaTrustStatus::Expired,
                CaTrustStatus::ManualRequired => FfiCaTrustStatus::ManualRequired,
            },
            trust_store_location: info.trust_store_location,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMitmRuntimeStatus {
    pub enabled: bool,
    pub active: bool,
    pub listen_port: Option<u16>,
    pub reinject_port: Option<u16>,
    pub ca: FfiMitmCaInfo,
}

impl From<MitmRuntimeStatus> for FfiMitmRuntimeStatus {
    fn from(status: MitmRuntimeStatus) -> Self {
        Self {
            enabled: status.enabled,
            active: status.active,
            listen_port: status.listen_port,
            reinject_port: status.reinject_port,
            ca: status.ca.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiScriptNotification {
    pub title: String,
    pub subtitle: Option<String>,
    pub body: String,
}

impl From<ScriptNotificationRecord> for FfiScriptNotification {
    fn from(notification: ScriptNotificationRecord) -> Self {
        Self {
            title: notification.title,
            subtitle: notification.subtitle,
            body: notification.body,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiScriptLogEntry {
    pub id: String,
    pub timestamp_ms: i64,
    pub script_name: String,
    pub hook: String,
    pub outcome: String,
    pub duration_ms: u64,
    pub request_id: Option<String>,
    pub sanitized_url: Option<String>,
    pub modified: bool,
    pub modification_summary: Option<String>,
    pub console_lines: Vec<String>,
    pub notifications: Vec<FfiScriptNotification>,
    pub error_message: Option<String>,
}

impl From<ScriptLogEntry> for FfiScriptLogEntry {
    fn from(entry: ScriptLogEntry) -> Self {
        Self {
            id: entry.id,
            timestamp_ms: entry.timestamp.timestamp_millis(),
            script_name: entry.script_name,
            hook: serialized_label(entry.hook),
            outcome: script_outcome_label(entry.outcome).into(),
            duration_ms: entry.duration_ms,
            request_id: entry.request_id,
            sanitized_url: entry.sanitized_url,
            modified: entry.modified,
            modification_summary: entry.modification_summary,
            console_lines: entry.console_lines,
            notifications: entry.notifications.into_iter().map(Into::into).collect(),
            error_message: entry.error_message,
        }
    }
}

pub(crate) fn script_outcome_label(outcome: ScriptRunOutcome) -> &'static str {
    match outcome {
        ScriptRunOutcome::Ok => "ok",
        ScriptRunOutcome::Timeout => "timeout",
        ScriptRunOutcome::Error => "error",
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPersistentStoreEntry {
    pub key: String,
    pub value_preview: String,
    pub value_bytes: u64,
}

impl From<PersistentStoreEntrySummary> for FfiPersistentStoreEntry {
    fn from(entry: PersistentStoreEntrySummary) -> Self {
        Self {
            key: entry.key,
            value_preview: entry.value_preview,
            value_bytes: entry.value_bytes as u64,
        }
    }
}

fn serialized_label(value: impl serde::Serialize) -> String {
    // The enum's serialized label matches the profile and desktop display vocabulary.
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(label)) => label,
        _ => unreachable!("expected a unit enum serialized as a string"),
    }
}
