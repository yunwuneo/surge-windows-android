use super::serialized_label;
use surge_engine::{
    ExternalResourceItem, ExternalResourceRefreshResult, ExternalResourcesSnapshot,
    ExternalResourcesSummary, RuleSetEntryBreakdown,
};

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRuleSetEntryBreakdown {
    pub domains: u64,
    pub domain_suffixes: u64,
    pub domain_keywords: u64,
    pub ip_cidrs: u64,
    pub process_names: u64,
    pub package_names: u64,
}

impl From<RuleSetEntryBreakdown> for FfiRuleSetEntryBreakdown {
    fn from(entry: RuleSetEntryBreakdown) -> Self {
        Self {
            domains: entry.domains as u64,
            domain_suffixes: entry.domain_suffixes as u64,
            domain_keywords: entry.domain_keywords as u64,
            ip_cidrs: entry.ip_cidrs as u64,
            process_names: entry.process_names as u64,
            package_names: entry.package_names as u64,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiExternalResourceItem {
    pub id: String,
    pub kind: String,
    pub display_label: String,
    pub host: String,
    pub associated_groups: Vec<String>,
    pub associated_policies: Vec<String>,
    pub reference_count: u64,
    pub reference_lines: Vec<u64>,
    pub entry_count: Option<u64>,
    pub entry_breakdown: Option<FfiRuleSetEntryBreakdown>,
    pub update_interval_secs: u64,
    pub status: String,
    pub http_status: Option<u16>,
    pub has_etag: bool,
    pub etag_hint: Option<String>,
    pub has_valid_cache: bool,
    pub last_checked_at_ms: Option<i64>,
    pub last_updated_at_ms: Option<i64>,
    pub next_check_at_ms: Option<i64>,
    pub last_error: Option<String>,
}

impl From<ExternalResourceItem> for FfiExternalResourceItem {
    fn from(item: ExternalResourceItem) -> Self {
        Self {
            id: item.id,
            kind: serialized_label(item.kind),
            display_label: item.display_label,
            host: item.host,
            associated_groups: item.associated_groups,
            associated_policies: item.associated_policies,
            reference_count: item.reference_count as u64,
            reference_lines: item.reference_lines.into_iter().map(|n| n as u64).collect(),
            entry_count: item.entry_count.map(|n| n as u64),
            entry_breakdown: item.entry_breakdown.map(Into::into),
            update_interval_secs: item.update_interval_secs,
            status: serialized_label(item.status),
            http_status: item.http_status,
            has_etag: item.has_etag,
            etag_hint: item.etag_hint,
            has_valid_cache: item.has_valid_cache,
            last_checked_at_ms: item.last_checked_at.map(|time| time.timestamp_millis()),
            last_updated_at_ms: item.last_updated_at.map(|time| time.timestamp_millis()),
            next_check_at_ms: item.next_check_at.map(|time| time.timestamp_millis()),
            last_error: item.last_error,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiExternalResourcesSummary {
    pub total: u64,
    pub policy_path_count: u64,
    pub ruleset_count: u64,
    pub script_count: u64,
    pub updated_count: u64,
    pub not_modified_count: u64,
    pub fallback_count: u64,
    pub error_count: u64,
    pub uncached_count: u64,
    pub syncing_count: u64,
    pub last_sync_at_ms: Option<i64>,
}

impl From<ExternalResourcesSummary> for FfiExternalResourcesSummary {
    fn from(summary: ExternalResourcesSummary) -> Self {
        Self {
            total: summary.total as u64,
            policy_path_count: summary.policy_path_count as u64,
            ruleset_count: summary.ruleset_count as u64,
            script_count: summary.script_count as u64,
            updated_count: summary.updated_count as u64,
            not_modified_count: summary.not_modified_count as u64,
            fallback_count: summary.fallback_count as u64,
            error_count: summary.error_count as u64,
            uncached_count: summary.uncached_count as u64,
            syncing_count: summary.syncing_count as u64,
            last_sync_at_ms: summary.last_sync_at.map(|time| time.timestamp_millis()),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiExternalResourcesSnapshot {
    pub revision: u64,
    pub syncing: bool,
    pub items: Vec<FfiExternalResourceItem>,
    pub summary: FfiExternalResourcesSummary,
}

impl From<ExternalResourcesSnapshot> for FfiExternalResourcesSnapshot {
    fn from(snapshot: ExternalResourcesSnapshot) -> Self {
        Self {
            revision: snapshot.revision,
            syncing: snapshot.syncing,
            items: snapshot.items.into_iter().map(Into::into).collect(),
            summary: snapshot.summary.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiExternalResourceRefreshResult {
    pub trigger: String,
    pub profile_revision: u64,
    pub checked_count: u64,
    pub updated_count: u64,
    pub not_modified_count: u64,
    pub fallback_count: u64,
    pub error_count: u64,
    pub reloaded: bool,
    pub reload_error: Option<String>,
}

impl From<ExternalResourceRefreshResult> for FfiExternalResourceRefreshResult {
    fn from(result: ExternalResourceRefreshResult) -> Self {
        Self {
            trigger: serialized_label(result.trigger),
            profile_revision: result.profile_revision,
            checked_count: result.checked_count as u64,
            updated_count: result.updated_count as u64,
            not_modified_count: result.not_modified_count as u64,
            fallback_count: result.fallback_count as u64,
            error_count: result.error_count as u64,
            reloaded: result.reloaded,
            reload_error: result.reload_error,
        }
    }
}
