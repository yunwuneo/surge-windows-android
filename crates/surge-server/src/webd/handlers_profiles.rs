#![cfg(target_os = "linux")]

use super::security::{
    apply_api_no_store_headers, apply_default_security_headers, build_mandatory_mitm_exclusions,
    is_forbidden_mitm_hostname, json_error_response, json_response, preflight_ssrf_url,
    redact_profile_text_for_export, revision_conflict_response, BoxBody,
};
use super::WebState;
use crate::ipc::{self, NetdReply, NetdRequest};
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use surge_conf::parse_surge_conf_raw;
use surge_engine::{
    validate_linux_server_profile, CompileOptions, CompileTarget, ExternalResourceKind,
    ExternalResourceRefreshTrigger, LinuxDataPlaneSpec, LinuxServerCompileOptions, OutboundMode,
    RefreshFilter,
};

pub fn handle_list_profiles(state: &WebState) -> Response<BoxBody> {
    json_response(
        StatusCode::OK,
        &json!({
            "active": state.runtime.active_profile_name(),
            "profiles": state.runtime.list_profiles(),
            "profileRevision": state.current_profile_revision(),
        }),
    )
}

pub fn handle_get_active_profile(state: &WebState) -> Response<BoxBody> {
    let summary = state.build_profile_summary();
    json_response(StatusCode::OK, &summary)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ValidateProfileRequest {
    raw_content: String,
}

pub async fn handle_validate_profile(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ValidateProfileRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("配置校验请求格式无效: {err}"),
            );
        }
    };

    if req.raw_content.len() > ipc::MAX_IPC_PROFILE_BYTES || req.raw_content.contains('\0') {
        return json_response(
            StatusCode::OK,
            &json!({
                "valid": false,
                "errors": ["配置大小超过 4 MiB 上限或包含非法空字节"],
                "warnings": [],
                "compatibilityIssues": [],
            }),
        );
    }

    let parsed = parse_surge_conf_raw(&req.raw_content);
    let opts = CompileOptions {
        target: CompileTarget::LinuxServer,
        outbound_mode: OutboundMode::Rule,
        controller_addr: state.controller_addr.clone(),
        controller_secret: "dry-run-validation-placeholder".to_owned(),
        ..CompileOptions::default()
    };
    let mut report =
        validate_linux_server_profile(&parsed, &opts, &LinuxServerCompileOptions::default());

    // If static validation passed and netd is online, also run dry-run CheckDataPlane on netd.
    if report.valid {
        let prefs = state.get_preferences();
        let tls_sans = state.tls.sans();
        let mandatory_mitm_exclusions = build_mandatory_mitm_exclusions(
            state.listen_addr.ip(),
            &state.local_ips,
            state.hostname.as_deref(),
            &prefs.allowed_hosts,
            &tls_sans,
        );
        let spec = LinuxDataPlaneSpec {
            profile_text: req.raw_content,
            applied_modules: Vec::new(),
            policy_path_lists: BTreeMap::new(),
            inline_rule_sets: Vec::new(),
            use_geoip_cn: false,
            outbound_mode: OutboundMode::Rule,
            selected_policies: BTreeMap::new(),
            local_tun_enabled: false,
            mixed_port: 6152,
            socks_port: Some(6153),
            controller_addr: state.controller_addr.clone(),
            controller_secret: "dry-run-validation-placeholder".to_owned(),
            mitm: None,
            mandatory_mitm_exclusions,
            profile_revision: state.current_profile_revision(),
            config_generation: 0,
        };
        if let Ok(NetdReply::CheckResult {
            valid,
            errors,
            warnings,
        }) = state
            .driver
            .call(&NetdRequest::CheckDataPlane {
                spec: Box::new(spec),
            })
            .await
        {
            if !valid {
                report.valid = false;
                report.errors.extend(errors);
            }
            for w in warnings {
                if !report.warnings.contains(&w) {
                    report.warnings.push(w);
                }
            }
        }
    }

    json_response(StatusCode::OK, &report)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveProfileRequest {
    raw_content: String,
    expected_revision: u64,
}

pub async fn handle_save_profile(
    state: &WebState,
    profile_name: &str,
    body: &[u8],
) -> Response<BoxBody> {
    let req: SaveProfileRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("保存配置请求格式无效: {err}"),
            );
        }
    };

    let parsed_check = parse_surge_conf_raw(&req.raw_content);
    let prefs = state.get_preferences();
    let tls_sans = state.tls.sans();
    for hostname in &parsed_check.mitm.hostnames {
        if is_forbidden_mitm_hostname(
            hostname,
            state.listen_addr.ip(),
            &state.local_ips,
            state.hostname.as_deref(),
            &prefs.allowed_hosts,
            &tls_sans,
        ) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "forbidden_mitm_hostname",
                &format!(
                    "配置 [MITM] 中包含被禁止的本机管理地址、回环地址或通配管理域名: {hostname}"
                ),
            );
        }
    }

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后合并更改",
            current_rev,
            req.expected_revision,
        );
    }

    match state
        .runtime
        .save_and_apply_profile(profile_name, &req.raw_content)
        .await
    {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "save_profile_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SwitchProfileRequest {
    profile_name: String,
    expected_revision: u64,
}

pub async fn handle_switch_profile(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: SwitchProfileRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("切换配置请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state.runtime.switch_profile(&req.profile_name).await {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "switch_profile_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedRevisionOnly {
    expected_revision: u64,
}

pub fn parse_expected_revision(query: Option<&str>, body: &[u8]) -> Result<u64, Response<BoxBody>> {
    if !body.is_empty() {
        let parsed: ExpectedRevisionOnly = serde_json::from_slice(body).map_err(|err| {
            json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("缺少或无效的 expectedRevision: {err}"),
            )
        })?;
        return Ok(parsed.expected_revision);
    }
    if let Some(q) = query {
        if let Some((_, val)) =
            url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "expectedRevision")
        {
            if let Ok(rev) = val.parse::<u64>() {
                return Ok(rev);
            }
        }
    }
    Err(json_error_response(
        StatusCode::BAD_REQUEST,
        "missing_expected_revision",
        "必须提供 expectedRevision 参数以防并发覆盖",
    ))
}

pub async fn handle_delete_profile(
    state: &WebState,
    profile_name: &str,
    query: Option<&str>,
    body: &[u8],
) -> Response<BoxBody> {
    let expected_revision = match parse_expected_revision(query, body) {
        Ok(rev) => rev,
        Err(resp) => return resp,
    };

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            expected_revision,
        );
    }

    match state.runtime.delete_profile(profile_name).await {
        Ok(profiles) => {
            state.profile_delete_bump.fetch_add(1, Ordering::AcqRel);
            let new_rev = state.current_profile_revision();
            state.sse.publish(
                "profileRevisionChanged",
                &json!({
                    "profileRevision": new_rev,
                    "activeProfileName": state.runtime.active_profile_name(),
                    "reason": "profile-deleted",
                }),
            );
            json_response(
                StatusCode::OK,
                &json!({
                    "profiles": profiles,
                    "profileRevision": new_rev,
                }),
            )
        }
        Err(err) => json_error_response(StatusCode::BAD_REQUEST, "delete_profile_failed", &err),
    }
}

pub fn handle_export_profile(state: &WebState, profile_name: &str) -> Response<BoxBody> {
    match state.runtime.export_profile_redacted(profile_name) {
        Ok(raw) => {
            let sanitized = redact_profile_text_for_export(&raw);
            let safe_filename: String = profile_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .collect();
            let filename = if safe_filename.is_empty() {
                "profile.conf".to_owned()
            } else {
                safe_filename
            };
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from(sanitized)).boxed())
                .expect("valid export response");
            if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
            }
            apply_default_security_headers(resp.headers_mut());
            apply_api_no_store_headers(resp.headers_mut());
            resp
        }
        Err(err) => json_error_response(
            StatusCode::NOT_FOUND,
            "export_profile_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportProfileUrlRequest {
    url: String,
    #[serde(default)]
    profile_name: Option<String>,
    expected_revision: u64,
}

pub async fn handle_import_profile_url(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ImportProfileUrlRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("远程导入请求格式无效: {err}"),
            );
        }
    };

    // Layer 1 upfront SSRF check before locking or touching remote_cache.
    if let Err(err) = preflight_ssrf_url(&req.url, &state.local_ips).await {
        return json_error_response(StatusCode::BAD_REQUEST, "ssrf_blocked", &format!("{err:#}"));
    }

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state
        .runtime
        .import_profile_from_url(&req.url, req.profile_name.as_deref())
        .await
    {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => {
            let code = if err.contains("非公网") || err.contains("重定向") {
                "ssrf_blocked"
            } else {
                "import_profile_failed"
            };
            json_error_response(StatusCode::BAD_REQUEST, code, &err)
        }
    }
}

pub async fn handle_update_managed_profile(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ExpectedRevisionOnly = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("更新托管配置请求格式无效: {err}"),
            );
        }
    };

    // Pre-check managed URL against SSRF policy as well.
    let summary_now = state.runtime.current_profile_summary();
    if let Some(managed) = summary_now.parsed.managed.as_ref() {
        if let Err(err) = preflight_ssrf_url(&managed.url, &state.local_ips).await {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "ssrf_blocked",
                &format!("{err:#}"),
            );
        }
    }

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state.runtime.update_managed_profile().await {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(StatusCode::BAD_REQUEST, "update_managed_failed", &err),
    }
}

// --- Modules ---

pub fn handle_list_modules(state: &WebState) -> Response<BoxBody> {
    json_response(
        StatusCode::OK,
        &json!({
            "modules": state.runtime.list_applied_modules(),
            "profileRevision": state.current_profile_revision(),
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyModuleRequest {
    module_text: String,
    #[serde(default)]
    args: BTreeMap<String, String>,
    expected_revision: u64,
}

pub async fn handle_apply_module(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ApplyModuleRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("应用模块请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state
        .runtime
        .apply_sgmodule_to_active(&req.module_text, req.args)
        .await
    {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "apply_module_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ToggleModuleRequest {
    enabled: bool,
    expected_revision: u64,
}

pub async fn handle_toggle_module(
    state: &WebState,
    module_id: &str,
    body: &[u8],
) -> Response<BoxBody> {
    let req: ToggleModuleRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("切换模块请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state
        .runtime
        .toggle_applied_module(module_id, req.enabled)
        .await
    {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(StatusCode::BAD_REQUEST, "toggle_module_failed", &err),
    }
}

pub async fn handle_delete_module(
    state: &WebState,
    module_id: &str,
    query: Option<&str>,
    body: &[u8],
) -> Response<BoxBody> {
    let expected_revision = match parse_expected_revision(query, body) {
        Ok(rev) => rev,
        Err(resp) => return resp,
    };

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            expected_revision,
        );
    }

    match state.runtime.remove_applied_module(module_id).await {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(StatusCode::BAD_REQUEST, "remove_module_failed", &err),
    }
}

// --- External Resources ---

pub fn handle_get_resources(state: &WebState) -> Response<BoxBody> {
    json_response(StatusCode::OK, &state.runtime.external_resources_status())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshResourcesRequest {
    scope: String,
    #[serde(default)]
    kinds: Option<Vec<ExternalResourceKind>>,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    force: Option<bool>,
}

pub async fn handle_refresh_resources(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: RefreshResourcesRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("刷新外部资源请求格式无效: {err}"),
            );
        }
    };

    let (filter, trigger) = match req.scope.as_str() {
        "all" => (
            RefreshFilter::All,
            ExternalResourceRefreshTrigger::ManualAll,
        ),
        "kinds" => {
            let kinds = req.kinds.unwrap_or_default();
            if kinds.is_empty() {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "missing_kinds",
                    "scope=kinds 时必须提供非空 kinds 数组",
                );
            }
            (
                RefreshFilter::Kinds(kinds),
                ExternalResourceRefreshTrigger::ManualKind,
            )
        }
        "single" => {
            let id = req.resource_id.unwrap_or_default();
            if id.trim().is_empty() {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "missing_resource_id",
                    "scope=single 时必须提供 resourceId",
                );
            }
            (
                RefreshFilter::ResourceId(id),
                ExternalResourceRefreshTrigger::ManualSingle,
            )
        }
        _ => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                "scope 仅支持 all、kinds 或 single",
            );
        }
    };

    let mut result = state
        .runtime
        .refresh_external_resources(filter, req.force.unwrap_or(false), trigger)
        .await;
    result.profile_revision = state.current_profile_revision();
    json_response(StatusCode::OK, &result)
}
