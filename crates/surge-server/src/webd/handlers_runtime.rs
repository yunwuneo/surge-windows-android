#![cfg(target_os = "linux")]

use super::auth::{
    format_clear_session_cookie, format_set_session_cookie, AuthError, ValidatedSession,
};
use super::security::{
    json_error_response, json_response, rate_limited_response, redact_profile_text_for_export,
    revision_conflict_response, BoxBody,
};
use super::{ServerPreferences, WebState};
use crate::ipc::{self, NetdReply, NetdRequest, NetworkTrialCandidate};
use chrono::Utc;
use http::header::{self, HeaderValue};
use http::{Response, StatusCode};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use surge_conf::RuleEvalInput;
use surge_engine::OutboundMode;

// --- Auth Handlers ---

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthStatusResponse {
    initialized: bool,
    authenticated: bool,
    version: String,
    tls_fingerprint: Option<String>,
    tls_self_signed: bool,
    hostname: Option<String>,
}

pub fn handle_auth_status(state: &WebState, headers: &http::HeaderMap) -> Response<BoxBody> {
    let initialized = state.auth.is_initialized();
    let authenticated = if initialized {
        state
            .auth
            .validate_session_from_headers(headers, false)
            .is_some()
    } else {
        false
    };
    let tls_info = state.tls.info();
    json_response(
        StatusCode::OK,
        &AuthStatusResponse {
            initialized,
            authenticated,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            tls_fingerprint: Some(tls_info.sha256_fingerprint),
            tls_self_signed: tls_info.self_signed,
            hostname: state.hostname.clone(),
        },
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthSetupRequest {
    bootstrap_token: String,
    password: String,
}

pub async fn handle_auth_setup(
    state: &WebState,
    peer_ip: IpAddr,
    body: &[u8],
) -> Response<BoxBody> {
    let req: AuthSetupRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };

    match state
        .auth
        .setup(peer_ip, &req.bootstrap_token, &req.password)
        .await
    {
        Ok((token, session)) => {
            tracing::info!(
                log_type = "audit",
                action = "auth.setup",
                outcome = "success",
                client_ip = %peer_ip.to_canonical(),
                "Admin authentication initialized"
            );
            let mut resp = json_response(StatusCode::OK, &session.to_info());
            if let Ok(cookie) = HeaderValue::from_str(&format_set_session_cookie(&token)) {
                resp.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            resp
        }
        Err(err) => {
            tracing::info!(
                log_type = "audit",
                action = "auth.setup",
                outcome = auth_error_outcome(&err),
                client_ip = %peer_ip.to_canonical(),
                "Admin authentication setup failed"
            );
            map_auth_error(err)
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthLoginRequest {
    password: String,
}

pub async fn handle_auth_login(
    state: &WebState,
    peer_ip: IpAddr,
    body: &[u8],
) -> Response<BoxBody> {
    let req: AuthLoginRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };

    match state.auth.login(peer_ip, &req.password).await {
        Ok((token, session)) => {
            tracing::info!(
                log_type = "audit",
                action = "auth.login",
                outcome = "success",
                client_ip = %peer_ip.to_canonical(),
                "Admin login succeeded"
            );
            let mut resp = json_response(StatusCode::OK, &session.to_info());
            if let Ok(cookie) = HeaderValue::from_str(&format_set_session_cookie(&token)) {
                resp.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            resp
        }
        Err(err) => {
            match &err {
                AuthError::RateLimited {
                    retry_after_secs, ..
                } => {
                    tracing::info!(
                        log_type = "audit",
                        action = "auth.login",
                        outcome = "rate_limited",
                        retry_after_secs = *retry_after_secs,
                        client_ip = %peer_ip.to_canonical(),
                        "Admin login rate limited"
                    );
                }
                AuthError::InvalidCredentials { remaining_attempts } => {
                    tracing::info!(
                        log_type = "audit",
                        action = "auth.login",
                        outcome = "invalid_credentials",
                        remaining_attempts = *remaining_attempts,
                        client_ip = %peer_ip.to_canonical(),
                        "Admin login failed: invalid credentials"
                    );
                }
                other => {
                    tracing::info!(
                        log_type = "audit",
                        action = "auth.login",
                        outcome = auth_error_outcome(other),
                        client_ip = %peer_ip.to_canonical(),
                        "Admin login failed"
                    );
                }
            }
            map_auth_error(err)
        }
    }
}

pub fn handle_auth_session(session: &ValidatedSession) -> Response<BoxBody> {
    json_response(StatusCode::OK, &session.to_info())
}

pub fn handle_auth_logout(state: &WebState, session: &ValidatedSession) -> Response<BoxBody> {
    state.auth.revoke_session(&session.token_hash);
    let mut resp = json_response(StatusCode::OK, &json!({ "ok": true }));
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(format_clear_session_cookie()),
    );
    resp
}

pub fn handle_auth_logout_all(state: &WebState) -> Response<BoxBody> {
    state.auth.revoke_all_sessions();
    tracing::info!(
        log_type = "audit",
        action = "auth.logout_all",
        outcome = "success",
        "All web admin sessions revoked"
    );
    let mut resp = json_response(StatusCode::OK, &json!({ "ok": true }));
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(format_clear_session_cookie()),
    );
    resp
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

pub async fn handle_auth_password(
    state: &WebState,
    peer_ip: IpAddr,
    body: &[u8],
) -> Response<BoxBody> {
    let req: ChangePasswordRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };

    match state
        .auth
        .change_password(peer_ip, &req.current_password, &req.new_password)
        .await
    {
        Ok(()) => {
            tracing::info!(
                log_type = "audit",
                action = "auth.password_change",
                outcome = "success",
                client_ip = %peer_ip.to_canonical(),
                "Admin password changed and all sessions revoked"
            );
            let mut resp = json_response(
                StatusCode::OK,
                &json!({ "ok": true, "requiresReauth": true }),
            );
            resp.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_static(format_clear_session_cookie()),
            );
            resp
        }
        Err(err) => {
            tracing::info!(
                log_type = "audit",
                action = "auth.password_change",
                outcome = auth_error_outcome(&err),
                client_ip = %peer_ip.to_canonical(),
                "Admin password change failed"
            );
            map_auth_error(err)
        }
    }
}

fn auth_error_outcome(err: &AuthError) -> &'static str {
    match err {
        AuthError::AlreadyInitialized => "already_initialized",
        AuthError::NotInitialized => "not_initialized",
        AuthError::InvalidBootstrapToken => "invalid_bootstrap_token",
        AuthError::WeakPassword(_) => "weak_password",
        AuthError::InvalidCredentials { .. } => "invalid_credentials",
        AuthError::RateLimited { .. } => "rate_limited",
        AuthError::Internal(_) => "internal_error",
    }
}

fn map_auth_error(err: AuthError) -> Response<BoxBody> {
    match err {
        AuthError::AlreadyInitialized => json_error_response(
            StatusCode::CONFLICT,
            "already_initialized",
            "管理员密码已完成初始化，禁止重复引导",
        ),
        AuthError::NotInitialized => json_error_response(
            StatusCode::CONFLICT,
            "not_initialized",
            "管理服务尚未完成首次初始化",
        ),
        AuthError::InvalidBootstrapToken => json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_bootstrap_token",
            "一次性引导令牌无效",
        ),
        AuthError::WeakPassword(msg) => {
            json_error_response(StatusCode::BAD_REQUEST, "weak_password", &msg)
        }
        AuthError::InvalidCredentials { remaining_attempts } => json_response(
            StatusCode::UNAUTHORIZED,
            &json!({
                "code": "invalid_credentials",
                "message": "密码错误",
                "remainingAttempts": remaining_attempts,
            }),
        ),
        AuthError::RateLimited {
            retry_after_secs,
            message,
        } => rate_limited_response(retry_after_secs, &message),
        AuthError::Internal(err) => {
            tracing::error!(error = %format!("{err:#}"), "Internal authentication error");
            json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "认证服务内部错误",
            )
        }
    }
}

// --- Capabilities & System Handlers ---

pub async fn handle_capabilities(state: &WebState) -> Response<BoxBody> {
    let (gw, online) = state.driver.get_gateway_status_or_degraded().await;
    json_response(
        StatusCode::OK,
        &json!({
            "platform": "linux-server",
            "version": env!("CARGO_PKG_VERSION"),
            "features": {
                "systemProxy": false,
                "localTun": true,
                "lanExplicitProxy": true,
                "lanGateway": true,
                "mitm": true,
                "mitmCaSystemTrust": false,
                "quickjsScripts": true,
                "kernelAutoInstall": false,
                "appSelfUpdate": false,
                "openDataDir": false,
                "relaunchAsAdmin": false,
                "demoMode": false,
            },
            "gatewayHostReady": online && gw.gateway_host_ready,
            "localTunCapable": online && gw.local_tun_capable,
            "hostname": state.hostname,
        }),
    )
}

pub async fn handle_system_info(state: &WebState) -> Response<BoxBody> {
    let (gw, online) = state.driver.get_gateway_status_or_degraded().await;
    let geoip_installed = Path::new(ipc::DEFAULT_GEOIP_CN_PATH).is_file()
        || state
            .runtime
            .data_dir()
            .join("rulesets/geoip-cn.srs")
            .is_file();
    json_response(
        StatusCode::OK,
        &json!({
            "appVersion": env!("CARGO_PKG_VERSION"),
            "arch": std::env::consts::ARCH,
            "hostname": state.hostname,
            "kernelVersion": if gw.kernel_version.is_empty() { crate::kernel::VERSION } else { &gw.kernel_version },
            "kernelVerified": online && gw.kernel_verified,
            "geoipSrsInstalled": geoip_installed,
            "upgradeGuide": [
                "通过系统包管理器或官方发布包升级 /usr/bin/surge-server 与 /usr/lib/surge-server/sing-box",
                "校验内核完整性：sudo surge-server verify-kernel",
                "重启网络服务与管理服务：sudo systemctl restart surge-netd surge-webd",
            ],
        }),
    )
}

pub async fn handle_system_diagnostics(state: &WebState) -> Response<BoxBody> {
    let diag = state.driver.get_diagnostics_or_degraded().await;
    json_response(StatusCode::OK, &diag)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SanitizedBackupBundle {
    version: u32,
    exported_at: String,
    active_profile_name: String,
    profiles: BTreeMap<String, String>,
    modules: Vec<surge_engine::AppliedModuleRecord>,
    gateway_config: ipc::GatewayConfig,
    explicit_proxy: ipc::ExplicitProxyConfig,
    server_preferences: ServerPreferences,
    excluded_sensitive_items: Vec<String>,
}

pub async fn handle_system_backup(state: &WebState) -> Response<BoxBody> {
    let profile_names = state.runtime.list_profiles();
    let mut profiles = BTreeMap::new();
    for name in profile_names {
        if let Ok(raw) = state.runtime.export_profile_redacted(&name) {
            profiles.insert(name, redact_profile_text_for_export(&raw));
        }
    }
    let (gw, _) = state.driver.get_gateway_status_or_degraded().await;
    let bundle = SanitizedBackupBundle {
        version: 1,
        exported_at: Utc::now().to_rfc3339(),
        active_profile_name: state.runtime.active_profile_name(),
        profiles,
        modules: state.runtime.list_applied_modules(),
        gateway_config: gw.config,
        explicit_proxy: gw.explicit_proxy,
        server_preferences: state.get_preferences(),
        excluded_sensitive_items: vec![
            "代理节点密钥/密码/WireGuard 私钥/Keystore 密钥已脱敏".to_owned(),
            "MITM CA 私钥与管理 HTTPS 私钥不包含在备份中".to_owned(),
            "管理员密码哈希与活跃会话令牌不包含在备份中".to_owned(),
        ],
    };
    let mut resp = json_response(StatusCode::OK, &bundle);
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"surge-server-backup.json\""),
    );
    resp
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreRequest {
    #[serde(default)]
    active_profile_name: Option<String>,
    #[serde(default)]
    profiles: BTreeMap<String, String>,
    #[serde(default)]
    server_preferences: Option<ServerPreferences>,
    #[serde(default)]
    gateway_config: Option<ipc::GatewayConfig>,
}

pub async fn handle_system_restore(state: &Arc<WebState>, body: &[u8]) -> Response<BoxBody> {
    let req: RestoreRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("备份文件 JSON 格式无效: {err}"),
            );
        }
    };
    if req.profiles.len() > 64 {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "too_many_profiles",
            "单次恢复最多支持 64 份配置文件",
        );
    }
    if let Some(ref prefs) = req.server_preferences {
        if !(5..=720).contains(&prefs.session_idle_minutes) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_preferences",
                "sessionIdleMinutes 必须在 5 到 720 分钟之间",
            );
        }
        if let Err(bad_host) = validate_allowed_hosts(&prefs.allowed_hosts) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_allowed_host",
                &format!("备份中包含无效的允许访问主机名: {bad_host}"),
            );
        }
    }

    let _profile_lock = state.profile_mutation_lock.lock().await;
    let mut restored_profiles = Vec::new();
    let mut manual_items = vec![
        "请核对并补全配置中被脱敏（<redacted>）的代理节点密码、WireGuard 私钥及 Keystore 凭据"
            .to_owned(),
        "如需 MITM 或自定义管理证书，请单独重新生成或导入".to_owned(),
    ];

    for (name, content) in &req.profiles {
        match state.runtime.save_and_apply_profile(name, content).await {
            Ok(summary) => restored_profiles.push(summary.name),
            Err(err) => {
                tracing::info!(
                    log_type = "audit",
                    action = "system.restore",
                    outcome = "failed",
                    profile = %name,
                    "System configuration restore failed"
                );
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "restore_profile_failed",
                    &format!("恢复配置 {name} 失败: {err:#}"),
                );
            }
        }
    }

    if let Some(active) = req.active_profile_name.as_deref() {
        if restored_profiles.iter().any(|n| n == active) {
            let _ = state.runtime.switch_profile(active).await;
        }
    }

    if let Some(prefs) = req.server_preferences {
        let _prefs_lock = state.prefs_mutation_lock.lock().await;
        match state.update_preferences_direct(
            Some(prefs.session_idle_minutes),
            Some(prefs.allowed_hosts),
            None,
            Some(prefs.telemetry_enabled),
        ) {
            Ok(_) => {}
            Err(err) => {
                manual_items.push(format!("服务偏好设置需手动确认: {err:#}"));
            }
        }
    }

    let gateway_config_restored = false;
    if req.gateway_config.as_ref().is_some_and(|g| g.enabled) {
        manual_items.push(
            "旁路网关配置不会在恢复时自动接管网络，请在「旁路网关」页面预检后通过 60 秒试用事务启用"
                .to_owned(),
        );
    }

    let (gw, _) = state.driver.get_gateway_status_or_degraded().await;
    let profile_rev = state.current_profile_revision();
    tracing::info!(
        log_type = "audit",
        action = "system.restore",
        outcome = "success",
        restored_profiles_count = restored_profiles.len(),
        profile_revision = profile_rev,
        "System configuration restored from backup"
    );
    json_response(
        StatusCode::OK,
        &json!({
            "restoredProfiles": restored_profiles,
            "restoredModulesCount": 0,
            "gatewayConfigRestored": gateway_config_restored,
            "manualReconfigureItems": manual_items,
            "profileRevision": profile_rev,
            "networkRevision": gw.network_revision,
        }),
    )
}

// --- Runtime & Engine Handlers ---

pub async fn handle_status(state: &WebState) -> Response<BoxBody> {
    let status = state.build_runtime_status().await;
    json_response(StatusCode::OK, &status)
}

pub async fn handle_clear_error(state: &WebState) -> Response<BoxBody> {
    let _ = state.runtime.clear_last_error().await;
    let status = state.build_runtime_status().await;
    state.sse.publish("runtimeStatus", &status);
    json_response(StatusCode::OK, &status)
}

pub async fn handle_engine_start(state: &WebState) -> Response<BoxBody> {
    match state.runtime.start_engine().await {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            let (gw, online) = state.driver.get_gateway_status_or_degraded().await;
            if online {
                state.sse.publish("gatewayStatus", &gw);
            }
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "engine_start_failed",
            &format!("{err:#}"),
        ),
    }
}

pub async fn handle_engine_stop(state: &WebState) -> Response<BoxBody> {
    match state.runtime.stop_engine().await {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            let (gw, online) = state.driver.get_gateway_status_or_degraded().await;
            if online {
                state.sse.publish("gatewayStatus", &gw);
            }
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "engine_stop_failed",
            &format!("{err:#}"),
        ),
    }
}

pub async fn handle_engine_restart(state: &WebState) -> Response<BoxBody> {
    match state.runtime.restart_engine().await {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            let (gw, online) = state.driver.get_gateway_status_or_degraded().await;
            if online {
                state.sse.publish("gatewayStatus", &gw);
            }
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "engine_restart_failed",
            &format!("{err:#}"),
        ),
    }
}

// --- Telemetry, Requests, Connections & Rules ---

pub fn handle_telemetry(state: &WebState) -> Response<BoxBody> {
    let mut snap = state.runtime.telemetry_snapshot();
    // Never leak server local process paths to web clients.
    for req in &mut snap.requests {
        req.process_path = None;
    }
    json_response(StatusCode::OK, &snap)
}

pub fn handle_clear_requests(state: &WebState) -> Response<BoxBody> {
    state.runtime.clear_requests();
    json_response(StatusCode::OK, &json!({ "ok": true }))
}

pub fn handle_get_request_body(
    state: &WebState,
    request_id: &str,
    query: Option<&str>,
) -> Response<BoxBody> {
    let phase = query.and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "phase")
            .map(|(_, v)| v.into_owned())
    });
    let Some(phase) = phase else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "missing_phase",
            "必须指定查询参数 phase=request 或 phase=response",
        );
    };
    if phase != "request" && phase != "response" {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_phase",
            "phase 仅支持 request 或 response",
        );
    }
    match state.runtime.get_request_body(request_id, &phase) {
        Some(payload) => json_response(StatusCode::OK, &payload),
        None => json_error_response(
            StatusCode::NOT_FOUND,
            "body_not_found",
            "未找到对应请求的抓包正文",
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevealHeaderRequest {
    phase: String,
    header_index: usize,
}

pub fn handle_reveal_request_header(
    state: &WebState,
    request_id: &str,
    body: &[u8],
) -> Response<BoxBody> {
    let req: RevealHeaderRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };
    if req.phase != "request" && req.phase != "response" {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_phase",
            "phase 仅支持 request 或 response",
        );
    }
    match state
        .runtime
        .reveal_request_header(request_id, &req.phase, req.header_index)
    {
        Some(raw) => json_response(StatusCode::OK, &raw),
        None => json_error_response(
            StatusCode::NOT_FOUND,
            "header_not_found",
            "未找到对应请求头记录",
        ),
    }
}

pub async fn handle_close_connection(state: &WebState, conn_id: &str) -> Response<BoxBody> {
    match state.runtime.close_connection(conn_id).await {
        Ok(()) => json_response(StatusCode::OK, &json!({ "ok": true })),
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "close_connection_failed",
            &format!("{err:#}"),
        ),
    }
}

pub fn handle_evaluate_rule(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let input: RuleEvalInput = match serde_json::from_slice(body) {
        Ok(i) => i,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("规则测试输入格式无效: {err}"),
            );
        }
    };
    let result = state.runtime.test_rule(input);
    json_response(StatusCode::OK, &result)
}

// --- Outbound & Policy Selection ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OutboundModeRequest {
    mode: OutboundMode,
}

pub async fn handle_set_outbound_mode(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: OutboundModeRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("出站模式格式无效: {err}"),
            );
        }
    };
    match state.runtime.set_outbound_mode(req.mode).await {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "set_outbound_mode_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicySelectionRequest {
    policy_name: String,
}

pub async fn handle_select_policy(
    state: &WebState,
    group_name: &str,
    body: &[u8],
) -> Response<BoxBody> {
    let req: PolicySelectionRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("策略选择格式无效: {err}"),
            );
        }
    };
    match state
        .runtime
        .select_policy(group_name, &req.policy_name)
        .await
    {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "select_policy_failed",
            &format!("{err:#}"),
        ),
    }
}

pub async fn handle_delay_test(state: &WebState, group_name: &str) -> Response<BoxBody> {
    match state.runtime.test_group_delays(group_name).await {
        Ok(results) => json_response(StatusCode::OK, &results),
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "delay_test_failed",
            &format!("{err:#}"),
        ),
    }
}

// --- Management Server TLS & Preferences ---

pub fn handle_get_server_tls(state: &WebState) -> Response<BoxBody> {
    let info = state.tls.info();
    json_response(StatusCode::OK, &info)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TlsCertUploadRequest {
    cert_pem: String,
    key_pem: String,
}

pub fn handle_put_server_tls(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: TlsCertUploadRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("TLS 证书上传格式无效: {err}"),
            );
        }
    };

    match state.tls.replace_certificate(&req.cert_pem, &req.key_pem) {
        Ok(info) => {
            state.host_allowlist.update_tls_sans(&info.sans);
            state.sync_mitm_exclusions();
            json_response(StatusCode::OK, &info)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_tls_certificate",
            &format!("管理证书校验失败: {err:#}"),
        ),
    }
}

fn validate_allowed_hosts(hosts: &[String]) -> Result<(), String> {
    for h in hosts {
        let trimmed = h.trim();
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            || trimmed.contains(['/', '@', '?', '#'])
        {
            return Err(h.clone());
        }
    }
    Ok(())
}

pub async fn handle_get_server_preferences(state: &WebState) -> Response<BoxBody> {
    if let Ok(gw) = state.driver.get_gateway_status().await {
        state.sync_confirmed_webui_cidrs(&gw);
    }
    json_response(StatusCode::OK, &state.get_preferences())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerPreferencesUpdateRequest {
    #[serde(default)]
    session_idle_minutes: Option<u32>,
    #[serde(default)]
    allowed_hosts: Option<Vec<String>>,
    #[serde(default)]
    webui_allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    telemetry_enabled: Option<bool>,
    expected_revision: u64,
    #[serde(default)]
    trial_seconds: Option<u16>,
}

pub async fn handle_put_server_preferences(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ServerPreferencesUpdateRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("服务偏好设置格式无效: {err}"),
            );
        }
    };

    if let Some(mins) = req.session_idle_minutes {
        if !(5..=720).contains(&mins) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_preferences",
                "sessionIdleMinutes 必须在 5 到 720 分钟之间",
            );
        }
    }
    if let Some(ref cidrs) = req.webui_allowed_cidrs {
        for raw in cidrs {
            let trimmed = raw.trim();
            let valid = trimmed.parse::<Ipv4Net>().is_ok() || trimmed.parse::<Ipv4Addr>().is_ok();
            if !valid {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_cidr",
                    &format!("无效的 WebUI 允许来源 IPv4 CIDR: {raw}"),
                );
            }
        }
    }
    if let Some(ref hosts) = req.allowed_hosts {
        if let Err(bad_host) = validate_allowed_hosts(hosts) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_allowed_host",
                &format!("无效的允许访问主机名: {bad_host}"),
            );
        }
    }

    let _lock = state.prefs_mutation_lock.lock().await;
    let current = state.get_preferences();
    if req.expected_revision != current.server_prefs_revision {
        return revision_conflict_response(
            "管理服务设置版本冲突，请刷新后重试",
            current.server_prefs_revision,
            req.expected_revision,
        );
    }

    // If webuiAllowedCidrs changed, ALWAYS run via surge-netd network trial transaction and
    // NEVER overwrite `server-prefs.json` prematurely — `server-prefs.json` is synced only
    // after `surge-netd` confirms the trial.
    let mut started_trial: Option<Value> = None;
    if let Some(ref cidrs) = req.webui_allowed_cidrs {
        match state.driver.get_gateway_status().await {
            Ok(gw) => {
                if *cidrs != gw.config.webui_allowed_cidrs {
                    let ttl = req.trial_seconds.unwrap_or(ipc::DEFAULT_TRIAL_TTL_SECS);
                    if !(ipc::MIN_TRIAL_TTL_SECS..=ipc::MAX_TRIAL_TTL_SECS).contains(&ttl) {
                        return json_error_response(
                            StatusCode::BAD_REQUEST,
                            "invalid_trial_ttl",
                            "试用时长必须在 5 到 300 秒之间",
                        );
                    }
                    let netd_req = NetdRequest::BeginNetworkTrial {
                        candidate: NetworkTrialCandidate {
                            webui_allowed_cidrs: Some(cidrs.clone()),
                            summary: Some("更新 WebUI 允许访问来源范围".to_owned()),
                            ..NetworkTrialCandidate::default()
                        },
                        ttl_secs: ttl,
                    };
                    match state.driver.call(&netd_req).await {
                        Ok(NetdReply::TrialStarted { trial, status }) => {
                            state.sse.publish("trialState", &json!({ "trial": trial }));
                            state.sse.publish("gatewayStatus", &status);
                            started_trial = serde_json::to_value(&trial).ok();
                        }
                        Ok(NetdReply::Error { message, .. }) => {
                            return json_error_response(
                                StatusCode::BAD_REQUEST,
                                "trial_rejected",
                                &message,
                            );
                        }
                        Err(err) => {
                            return json_error_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "netd_unavailable",
                                &format!("无法与 surge-netd 同步 WebUI 访问范围: {err:#}"),
                            );
                        }
                        Ok(other) => {
                            return json_error_response(
                                StatusCode::BAD_GATEWAY,
                                "unexpected_netd_reply",
                                &format!("surge-netd 返回异常应答: {other:?}"),
                            );
                        }
                    }
                }
            }
            Err(err) => {
                if *cidrs != current.webui_allowed_cidrs {
                    return json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "netd_unavailable",
                        &format!(
                            "surge-netd 离线，无法安全试用并更新 WebUI 允许访问来源范围: {err:#}"
                        ),
                    );
                }
            }
        }
    }

    let updated = if req.session_idle_minutes.is_some()
        || req.allowed_hosts.is_some()
        || req.telemetry_enabled.is_some()
    {
        match state.update_preferences_direct(
            req.session_idle_minutes,
            req.allowed_hosts,
            None,
            req.telemetry_enabled,
        ) {
            Ok(updated) => {
                tracing::info!(
                    log_type = "audit",
                    action = "server.preferences.update",
                    telemetry_enabled = updated.telemetry_enabled,
                    server_prefs_revision = updated.server_prefs_revision,
                    trial_started = started_trial.is_some(),
                    "Server preferences updated"
                );
                updated
            }
            Err(err) => {
                return json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "save_preferences_failed",
                    &format!("{err:#}"),
                );
            }
        }
    } else {
        state.get_preferences()
    };

    if let Some(trial) = started_trial {
        let mut val = serde_json::to_value(&updated).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert("pendingTrial".to_owned(), trial);
        }
        json_response(StatusCode::OK, &val)
    } else {
        json_response(StatusCode::OK, &updated)
    }
}
