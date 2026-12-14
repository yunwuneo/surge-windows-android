#![cfg(target_os = "linux")]

use super::security::{json_error_response, json_response, revision_conflict_response, BoxBody};
use super::WebState;
use crate::ipc::{
    self, ExplicitProxyConfig, FallbackAction, GatewayConfig, GatewayStatus, NetdReply,
    NetdRequest, NetworkTrialCandidate,
};
use http::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GatewayOverviewResponse {
    config: GatewayConfig,
    explicit_proxy: ExplicitProxyConfig,
    status: GatewayStatus,
    ipv6_coverage: ipc::Ipv6Coverage,
    takeover_status: ipc::TakeoverStatus,
    pending_trial: Option<ipc::TrialState>,
    fallback_history: Vec<ipc::FallbackRecord>,
    network_revision: u64,
}

fn overview_from_status(status: GatewayStatus) -> GatewayOverviewResponse {
    GatewayOverviewResponse {
        config: status.config.clone(),
        explicit_proxy: status.explicit_proxy.clone(),
        ipv6_coverage: status.ipv6_coverage,
        takeover_status: status.takeover_status,
        pending_trial: status.pending_trial.clone(),
        fallback_history: status.fallback_history.clone(),
        network_revision: status.network_revision,
        status,
    }
}

// --- Local TUN ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetLocalTunRequest {
    enabled: bool,
    expected_revision: u64,
}

pub async fn handle_set_local_tun(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: SetLocalTunRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("本机 TUN 请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    let current = match state.driver.get_gateway_status().await {
        Ok(s) => s,
        Err(err) => {
            return json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("surge-netd 服务离线，无法切换本机 TUN: {err:#}"),
            );
        }
    };
    if req.expected_revision != current.network_revision {
        return revision_conflict_response(
            "网络配置版本已变更，请刷新后重试",
            current.network_revision,
            req.expected_revision,
        );
    }

    match state
        .driver
        .call(&NetdRequest::SetLocalTun {
            enabled: req.enabled,
        })
        .await
    {
        Ok(NetdReply::Status { status }) => {
            state
                .driver
                .set_local_tun_override(status.local_tun_enabled);
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sse.publish("gatewayStatus", &status);
            let runtime_status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &runtime_status);
            json_response(StatusCode::OK, &runtime_status)
        }
        Ok(NetdReply::Ok {
            status: Some(status),
            ..
        }) => {
            state
                .driver
                .set_local_tun_override(status.local_tun_enabled);
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sse.publish("gatewayStatus", &status);
            let runtime_status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &runtime_status);
            json_response(StatusCode::OK, &runtime_status)
        }
        Ok(NetdReply::Ok { status: None, .. }) => {
            state.driver.set_local_tun_override(req.enabled);
            let runtime_status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &runtime_status);
            json_response(StatusCode::OK, &runtime_status)
        }
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("{err:#}"),
        ),
    }
}

// --- Explicit Proxy ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplicitProxyUpdateRequest {
    lan_enabled: bool,
    #[serde(default)]
    listen_interface: Option<String>,
    #[serde(default)]
    listen_ip: Option<String>,
    http_port: u16,
    #[serde(default)]
    socks_port: Option<u16>,
    #[serde(default)]
    allowed_cidrs: Vec<String>,
    expected_revision: u64,
    #[serde(default)]
    trial_seconds: Option<u16>,
}

pub async fn handle_set_explicit_proxy(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ExplicitProxyUpdateRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("显式代理请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    let current = match state.driver.get_gateway_status().await {
        Ok(s) => s,
        Err(err) => {
            return json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("surge-netd 服务离线，无法修改显式代理配置: {err:#}"),
            );
        }
    };
    if req.expected_revision != current.network_revision {
        return revision_conflict_response(
            "网络配置版本已变更，请刷新后重试",
            current.network_revision,
            req.expected_revision,
        );
    }

    let config = ExplicitProxyConfig {
        lan_enabled: req.lan_enabled,
        listen_interface: req.listen_interface,
        listen_ip: req.listen_ip,
        http_port: req.http_port,
        socks_port: req.socks_port,
        allowed_cidrs: req.allowed_cidrs,
    };

    if let Some(ttl) = req.trial_seconds {
        if !(ipc::MIN_TRIAL_TTL_SECS..=ipc::MAX_TRIAL_TTL_SECS).contains(&ttl) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_trial_ttl",
                "试用时长必须在 5 到 300 秒之间",
            );
        }
        let netd_req = NetdRequest::BeginNetworkTrial {
            candidate: NetworkTrialCandidate {
                explicit_proxy: Some(config),
                summary: Some("更新局域网显式代理入口".to_owned()),
                ..NetworkTrialCandidate::default()
            },
            ttl_secs: ttl,
        };
        return match state.driver.call(&netd_req).await {
            Ok(NetdReply::TrialStarted { trial, status }) => {
                state.sync_blocked_endpoints_from_gateway(&status);
                state.sse.publish("trialState", &json!({ "trial": trial }));
                state.sse.publish("gatewayStatus", &status);
                json_response(
                    StatusCode::OK,
                    &json!({
                        "trialId": trial.trial_id,
                        "expiresAt": trial.expires_at,
                        "trial": trial,
                        "status": status,
                    }),
                )
            }
            Ok(NetdReply::Error { code, message }) => {
                json_error_response(StatusCode::BAD_REQUEST, &code, &message)
            }
            Err(err) => json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("{err:#}"),
            ),
            Ok(other) => json_error_response(
                StatusCode::BAD_GATEWAY,
                "unexpected_netd_reply",
                &format!("surge-netd 返回异常应答: {other:?}"),
            ),
        };
    }

    match state
        .driver
        .call(&NetdRequest::SetExplicitProxy { config })
        .await
    {
        Ok(NetdReply::Status { status })
        | Ok(NetdReply::Ok {
            status: Some(status),
            ..
        }) => {
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &overview_from_status(*status))
        }
        Ok(NetdReply::Ok { status: None, .. }) => {
            let (status, _) = state.driver.get_gateway_status_or_degraded().await;
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &overview_from_status(status))
        }
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("{err:#}"),
        ),
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

// --- Gateway Overview, Preflight, Config & Trial ---

pub async fn handle_get_gateway(state: &WebState) -> Response<BoxBody> {
    let (status, _) = state.driver.get_gateway_status_or_degraded().await;
    json_response(StatusCode::OK, &overview_from_status(status))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreflightGatewayRequest {
    candidate: GatewayConfig,
}

pub async fn handle_preflight_gateway(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: PreflightGatewayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("网关预检请求格式无效: {err}"),
            );
        }
    };

    match state
        .driver
        .call(&NetdRequest::PreflightGateway {
            candidate: req.candidate,
        })
        .await
    {
        Ok(NetdReply::Preflight { report }) => json_response(StatusCode::OK, &report),
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("surge-netd 服务离线，无法执行网关预检: {err:#}"),
        ),
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GatewayConfigUpdateRequest {
    candidate: GatewayConfig,
    #[serde(default)]
    trial_seconds: Option<u16>,
    expected_revision: u64,
}

pub async fn handle_put_gateway_config(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: GatewayConfigUpdateRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("网关配置更新格式无效: {err}"),
            );
        }
    };

    let ttl = req.trial_seconds.unwrap_or(ipc::DEFAULT_TRIAL_TTL_SECS);
    if !(ipc::MIN_TRIAL_TTL_SECS..=ipc::MAX_TRIAL_TTL_SECS).contains(&ttl) {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_trial_ttl",
            "试用时长必须在 5 到 300 秒之间",
        );
    }

    let _lock = state.network_mutation_lock.lock().await;
    let current = match state.driver.get_gateway_status().await {
        Ok(s) => s,
        Err(err) => {
            return json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("surge-netd 服务离线，无法更新网关配置: {err:#}"),
            );
        }
    };
    if req.expected_revision != current.network_revision {
        return revision_conflict_response(
            "网络配置版本已变更，请刷新后重试",
            current.network_revision,
            req.expected_revision,
        );
    }

    let summary = if req.candidate.enabled {
        format!("启用/更新旁路网关（接口 {}）", req.candidate.lan_interface)
    } else {
        "关闭旁路网关并清理转发规则".to_owned()
    };

    let netd_req = NetdRequest::BeginNetworkTrial {
        candidate: NetworkTrialCandidate {
            gateway: Some(req.candidate),
            summary: Some(summary),
            ..NetworkTrialCandidate::default()
        },
        ttl_secs: ttl,
    };

    match state.driver.call(&netd_req).await {
        Ok(NetdReply::TrialStarted { trial, status }) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.config",
                outcome = "trial_started",
                gateway_enabled = status.config.enabled,
                trial_id = %trial.trial_id,
                "Gateway configuration trial started"
            );
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sse.publish("trialState", &json!({ "trial": trial }));
            state.sse.publish("gatewayStatus", &status);
            json_response(
                StatusCode::OK,
                &json!({
                    "trialId": trial.trial_id,
                    "expiresAt": trial.expires_at,
                    "trial": trial,
                    "status": status,
                }),
            )
        }
        Ok(NetdReply::Error { code, message }) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.config",
                outcome = "rejected",
                error_code = %code,
                "Gateway configuration update rejected"
            );
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.config",
                outcome = "netd_unavailable",
                "Gateway configuration update failed: surge-netd unavailable"
            );
            json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("{err:#}"),
            )
        }
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfirmTrialRequest {
    trial_id: String,
}

pub async fn handle_confirm_trial(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ConfirmTrialRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("确认试用请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    match state
        .driver
        .call(&NetdRequest::ConfirmNetworkTrial {
            trial_id: req.trial_id,
        })
        .await
    {
        Ok(NetdReply::TrialResolved {
            confirmed, status, ..
        }) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.trial.confirm",
                outcome = if confirmed { "confirmed" } else { "rejected" },
                gateway_enabled = status.config.enabled,
                network_revision = status.network_revision,
                "Gateway trial confirmation processed"
            );
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sync_confirmed_webui_cidrs(&status);
            state
                .sse
                .publish("trialState", &json!({ "trial": status.pending_trial }));
            state.sse.publish("gatewayStatus", &status);
            let runtime_status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &runtime_status);
            json_response(
                StatusCode::OK,
                &json!({
                    "confirmed": confirmed,
                    "networkRevision": status.network_revision,
                    "status": status,
                }),
            )
        }
        Ok(NetdReply::Error { code, message }) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.trial.confirm",
                outcome = "rejected",
                error_code = %code,
                "Gateway trial confirmation rejected"
            );
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => {
            tracing::info!(
                log_type = "audit",
                action = "gateway.trial.confirm",
                outcome = "netd_unavailable",
                "Gateway trial confirmation failed: surge-netd unavailable"
            );
            json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "netd_unavailable",
                &format!("{err:#}"),
            )
        }
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackTrialRequest {
    #[serde(default)]
    trial_id: Option<String>,
}

pub async fn handle_rollback_trial(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req = if body.is_empty() {
        RollbackTrialRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    &format!("回滚试用请求格式无效: {err}"),
                );
            }
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    match state
        .driver
        .call(&NetdRequest::RollbackNetworkTrial {
            trial_id: req.trial_id,
        })
        .await
    {
        Ok(NetdReply::TrialResolved {
            rolled_back,
            status,
            ..
        }) => {
            state.sync_blocked_endpoints_from_gateway(&status);
            state.sync_confirmed_webui_cidrs(&status);
            state
                .sse
                .publish("trialState", &json!({ "trial": status.pending_trial }));
            state.sse.publish("gatewayStatus", &status);
            let runtime_status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &runtime_status);
            json_response(
                StatusCode::OK,
                &json!({
                    "rolledBack": rolled_back,
                    "status": status,
                }),
            )
        }
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("{err:#}"),
        ),
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

// --- Fallback Override & IPv6 Confirmation ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FallbackOverrideRequest {
    action: String,
    #[serde(default)]
    fallback_dns: Option<String>,
}

pub async fn handle_gateway_fallback(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: FallbackOverrideRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("故障切换请求格式无效: {err}"),
            );
        }
    };

    let action = match req.action.as_str() {
        "activate_direct" => FallbackAction::ActivateDirect {
            fallback_dns: req.fallback_dns,
        },
        "restore_fail_closed" => FallbackAction::RestoreFailClosed {},
        _ => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_fallback_action",
                "action 仅支持 activate_direct 或 restore_fail_closed",
            );
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    match state
        .driver
        .call(&NetdRequest::SetFallbackOverride { action })
        .await
    {
        Ok(NetdReply::Status { status })
        | Ok(NetdReply::Ok {
            status: Some(status),
            ..
        }) => {
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Ok(NetdReply::Ok { status: None, .. }) => {
            let (status, _) = state.driver.get_gateway_status_or_degraded().await;
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("{err:#}"),
        ),
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ipv6ConfirmRequest {
    confirmed_ipv4_only: bool,
}

pub async fn handle_gateway_ipv6_confirm(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: Ipv6ConfirmRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("IPv6 确认请求格式无效: {err}"),
            );
        }
    };

    let _lock = state.network_mutation_lock.lock().await;
    match state
        .driver
        .call(&NetdRequest::SetIpv6Confirmation {
            confirmed_ipv4_only: req.confirmed_ipv4_only,
        })
        .await
    {
        Ok(NetdReply::Status { status })
        | Ok(NetdReply::Ok {
            status: Some(status),
            ..
        }) => {
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Ok(NetdReply::Ok { status: None, .. }) => {
            let (status, _) = state.driver.get_gateway_status_or_degraded().await;
            state.sse.publish("gatewayStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Ok(NetdReply::Error { code, message }) => {
            json_error_response(StatusCode::BAD_REQUEST, &code, &message)
        }
        Err(err) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "netd_unavailable",
            &format!("{err:#}"),
        ),
        Ok(other) => json_error_response(
            StatusCode::BAD_GATEWAY,
            "unexpected_netd_reply",
            &format!("surge-netd 返回异常应答: {other:?}"),
        ),
    }
}
