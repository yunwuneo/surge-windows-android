use super::{QuickJsDisabled, ScriptNotificationSink};
use crate::{
    PersistentStore, ScriptExecutor, ScriptFuture, ScriptLogStore, ScriptRequest,
    ScriptRequestResult, ScriptResponse, ScriptResponseResult, Socks5UpstreamDialer,
};
use anyhow::Result;
use std::{collections::BTreeMap, sync::Arc};
use surge_conf::ScriptEntry;

pub struct QuickJsExecutor;

impl QuickJsExecutor {
    pub fn new(
        _sources: BTreeMap<String, String>,
        _persistent: Arc<PersistentStore>,
        _logs: Arc<ScriptLogStore>,
        _notifications: Option<Arc<dyn ScriptNotificationSink>>,
        _dialer: Socks5UpstreamDialer,
        _blocked_ports: Vec<u16>,
    ) -> Result<Self> {
        Ok(Self)
    }

    pub fn update_sources(&self, _sources: BTreeMap<String, String>) {}

    pub fn block_control_port(&self, _port: u16) {}
}

impl ScriptExecutor for QuickJsExecutor {
    fn execute_http_request<'a>(
        &'a self,
        _script: &'a ScriptEntry,
        _request: ScriptRequest,
    ) -> ScriptFuture<'a, ScriptRequestResult> {
        Box::pin(async { Err(QuickJsDisabled.into()) })
    }

    fn execute_http_response<'a>(
        &'a self,
        _script: &'a ScriptEntry,
        _request: ScriptRequest,
        _response: ScriptResponse,
    ) -> ScriptFuture<'a, ScriptResponseResult> {
        Box::pin(async { Err(QuickJsDisabled.into()) })
    }
}
