use crate::compiler::{compile_to_singbox, parse_listen_port, CompileOptions, OutboundMode};
use crate::installer::{
    download_official_singbox, ensure_geoip_cn_srs, geoip_cn_srs_path, locate_singbox_binary,
    probe_kernel_status, KernelStatus,
};
use crate::platform::{
    default_platform_hooks, PlatformNetworkHooks, SystemProxyState, TunDescriptor, TunPreparation,
};
use crate::telemetry::{ClashConnectionsFrame, TelemetrySnapshot, TelemetryStore};
use crate::{ruleset, write_atomic};
use anyhow::{Context, Result};
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use surge_conf::{
    evaluate_rules_with_rulesets, parse_surge_conf, CachedRuleSet, RuleEvalInput, RuleKind,
    RuleTraceResult, SurgeConfig,
};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub engine_running: bool,
    pub demo_mode: bool,
    pub outbound_mode: OutboundMode,
    pub system_proxy: SystemProxyState,
    pub tun_enabled: bool,
    pub is_elevated: bool,
    pub platform: String,
    pub active_profile_name: String,
    pub mixed_listen: String,
    pub controller_addr: String,
    pub kernel: KernelStatus,
    pub last_error: Option<String>,
    pub selected_policies: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub name: String,
    pub raw_content: String,
    pub parsed: SurgeConfig,
    pub compiled_singbox_json: String,
    pub compiler_warnings: Vec<String>,
}

struct StateData {
    active_profile_name: String,
    raw_conf: String,
    parsed_conf: SurgeConfig,
    cached_rulesets: Arc<BTreeMap<String, CachedRuleSet>>,
    outbound_mode: OutboundMode,
    tun_enabled: bool,
    demo_mode: bool,
    selected_policies: BTreeMap<String, String>,
    mixed_port: u16,
    socks_port: Option<u16>,
    controller_addr: String,
    last_error: Option<String>,
}

struct ProcessSupervisor {
    child: Option<Child>,
    active_outbound_tags: Vec<String>,
    ws_tasks: Vec<JoinHandle<()>>,
    demo_task: Option<JoinHandle<()>>,
}

pub struct SurgeRuntime {
    data_dir: PathBuf,
    profiles_dir: PathBuf,
    platform: Arc<dyn PlatformNetworkHooks>,
    state: Arc<RwLock<StateData>>,
    supervisor: Mutex<ProcessSupervisor>,
    telemetry: Arc<TelemetryStore>,
}

impl SurgeRuntime {
    pub fn new(data_dir: PathBuf, default_conf_text: &str) -> Result<Arc<Self>> {
        let profiles_dir = data_dir.join("profiles");
        fs::create_dir_all(&profiles_dir)?;

        let default_profile_path = profiles_dir.join("default.conf");
        if !default_profile_path.exists() {
            fs::write(&default_profile_path, default_conf_text)?;
        }

        let raw_conf = fs::read_to_string(&default_profile_path)
            .unwrap_or_else(|_| default_conf_text.to_string());
        let parsed_conf = parse_surge_conf(&raw_conf);
        let mixed_port = parse_listen_port(&parsed_conf.general.http_listen, 6152);
        let socks_port = Some(parse_listen_port(&parsed_conf.general.socks5_listen, 6153));

        let selected_policies =
            selections_for_config(&parsed_conf, &load_selected_policies(&data_dir));
        let cached_rulesets =
            Arc::new(ruleset::load_cached_surge_rulesets(&parsed_conf, &data_dir));

        Ok(Arc::new(Self {
            data_dir,
            profiles_dir,
            platform: default_platform_hooks(),
            state: Arc::new(RwLock::new(StateData {
                active_profile_name: "default.conf".to_string(),
                raw_conf,
                parsed_conf,
                cached_rulesets,
                outbound_mode: OutboundMode::Rule,
                tun_enabled: false,
                demo_mode: false,
                selected_policies,
                mixed_port,
                socks_port,
                controller_addr: "127.0.0.1:19090".to_string(),
                last_error: None,
            })),
            supervisor: Mutex::new(ProcessSupervisor {
                child: None,
                active_outbound_tags: Vec::new(),
                ws_tasks: Vec::new(),
                demo_task: None,
            }),
            telemetry: TelemetryStore::new(),
        }))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn clear_requests(&self) {
        self.telemetry.clear_requests();
    }

    pub async fn status(&self) -> RuntimeStatus {
        let mut sup = self.supervisor.lock().await;
        if let Some(ref mut child) = sup.child {
            if let Ok(Some(exit_status)) = child.try_wait() {
                sup.child = None;
                sup.active_outbound_tags.clear();
                for t in sup.ws_tasks.drain(..) {
                    t.abort();
                }
                self.state.write().last_error =
                    Some(format!("sing-box 进程已退出 (状态码: {exit_status})"));
            }
        }
        let running = sup.child.is_some();
        drop(sup);

        let kernel = probe_kernel_status(&self.data_dir).await;
        let sys_proxy = self.platform.get_system_proxy().unwrap_or_default();
        let is_elevated = self.platform.is_elevated();
        let platform_name = self.platform.platform_name().to_string();

        let guard = self.state.read();
        RuntimeStatus {
            engine_running: running,
            demo_mode: guard.demo_mode,
            outbound_mode: guard.outbound_mode,
            system_proxy: sys_proxy,
            tun_enabled: guard.tun_enabled,
            is_elevated,
            platform: platform_name,
            active_profile_name: guard.active_profile_name.clone(),
            mixed_listen: format!("127.0.0.1:{}", guard.mixed_port),
            controller_addr: guard.controller_addr.clone(),
            kernel,
            last_error: guard.last_error.clone(),
            selected_policies: guard.selected_policies.clone(),
        }
    }

    pub fn list_profiles(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        names.push(name.to_string());
                    }
                }
            }
        }
        names.sort();
        names
    }

    pub fn current_profile_summary(&self) -> ProfileSummary {
        let guard = self.state.read();
        let plan = compile_to_singbox(&guard.parsed_conf, &self.build_compile_opts(&guard, None));
        let pretty_json = serde_json::to_string_pretty(&plan.config_json).unwrap_or_default();

        ProfileSummary {
            name: guard.active_profile_name.clone(),
            raw_content: guard.raw_conf.clone(),
            parsed: guard.parsed_conf.clone(),
            compiled_singbox_json: pretty_json,
            compiler_warnings: plan.warnings,
        }
    }

    pub async fn save_and_apply_profile(
        self: &Arc<Self>,
        profile_name: &str,
        raw_content: &str,
    ) -> Result<ProfileSummary> {
        let sanitized = if profile_name.ends_with(".conf") {
            profile_name.to_string()
        } else {
            format!("{profile_name}.conf")
        };

        let target_path = self.profiles_dir.join(&sanitized);
        fs::write(&target_path, raw_content)?;

        let parsed = parse_surge_conf(raw_content);
        let mixed_port = parse_listen_port(&parsed.general.http_listen, 6152);
        let socks_port = Some(parse_listen_port(&parsed.general.socks5_listen, 6153));
        let cached_rulesets =
            Arc::new(ruleset::load_cached_surge_rulesets(&parsed, &self.data_dir));

        {
            let mut guard = self.state.write();
            let mut saved_selections = guard.selected_policies.clone();
            saved_selections.extend(load_selected_policies(&self.data_dir));
            let updated_selections = selections_for_config(&parsed, &saved_selections);
            store_selected_policies(&self.data_dir, &updated_selections)?;

            guard.active_profile_name = sanitized;
            guard.raw_conf = raw_content.to_string();
            guard.mixed_port = mixed_port;
            guard.socks_port = socks_port;

            guard.selected_policies = updated_selections;
            guard.parsed_conf = parsed;
            guard.cached_rulesets = cached_rulesets;
            guard.last_error = None;
        }

        let is_running = self.supervisor.lock().await.child.is_some();
        if is_running {
            self.restart_engine().await?;
        }

        Ok(self.current_profile_summary())
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_name: &str) -> Result<ProfileSummary> {
        let path = self.profiles_dir.join(profile_name);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("读取配置文件 {} 失败", path.display()))?;
        self.save_and_apply_profile(profile_name, &content).await
    }

    pub async fn apply_sgmodule_to_active(
        self: &Arc<Self>,
        module_text: &str,
        args: BTreeMap<String, String>,
    ) -> Result<ProfileSummary> {
        {
            let mut guard = self.state.write();
            guard.parsed_conf.apply_sgmodule(module_text, &args);
            guard.cached_rulesets = Arc::new(ruleset::load_cached_surge_rulesets(
                &guard.parsed_conf,
                &self.data_dir,
            ));
        }
        let is_running = self.supervisor.lock().await.child.is_some();
        if is_running {
            self.restart_engine().await?;
        }
        Ok(self.current_profile_summary())
    }

    pub fn test_rule(&self, input: RuleEvalInput) -> RuleTraceResult {
        let guard = self.state.read();
        evaluate_rules_with_rulesets(
            &guard.parsed_conf,
            &input,
            &guard.selected_policies,
            &guard.cached_rulesets,
        )
    }

    pub async fn install_kernel(&self) -> Result<KernelStatus> {
        let status = download_official_singbox(&self.data_dir).await?;
        self.state.write().last_error = None;
        Ok(status)
    }

    pub async fn set_demo_mode(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let mut sup = self.supervisor.lock().await;
        if let Some(handle) = sup.demo_task.take() {
            handle.abort();
        }

        self.state.write().demo_mode = enabled;
        if enabled {
            let state_ref = Arc::clone(&self.state);
            let telemetry_ref = Arc::clone(&self.telemetry);
            sup.demo_task = Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_millis(900));
                loop {
                    interval.tick().await;
                    let (cfg, selections) = {
                        let g = state_ref.read();
                        if !g.demo_mode {
                            break;
                        }
                        (g.parsed_conf.clone(), g.selected_policies.clone())
                    };
                    telemetry_ref.tick_demo_traffic(&cfg, &selections);
                }
            }));
        } else {
            self.telemetry.reset_on_stop();
        }
        drop(sup);

        Ok(self.status().await)
    }

    pub async fn start_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        // Turn off simulated demo traffic if real engine starts
        let _ = self.set_demo_mode(false).await;

        let bin_path = locate_singbox_binary(&self.data_dir).context(
            "未检测到 sing-box 内核。请先点击「一键下载官方 sing-box 内核」或将 sing-box.exe 放入环境变量 PATH。",
        )?;

        let mut tun_fd = None;
        let tun_enabled = self.state.read().tun_enabled;
        if tun_enabled {
            match self.platform.prepare_tun(&TunDescriptor::default())? {
                TunPreparation::ManagedByCore => {}
                TunPreparation::ProvidedFd(fd) => tun_fd = Some(fd),
            }
        }

        let parsed_for_sync = self.state.read().parsed_conf.clone();
        tokio::join!(
            ruleset::sync_remote_rulesets(&parsed_for_sync, &self.data_dir),
            async {
                if parsed_for_sync.rules.iter().any(|rule| {
                    rule.kind == RuleKind::GeoIp && rule.pattern.eq_ignore_ascii_case("CN")
                }) && !geoip_cn_srs_path(&self.data_dir).is_file()
                {
                    ensure_geoip_cn_srs(&self.data_dir).await;
                }
            }
        );

        let (plan, controller_addr) = {
            let mut guard = self.state.write();
            guard.cached_rulesets = Arc::new(ruleset::load_cached_surge_rulesets(
                &guard.parsed_conf,
                &self.data_dir,
            ));
            let opts = self.build_compile_opts(&guard, tun_fd);
            let plan = compile_to_singbox(&guard.parsed_conf, &opts);
            (plan, guard.controller_addr.clone())
        };

        let runtime_cfg_path = self.data_dir.join("sing-box.generated.json");
        fs::write(
            &runtime_cfg_path,
            serde_json::to_string_pretty(&plan.config_json)?,
        )?;

        // Validate generated config via `sing-box check -c ...` before spawning daemon!
        let mut check_cmd = Command::new(&bin_path);
        check_cmd.arg("check").arg("-c").arg(&runtime_cfg_path);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            check_cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let check_out = check_cmd
            .output()
            .await
            .context("调用 sing-box check 校验配置失败")?;
        if !check_out.status.success() {
            let stderr = String::from_utf8_lossy(&check_out.stderr)
                .trim()
                .to_string();
            self.state.write().last_error = Some(stderr.clone());
            anyhow::bail!("sing-box 配置校验未通过: {stderr}");
        }

        self.stop_engine_internal(false).await?;

        let mut run_cmd = Command::new(&bin_path);
        run_cmd
            .arg("run")
            .arg("-c")
            .arg(&runtime_cfg_path)
            .arg("-D")
            .arg(&self.data_dir)
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            run_cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = run_cmd.spawn().context("启动 sing-box 守护进程失败")?;
        let ws_tasks = self.spawn_clash_ws_subscribers(&controller_addr);

        {
            let mut sup = self.supervisor.lock().await;
            sup.child = Some(child);
            sup.active_outbound_tags = plan.active_outbound_tags;
            sup.ws_tasks = ws_tasks;
        }
        self.state.write().last_error = None;

        // Give sing-box 250ms to bind mixed port & Clash API
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        Ok(self.status().await)
    }

    pub async fn stop_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        self.stop_engine_internal(true).await?;
        Ok(self.status().await)
    }

    pub async fn restart_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        self.stop_engine_internal(false).await?;
        self.start_engine().await
    }

    async fn stop_engine_internal(&self, disable_sys_proxy: bool) -> Result<()> {
        let mut sup = self.supervisor.lock().await;
        for handle in sup.ws_tasks.drain(..) {
            handle.abort();
        }
        if let Some(mut child) = sup.child.take() {
            let _ = child.kill().await;
        }
        sup.active_outbound_tags.clear();
        drop(sup);

        if disable_sys_proxy {
            if let Ok(curr) = self.platform.get_system_proxy() {
                if curr.enabled {
                    let _ = self.platform.set_system_proxy(false, "", &[]);
                }
            }
        }
        self.telemetry.reset_on_stop();
        Ok(())
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<RuntimeStatus> {
        let (server, bypass) = {
            let guard = self.state.read();
            (
                format!("127.0.0.1:{}", guard.mixed_port),
                guard.parsed_conf.general.skip_proxy.clone(),
            )
        };
        self.platform.set_system_proxy(enabled, &server, &bypass)?;
        Ok(self.status().await)
    }

    pub async fn set_tun_enabled(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        if enabled {
            let _ = self.platform.prepare_tun(&TunDescriptor::default())?;
        }
        self.state.write().tun_enabled = enabled;
        let is_running = self.supervisor.lock().await.child.is_some();
        if is_running {
            self.restart_engine().await?;
        }
        Ok(self.status().await)
    }

    pub async fn set_outbound_mode(self: &Arc<Self>, mode: OutboundMode) -> Result<RuntimeStatus> {
        self.state.write().outbound_mode = mode;
        let is_running = self.supervisor.lock().await.child.is_some();
        if is_running {
            self.restart_engine().await?;
        }
        Ok(self.status().await)
    }

    pub async fn select_policy(
        self: &Arc<Self>,
        group_name: &str,
        policy_name: &str,
    ) -> Result<RuntimeStatus> {
        let involves_reject = {
            let mut guard = self.state.write();
            let mut selections = guard.selected_policies.clone();
            let prev = selections.insert(group_name.to_string(), policy_name.to_string());
            store_selected_policies(&self.data_dir, &selections)?;
            guard.selected_policies = selections;
            prev.is_some_and(|choice| choice.eq_ignore_ascii_case("REJECT"))
                || policy_name.eq_ignore_ascii_case("REJECT")
        };

        let is_running = self.supervisor.lock().await.child.is_some();
        if is_running {
            if involves_reject {
                // `sing-box 1.12+` compiles REJECT into route actions rather than selector members
                self.restart_engine().await?;
            } else {
                let controller = self.state.read().controller_addr.clone();
                let url = format!(
                    "http://{controller}/proxies/{}",
                    urlencoding_segment(group_name)
                );
                let client = local_clash_client(5_000)?;
                let _ = client
                    .put(&url)
                    .json(&serde_json::json!({ "name": policy_name }))
                    .send()
                    .await;
            }
        }

        Ok(self.status().await)
    }

    pub async fn test_group_delays(
        &self,
        group_name: &str,
    ) -> Result<BTreeMap<String, Option<u64>>> {
        let active_tags = {
            let supervisor = self.supervisor.lock().await;
            if supervisor.child.is_none() {
                anyhow::bail!("请先启动内核后再测试节点延迟");
            }
            supervisor.active_outbound_tags.clone()
        };
        let (targets, timeout_ms, controller) = {
            let guard = self.state.read();
            (
                group_delay_targets(&guard.parsed_conf, group_name, &active_tags),
                guard.parsed_conf.general.test_timeout_secs * 1000,
                guard.controller_addr.clone(),
            )
        };

        let client = local_clash_client(timeout_ms + 1_500)?;
        let telemetry = Arc::clone(&self.telemetry);

        let pairs: Vec<(String, Option<u64>)> = futures_util::stream::iter(targets)
            .map(|(member, tag, test_url)| {
                let client = client.clone();
                let controller = controller.clone();
                let telemetry = Arc::clone(&telemetry);
                async move {
                    let delay_url = format!(
                        "http://{controller}/proxies/{}/delay",
                        urlencoding_segment(&tag)
                    );
                    let resp = client
                        .get(&delay_url)
                        .query(&[
                            ("url", test_url.as_str()),
                            ("timeout", &timeout_ms.to_string()),
                        ])
                        .send()
                        .await;

                    let delay = match resp {
                        Ok(r) if r.status().is_success() => r
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|v| v.get("delay").and_then(|d| d.as_u64())),
                        _ => None,
                    };

                    telemetry.record_node_delay(member.clone(), delay);
                    (member, delay)
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;

        let mut results = BTreeMap::new();
        for (member, delay) in pairs {
            results.insert(member, delay);
        }

        Ok(results)
    }

    pub async fn close_connection(&self, conn_id: &str) -> Result<()> {
        let controller = self.state.read().controller_addr.clone();
        let url = format!("http://{controller}/connections/{conn_id}");
        let client = local_clash_client(3_000)?;
        let _ = client.delete(&url).send().await;
        Ok(())
    }

    fn build_compile_opts(&self, guard: &StateData, tun_fd: Option<i32>) -> CompileOptions {
        let srs = geoip_cn_srs_path(&self.data_dir);
        let remote_rule_sets =
            ruleset::load_cached_ruleset_json_map(&guard.parsed_conf, &self.data_dir);
        CompileOptions {
            outbound_mode: guard.outbound_mode,
            tun_enabled: guard.tun_enabled,
            tun_file_descriptor: tun_fd,
            mixed_port: guard.mixed_port,
            socks_port: guard.socks_port,
            controller_addr: guard.controller_addr.clone(),
            controller_secret: String::new(),
            selected_policies: guard.selected_policies.clone(),
            local_geoip_cn_srs: srs.is_file().then_some(srs),
            remote_rule_sets,
        }
    }

    fn spawn_clash_ws_subscribers(&self, controller_addr: &str) -> Vec<JoinHandle<()>> {
        let traffic_url = format!("ws://{controller_addr}/traffic");
        let conn_url = format!("ws://{controller_addr}/connections");

        let telemetry_for_traffic = Arc::clone(&self.telemetry);
        let t1 = tokio::spawn(async move {
            loop {
                if let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&traffic_url).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                                let up = val.get("up").and_then(|v| v.as_u64()).unwrap_or(0);
                                let down = val.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
                                telemetry_for_traffic.record_traffic_rate(up, down);
                            }
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            }
        });

        let telemetry_for_conns = Arc::clone(&self.telemetry);
        let state_for_conns = Arc::clone(&self.state);
        let t2 = tokio::spawn(async move {
            loop {
                if let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&conn_url).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(frame) = serde_json::from_str::<ClashConnectionsFrame>(&txt) {
                                let (cfg, selections, rulesets) = {
                                    let g = state_for_conns.read();
                                    (
                                        g.parsed_conf.clone(),
                                        g.selected_policies.clone(),
                                        Arc::clone(&g.cached_rulesets),
                                    )
                                };
                                telemetry_for_conns.ingest_clash_frame(
                                    frame,
                                    &cfg,
                                    &selections,
                                    &rulesets,
                                );
                            }
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            }
        });

        vec![t1, t2]
    }
}

const SELECTED_POLICIES_FILE: &str = "selected-policies.json";

fn load_selected_policies(data_dir: &Path) -> BTreeMap<String, String> {
    fs::read(data_dir.join(SELECTED_POLICIES_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_selected_policies(data_dir: &Path, selections: &BTreeMap<String, String>) -> Result<()> {
    write_atomic(
        &data_dir.join(SELECTED_POLICIES_FILE),
        &serde_json::to_vec_pretty(selections)?,
    )
    .context("Could not save policy selections")
}

fn selections_for_config(
    config: &SurgeConfig,
    saved: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    config
        .proxy_groups
        .iter()
        .filter_map(|group| {
            let choice = saved
                .get(&group.name)
                .filter(|choice| group.proxies.contains(choice))
                .or_else(|| group.proxies.first())?;
            Some((group.name.clone(), choice.clone()))
        })
        .collect()
}

fn group_delay_targets(
    config: &SurgeConfig,
    group_name: &str,
    active_outbound_tags: &[String],
) -> Vec<(String, String, String)> {
    let Some(group) = config
        .proxy_groups
        .iter()
        .find(|group| group.name == group_name)
    else {
        return Vec::new();
    };
    let proxy_url = group
        .test_url
        .as_ref()
        .unwrap_or(&config.general.proxy_test_url);
    group
        .proxies
        .iter()
        .filter_map(|member| {
            let (tag, url) = if member.eq_ignore_ascii_case("DIRECT") {
                ("DIRECT", &config.general.internet_test_url)
            } else {
                (member.as_str(), proxy_url)
            };
            active_outbound_tags
                .iter()
                .any(|active| active == tag)
                .then(|| (member.clone(), tag.to_string(), url.clone()))
        })
        .collect()
}

fn local_clash_client(timeout_ms: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build()?)
}

fn urlencoding_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selects_policies_across_restarts_and_discards_stale_choices() {
        let data = tempfile::tempdir().unwrap();
        let original = "[Proxy Group]\nMain = select, DIRECT, REJECT\nOld = select, DIRECT\n[Rule]\nFINAL,Main\n";
        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        runtime.select_policy("Main", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        assert_eq!(runtime.status().await.selected_policies["Main"], "REJECT");
        let changed = "[Proxy Group]\nMain = select, DIRECT\n[Rule]\nFINAL,Main\n";
        fs::write(data.path().join("profiles/default.conf"), changed).unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        let expected = BTreeMap::from([("Main".into(), "DIRECT".into())]);
        assert_eq!(runtime.status().await.selected_policies, expected);
        runtime
            .save_and_apply_profile("default.conf", changed)
            .await
            .unwrap();
        assert_eq!(load_selected_policies(data.path()), expected);
    }

    #[tokio::test]
    async fn restores_imported_profile_selections_and_migrates_lists_while_stopped() {
        let data = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().into(), "[Rule]\nFINAL,DIRECT\n").unwrap();
        let url = "https://example.com/domains.list";
        fs::create_dir_all(ruleset::remote_ruleset_dir(data.path())).unwrap();
        fs::write(
            ruleset::ruleset_list_path(data.path(), url),
            "exact.example\n.suffix.example\n",
        )
        .unwrap();
        fs::write(ruleset::ruleset_json_path(data.path(), url), r#"{"version":3,"rules":[{"domain":["exact.example"],"domain_suffix":["suffix.example"]}]}"#).unwrap();
        let profile = format!("[Proxy Group]\nImported = select, DIRECT, REJECT\n[Rule]\nDOMAIN-SET,{url},Imported\nFINAL,DIRECT\n");
        let summary = runtime
            .save_and_apply_profile("imported", &profile)
            .await
            .unwrap();
        assert!(summary
            .compiled_singbox_json
            .contains(&ruleset::ruleset_tag_for_url(url)));
        assert!(summary.compiler_warnings.is_empty());
        runtime.select_policy("Imported", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), "").unwrap();
        runtime.switch_profile("imported.conf").await.unwrap();
        let trace = runtime.test_rule(RuleEvalInput {
            url_or_host: "child.suffix.example".into(),
            ..Default::default()
        });
        assert_eq!(trace.matched_rule.unwrap().line_number, 4);
        assert_eq!(trace.final_leaf_policy, "REJECT");
    }

    #[test]
    fn delay_targets_use_direct_probe_and_only_compiled_outbounds() {
        let config = parse_surge_conf("[General]\ninternet-test-url = https://internet.example/\nproxy-test-url = https://proxy.example/\n[Proxy]\nSupported = socks5, example.com, 1080\nLegacy = snell, example.com, 443\n[Proxy Group]\nGroup = select, Direct, Supported, REJECT, Legacy, url=https://group.example/\n");
        let plan = compile_to_singbox(&config, &CompileOptions::default());
        assert_eq!(
            group_delay_targets(&config, "Group", &plan.active_outbound_tags),
            vec![
                (
                    "Direct".into(),
                    "DIRECT".into(),
                    "https://internet.example/".into()
                ),
                (
                    "Supported".into(),
                    "Supported".into(),
                    "https://group.example/".into()
                ),
            ]
        );
    }
}
