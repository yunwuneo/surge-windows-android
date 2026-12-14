# M0 · Windows 命令与 Linux 管理能力对照

以 `dcc0bea` 的 [Tauri 命令注册表](../src-tauri/src/lib.rs) 为准，覆盖 55 个命令。每个命令只归入一组。此表用于 [M1–M4 验收](./linux-server-roadmap.md)，不表示 Linux 已实现这些能力。Web 侧须逐项鉴权，禁止通过命令名任意调用后端。

## 共享业务行为（36 项）

共享指同一输入产生等价业务结果。文件位置、错误展示和客户端交互可因平台不同而改变。

| 能力 | Windows 命令 | Web 侧验收要点 |
| --- | --- | --- |
| 运行状态 | `get_runtime_status`、`get_telemetry_snapshot`、`clear_last_error` | 断线重连后核对快照，明确显示数据是否过期。响应不暴露服务器本地路径，系统代理和提权字段按平台裁剪 |
| 出站控制 | `set_outbound_mode`、`select_policy_group`、`test_group_latencies` | 以运行时模式、策略选择和实际出口为准 |
| 规则和连接 | `evaluate_rule_trace`、`clear_recent_requests`、`close_active_connection` | 追踪到配置行，区分清空记录和关闭连接 |
| 解密和抓包 | `set_mitm_enabled`、`set_http_capture_enabled`、`add_mitm_hostname` | 显示影响范围，排除管理端点 |
| 敏感内容 | `get_request_body`、`reveal_request_header` | 仅在明确操作后按需获取，默认脱敏，响应禁缓存 |
| CA | `get_mitm_ca_status`、`generate_mitm_ca` | 显示证书指纹与有效期，隐藏本地文件路径。区分服务器证书状态与终端信任，换发时提示各设备重新信任 |
| 脚本 | `get_script_logs`、`clear_script_logs`、`list_persistent_store_entries`、`delete_persistent_store_key`、`clear_persistent_store` | 日志与存储分离，清空操作需说明范围 |
| 远程资源 | `get_external_resources_status`、`refresh_all_external_resources`、`refresh_external_resources_by_kind`、`refresh_external_resource` | 验证单项、分类和全部刷新，失败保留上次有效内容 |
| 配置管理 | `get_profile_summary`、`list_profiles`、`save_profile`、`switch_profile`、`delete_profile` | 编辑冲突可见，切换失败可恢复，限制访问到服务管理的配置 |
| 托管配置 | `import_profile_from_url`、`update_managed_profile` | 校验目标及重定向，不在日志泄露凭据 |
| 模块 | `apply_sgmodule`、`list_applied_modules`、`toggle_applied_module`、`remove_applied_module` | 验证顺序、参数、启停和来源行 |

## 平台替代（14 项）

| Windows 命令 | Linux 交付方式 |
| --- | --- |
| `start_engine`、`stop_engine`、`restart_engine` | 仅控制数据面，保持管理通道，分别验证管理员停机和异常退出 |
| `set_system_proxy`、`set_tun_mode` | 改为可独立设置的显式代理、本机 TUN 和旁路网关。不得把系统代理开关直接解释为接管局域网 |
| `install_singbox_kernel` | 系统侧安装或升级已验证的数据面，Web 侧检查版本和健康状态 |
| `export_mitm_ca_pem`、`install_mitm_ca_trust`、`uninstall_mitm_ca_trust` | 浏览器只下载公有证书，信任和移除由各设备完成，服务端不宣称所有设备均可信 |
| `open_data_dir` | 受限文件导入与导出，不暴露服务器文件浏览能力 |
| `get_desktop_preferences`、`update_desktop_preferences` | 分离浏览器偏好和服务器配置，系统服务启动项由 systemd 管理 |
| `updater::check_app_update`、`updater::open_update_portal` | 展示服务版本、可用更新与管理员升级说明 |

## 仅桌面或开发环境（5 项）

| Windows 命令 | 处理 |
| --- | --- |
| `updater::download_app_update`、`updater::cancel_app_update_download`、`updater::install_downloaded_update` | 不向 Web 提供运行 Windows 安装器的入口。Linux 升级由本机受信工具完成 |
| `relaunch_as_admin` | 无 UAC。管理服务不提权，仅允许固定的网络管理操作 |
| `set_demo_mode` | 生产服务不提供切换模拟数据的接口，测试数据与实际状态隔离 |

## 命令之外的桌面桥接

[前端桥接层](../src/lib/bridge.ts) 还有三项未计入上述 55 个命令。M3 由服务版本接口替代 `getAppVersion`，将 `surge://runtime-event` 映射为可重连的 SSE 事件流，`surge://update-download-progress` 保留在桌面更新器中。

## Linux 新增验收项

账号初始化与会话、管理证书、来源范围、网关与 DNS、故障策略、网络试用确认与回滚、服务诊断和恢复。上述能力没有可直接等价映射的桌面命令，须单独设计权限和失败路径。
