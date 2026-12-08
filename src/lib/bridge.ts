import { getVersion } from "@tauri-apps/api/app";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AppliedModuleRecord,
  AppUpdateCheckResult,
  AppUpdateDownloadProgress,
  CaExportPayload,
  CapturedBodyPayload,
  DesktopPreferences,
  DownloadedUpdateInfo,
  ExternalResourceKind,
  ExternalResourceRefreshResult,
  ExternalResourceRefreshTrigger,
  ExternalResourcesSnapshot,
  HttpHeaderPhase,
  KernelStatus,
  MitmCaInfo,
  MitmRuntimeStatus,
  OutboundMode,
  PersistentStoreEntrySummary,
  ProfileSummary,
  RawHeaderEntry,
  RuleEvalInput,
  RuleTraceResult,
  RuntimeEvent,
  RuntimeStatus,
  ScriptLogsSnapshot,
  TelemetrySnapshot,
} from "../types/surge";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export const UPDATE_PORTAL_URL = "https://updates.neo7.cn/";
const PREVIEW_UPDATE_ERROR = "请在 Windows 桌面应用中检查和安装更新。";
const DESKTOP_ONLY = "此操作需要在 Windows 桌面应用中进行。";

const DEFAULT_PREVIEW_PREFERENCES: DesktopPreferences = {
  closeToTray: true,
  startMinimized: false,
  autoStartEngine: false,
  launchAtLogin: false,
  autoCheckUpdates: true,
  autoEnableSystemProxy: false,
  autoSyncOnStartup: false,
};
let previewPreferences = DEFAULT_PREVIEW_PREFERENCES;

export const EMPTY_MITM_STATUS: MitmRuntimeStatus = {
  enabled: false,
  active: false,
  listenPort: null,
  reinjectPort: null,
  ca: {
    exists: false,
    commonName: null,
    sha256Fingerprint: null,
    notBefore: null,
    notAfter: null,
    remainingDays: null,
    keyAlgorithm: "ECDSA P-256",
    certPemPath: "",
    trustStatus: "missing",
    trustStoreLocation: null,
  },
};

export const EMPTY_SCRIPT_LOGS: ScriptLogsSnapshot = { revision: 0, entries: [], errorCount: 0 };
let browserLogsRevision = 0;

// Lightweight browser-only fallback so `pnpm dev` works in Chrome too if opened directly
const browserMockStatus: RuntimeStatus = {
  engineRunning: false,
  demoMode: false,
  outboundMode: "rule",
  systemProxy: { enabled: false, server: "127.0.0.1:6152", bypass: "localhost;127.*" },
  tunEnabled: false,
  isElevated: false,
  platform: "browser-preview",
  activeProfileName: "default.conf",
  mixedListen: "127.0.0.1:6152",
  controllerAddr: "127.0.0.1:19090",
  kernel: { installed: false, binaryPath: null, version: null, geoipSrsInstalled: false },
  lastError: null,
  selectedPolicies: { Proxy: "DIRECT", AdGuard: "REJECT" },
  profileRevision: 0,
  externalResourcesRevision: 0,
  mitm: EMPTY_MITM_STATUS,
  httpCaptureEnabled: false,
};

export const EMPTY_EXTERNAL_RESOURCES: ExternalResourcesSnapshot = {
  revision: 0,
  syncing: false,
  items: [],
  summary: {
    total: 0,
    policyPathCount: 0,
    rulesetCount: 0,
    scriptCount: 0,
    updatedCount: 0,
    notModifiedCount: 0,
    fallbackCount: 0,
    errorCount: 0,
    uncachedCount: 0,
    syncingCount: 0,
    lastSyncAt: null,
  },
};

function emptyRefreshResult(trigger: ExternalResourceRefreshTrigger): ExternalResourceRefreshResult {
  return {
    trigger,
    profileRevision: 0,
    checkedCount: 0,
    updatedCount: 0,
    notModifiedCount: 0,
    fallbackCount: 0,
    errorCount: 0,
    reloaded: false,
    reloadError: null,
    snapshot: EMPTY_EXTERNAL_RESOURCES,
  };
}

export const surgeBridge = {
  async getAppVersion(): Promise<string | null> {
    return isTauriRuntime() ? getVersion() : null;
  },

  async checkAppUpdate(): Promise<AppUpdateCheckResult> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return invoke<AppUpdateCheckResult>("check_app_update");
  },

  async subscribeToUpdateDownload(handler: (progress: AppUpdateDownloadProgress) => void) {
    if (!isTauriRuntime()) return () => {};
    return listen<AppUpdateDownloadProgress>("surge://update-download-progress", ({ payload }) => handler(payload));
  },

  async downloadAppUpdate(): Promise<DownloadedUpdateInfo | null> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return invoke<DownloadedUpdateInfo | null>("download_app_update");
  },

  async cancelAppUpdateDownload(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return invoke<void>("cancel_app_update_download");
  },

  async installDownloadedUpdate(filePath: string): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return invoke<void>("install_downloaded_update", { filePath });
  },

  async openUpdatePortal(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return invoke<void>("open_update_portal");
  },

  async getRuntimeStatus(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) return { ...browserMockStatus };
    return invoke<RuntimeStatus>("get_runtime_status");
  },

  async setMitmEnabled(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) {
      browserMockStatus.mitm = { ...browserMockStatus.mitm, enabled };
      return { ...browserMockStatus };
    }
    return invoke<RuntimeStatus>("set_mitm_enabled", { enabled });
  },

  async setHttpCaptureEnabled(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) {
      browserMockStatus.httpCaptureEnabled = enabled;
      return { ...browserMockStatus };
    }
    return invoke<RuntimeStatus>("set_http_capture_enabled", { enabled });
  },

  async getRequestBody(requestId: string, phase: HttpHeaderPhase): Promise<CapturedBodyPayload | null> {
    if (!isTauriRuntime()) return null;
    return invoke<CapturedBodyPayload | null>("get_request_body", { requestId, phase });
  },

  async addMitmHostname(hostname: string): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("add_mitm_hostname", { hostname });
  },

  async openDataDir(): Promise<string> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<string>("open_data_dir");
  },

  async getMitmCaStatus(): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) return browserMockStatus.mitm.ca;
    return invoke<MitmCaInfo>("get_mitm_ca_status");
  },

  async generateMitmCa(forceReset?: boolean): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) return browserMockStatus.mitm.ca;
    return invoke<MitmCaInfo>("generate_mitm_ca", { forceReset });
  },

  async installMitmCaTrust(): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) return browserMockStatus.mitm.ca;
    return invoke<MitmCaInfo>("install_mitm_ca_trust");
  },

  async uninstallMitmCaTrust(): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) return browserMockStatus.mitm.ca;
    return invoke<MitmCaInfo>("uninstall_mitm_ca_trust");
  },

  async exportMitmCaPem(destinationPath?: string): Promise<CaExportPayload> {
    if (!isTauriRuntime()) return { path: "" };
    return invoke<CaExportPayload>("export_mitm_ca_pem", { destinationPath });
  },

  async getScriptLogs(scriptName?: string): Promise<ScriptLogsSnapshot> {
    if (!isTauriRuntime()) return { ...EMPTY_SCRIPT_LOGS, revision: browserLogsRevision };
    return invoke<ScriptLogsSnapshot>("get_script_logs", { scriptName });
  },

  async clearScriptLogs(): Promise<void> {
    if (!isTauriRuntime()) {
      browserLogsRevision += 1;
      return;
    }
    await invoke<null>("clear_script_logs");
  },

  async listPersistentStoreEntries(): Promise<PersistentStoreEntrySummary[]> {
    if (!isTauriRuntime()) return [];
    return invoke<PersistentStoreEntrySummary[]>("list_persistent_store_entries");
  },

  async deletePersistentStoreKey(key: string): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return invoke<boolean>("delete_persistent_store_key", { key });
  },

  async clearPersistentStore(): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke<null>("clear_persistent_store");
  },

  async revealRequestHeader(requestId: string, phase: HttpHeaderPhase, headerIndex: number): Promise<RawHeaderEntry | null> {
    if (!isTauriRuntime()) return null;
    return invoke<RawHeaderEntry | null>("reveal_request_header", { requestId, phase, headerIndex });
  },

  async getExternalResourcesStatus(): Promise<ExternalResourcesSnapshot> {
    if (!isTauriRuntime()) return EMPTY_EXTERNAL_RESOURCES;
    return invoke<ExternalResourcesSnapshot>("get_external_resources_status");
  },

  async refreshAllExternalResources(force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (!isTauriRuntime()) return emptyRefreshResult("manual-all");
    return invoke<ExternalResourceRefreshResult>("refresh_all_external_resources", { force });
  },

  async refreshExternalResourcesByKind(kinds: ExternalResourceKind[], force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (!isTauriRuntime()) return emptyRefreshResult("manual-kind");
    return invoke<ExternalResourceRefreshResult>("refresh_external_resources_by_kind", { kinds, force });
  },

  async refreshExternalResource(resourceId: string, force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (!isTauriRuntime()) return emptyRefreshResult("manual-single");
    return invoke<ExternalResourceRefreshResult>("refresh_external_resource", { resourceId, force });
  },

  async subscribeRuntimeEvents(handler: (event: RuntimeEvent) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    return listen<RuntimeEvent>("surge://runtime-event", ({ payload }) => handler(payload));
  },

  async getTelemetrySnapshot(): Promise<TelemetrySnapshot> {
    if (!isTauriRuntime()) {
      return {
        uploadBps: 0,
        downloadBps: 0,
        totalUploadBytes: 0,
        totalDownloadBytes: 0,
        activeConnections: 0,
        history: Array.from({ length: 60 }, (_, i) => ({
          timestampMs: Date.now() - (59 - i) * 1000,
          uploadBps: 0,
          downloadBps: 0,
        })),
        requests: [],
        nodeDelaysMs: {},
      };
    }
    return invoke<TelemetrySnapshot>("get_telemetry_snapshot");
  },

  async clearRecentRequests(): Promise<void> {
    if (!isTauriRuntime()) return;
    return invoke<void>("clear_recent_requests");
  },

  async closeActiveConnection(connId: string): Promise<void> {
    if (!isTauriRuntime()) return;
    return invoke<void>("close_active_connection", { connId });
  },

  async getProfileSummary(): Promise<ProfileSummary> {
    if (!isTauriRuntime()) {
      throw new Error("请在 Tauri 桌面窗口中查看完整配置状态");
    }
    return invoke<ProfileSummary>("get_profile_summary");
  },

  async listProfiles(): Promise<string[]> {
    if (!isTauriRuntime()) return ["default.conf"];
    return invoke<string[]>("list_profiles");
  },

  async saveProfile(profileName: string, rawContent: string): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("save_profile", { profileName, rawContent });
  },

  async switchProfile(profileName: string): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("switch_profile", { profileName });
  },

  async applySgmodule(moduleText: string, args: Record<string, string>): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("apply_sgmodule", { moduleText, args });
  },

  async evaluateRuleTrace(input: RuleEvalInput): Promise<RuleTraceResult> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuleTraceResult>("evaluate_rule_trace", { input });
  },

  async startEngine(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("start_engine");
  },

  async stopEngine(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("stop_engine");
  },

  async restartEngine(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("restart_engine");
  },

  async setSystemProxy(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("set_system_proxy", { enabled });
  },

  async setTunMode(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("set_tun_mode", { enabled });
  },

  async setOutboundMode(mode: OutboundMode): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) {
      browserMockStatus.outboundMode = mode;
      return { ...browserMockStatus };
    }
    return invoke<RuntimeStatus>("set_outbound_mode", { mode });
  },

  async setDemoMode(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) {
      browserMockStatus.demoMode = enabled;
      return { ...browserMockStatus };
    }
    return invoke<RuntimeStatus>("set_demo_mode", { enabled });
  },

  async selectPolicyGroup(groupName: string, policyName: string): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<RuntimeStatus>("select_policy_group", { groupName, policyName });
  },

  async testGroupLatencies(groupName: string): Promise<Record<string, number | null>> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<Record<string, number | null>>("test_group_latencies", { groupName });
  },

  async installSingboxKernel(): Promise<KernelStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<KernelStatus>("install_singbox_kernel");
  },

  async clearLastError(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) {
      browserMockStatus.lastError = null;
      return { ...browserMockStatus };
    }
    return invoke<RuntimeStatus>("clear_last_error");
  },

  async getDesktopPreferences(): Promise<DesktopPreferences> {
    if (!isTauriRuntime()) return { ...previewPreferences };
    return invoke<DesktopPreferences>("get_desktop_preferences");
  },

  async updateDesktopPreferences(prefs: DesktopPreferences): Promise<DesktopPreferences> {
    if (!isTauriRuntime()) {
      previewPreferences = { ...prefs };
      return { ...previewPreferences };
    }
    return invoke<DesktopPreferences>("update_desktop_preferences", { prefs });
  },

  async relaunchAsAdmin(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<void>("relaunch_as_admin");
  },

  async deleteProfile(profileName: string): Promise<string[]> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<string[]>("delete_profile", { profileName });
  },

  async importProfileFromUrl(url: string, profileName?: string | null): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("import_profile_from_url", { url, profileName: profileName ?? null });
  },

  async updateManagedProfile(): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("update_managed_profile");
  },

  async listAppliedModules(): Promise<AppliedModuleRecord[]> {
    if (!isTauriRuntime()) return [];
    return invoke<AppliedModuleRecord[]>("list_applied_modules");
  },

  async toggleAppliedModule(moduleId: string, enabled: boolean): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("toggle_applied_module", { moduleId, enabled });
  },

  async removeAppliedModule(moduleId: string): Promise<ProfileSummary> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return invoke<ProfileSummary>("remove_applied_module", { moduleId });
  },
};
