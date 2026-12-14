/// <reference types="vite/client" />
import { DESKTOP_CAPABILITIES } from "./capabilities";
import { isDevMockEnabled, webBridge } from "./webBridge";
import type {
  ExplicitProxyUpdateRequest,
  FallbackOverrideRequest,
  GatewayConfig,
  GatewayConfigUpdateRequest,
  GatewayConfigUpdateResponse,
  GatewayOverviewResponse,
  GatewayStatus,
  PlatformCapabilities,
  PreflightReport,
  ServerPreferences,
  ServerPreferencesUpdateRequest,
  ServerPreferencesUpdateResponse,
  SystemDiagnostics,
  SystemInfo,
  SystemRestoreResult,
  TlsCertInfo,
  TlsCertUploadRequest,
  TrialConfirmResponse,
  TrialRollbackResponse,
  ValidateProfileResult,
} from "../types/server";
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

// Lazy dynamic Tauri loaders so Web production bundles NEVER crash from top-level `@tauri-apps/*` imports.
let tauriAppModule: Promise<typeof import("@tauri-apps/api/app")> | null = null;
let tauriCoreModule: Promise<typeof import("@tauri-apps/api/core")> | null = null;
let tauriEventModule: Promise<typeof import("@tauri-apps/api/event")> | null = null;

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
  tauriCoreModule ??= import("@tauri-apps/api/core");
  const { invoke } = await tauriCoreModule;
  return invoke<T>(cmd, args);
}

async function tauriListen<T>(event: string, handler: (payload: T) => void): Promise<() => void> {
  if (!isTauriRuntime()) return () => {};
  tauriEventModule ??= import("@tauri-apps/api/event");
  const { listen } = await tauriEventModule;
  return listen<T>(event, ({ payload }) => handler(payload));
}

async function tauriGetVersion(): Promise<string> {
  if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
  tauriAppModule ??= import("@tauri-apps/api/app");
  const { getVersion } = await tauriAppModule;
  return getVersion();
}

export const UPDATE_PORTAL_URL = "https://updates.neo7.cn/";
const PREVIEW_UPDATE_ERROR = "请在 Windows 桌面应用中检查和安装更新。";
const DESKTOP_ONLY = "此操作仅支持 Windows 桌面端。";
const SERVER_ONLY = "此操作仅支持 Linux Server 管理模式。";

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

// Explicit opt-in dev mock helpers — completely stripped in production builds (`import.meta.env.DEV === false`).
function createDevMockState() {
  const status: RuntimeStatus = {
    engineRunning: true,
    demoMode: false,
    outboundMode: "rule",
    systemProxy: { enabled: false, server: "127.0.0.1:6152", bypass: "" },
    tunEnabled: false,
    isElevated: false,
    platform: "linux-server",
    activeProfileName: "default.conf",
    mixedListen: "127.0.0.1:6152",
    controllerAddr: "127.0.0.1:19090",
    kernel: { installed: true, binaryPath: null, version: "1.14.7", geoipSrsInstalled: true },
    lastError: null,
    selectedPolicies: { Proxy: "HK-01" },
    profileRevision: 1,
    externalResourcesRevision: 0,
    mitm: {
      ...EMPTY_MITM_STATUS,
      ca: { ...EMPTY_MITM_STATUS.ca, trustStatus: "manual-required" },
    },
    httpCaptureEnabled: false,
    dataPlaneState: "running",
    ipv4GatewayState: "disabled",
    ipv6Coverage: "unverified",
    takeoverStatus: "disabled",
    networkRevision: 1,
    pendingTrial: null,
  };
  return { status };
}

let devMockState: ReturnType<typeof createDevMockState> | null = null;
function getDevMock() {
  devMockState ??= createDevMockState();
  return devMockState;
}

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
  async getCapabilities(): Promise<PlatformCapabilities> {
    if (isTauriRuntime()) {
      const version = await tauriGetVersion().catch(() => "");
      return { ...DESKTOP_CAPABILITIES, version };
    }
    if (import.meta.env.DEV && isDevMockEnabled()) {
      return {
        platform: "linux-server",
        version: "0.1.1-dev",
        features: {
          systemProxy: false,
          localTun: true,
          lanExplicitProxy: true,
          lanGateway: true,
          mitm: true,
          mitmCaSystemTrust: false,
          quickjsScripts: true,
          kernelAutoInstall: false,
          appSelfUpdate: false,
          openDataDir: false,
          relaunchAsAdmin: false,
          demoMode: false,
        },
        gatewayHostReady: true,
        localTunCapable: true,
        hostname: "dev-mock-host",
      };
    }
    return webBridge.getCapabilities();
  },

  async getAppVersion(): Promise<string | null> {
    if (isTauriRuntime()) return tauriGetVersion();
    if (import.meta.env.DEV && isDevMockEnabled()) return "0.1.1-dev";
    try {
      const info = await webBridge.getSystemInfo();
      return info.appVersion || null;
    } catch {
      return null;
    }
  },

  async checkAppUpdate(): Promise<AppUpdateCheckResult> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return tauriInvoke<AppUpdateCheckResult>("check_app_update");
  },

  async subscribeToUpdateDownload(handler: (progress: AppUpdateDownloadProgress) => void) {
    if (!isTauriRuntime()) return () => {};
    return tauriListen<AppUpdateDownloadProgress>("surge://update-download-progress", handler);
  },

  async downloadAppUpdate(): Promise<DownloadedUpdateInfo | null> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return tauriInvoke<DownloadedUpdateInfo | null>("download_app_update");
  },

  async cancelAppUpdateDownload(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return tauriInvoke<void>("cancel_app_update_download");
  },

  async installDownloadedUpdate(filePath: string): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return tauriInvoke<void>("install_downloaded_update", { filePath });
  },

  async openUpdatePortal(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(PREVIEW_UPDATE_ERROR);
    return tauriInvoke<void>("open_update_portal");
  },

  async getRuntimeStatus(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("get_runtime_status");
    if (import.meta.env.DEV && isDevMockEnabled()) return { ...getDevMock().status };
    return webBridge.getRuntimeStatus();
  },

  async setMitmEnabled(enabled: boolean): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("set_mitm_enabled", { enabled });
    if (import.meta.env.DEV && isDevMockEnabled()) {
      const mock = getDevMock();
      mock.status.mitm = { ...mock.status.mitm, enabled };
      return { ...mock.status };
    }
    return webBridge.setMitmEnabled(enabled);
  },

  async setHttpCaptureEnabled(enabled: boolean): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("set_http_capture_enabled", { enabled });
    if (import.meta.env.DEV && isDevMockEnabled()) {
      const mock = getDevMock();
      mock.status.httpCaptureEnabled = enabled;
      return { ...mock.status };
    }
    return webBridge.setHttpCaptureEnabled(enabled);
  },

  async getRequestBody(requestId: string, phase: HttpHeaderPhase): Promise<CapturedBodyPayload | null> {
    if (isTauriRuntime()) return tauriInvoke<CapturedBodyPayload | null>("get_request_body", { requestId, phase });
    if (import.meta.env.DEV && isDevMockEnabled()) return null;
    return webBridge.getRequestBody(requestId, phase);
  },

  async addMitmHostname(hostname: string, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("add_mitm_hostname", { hostname });
    return webBridge.addMitmHostname(hostname, expectedRevision);
  },

  async openDataDir(): Promise<string> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<string>("open_data_dir");
  },

  async getMitmCaStatus(): Promise<MitmCaInfo> {
    if (isTauriRuntime()) return tauriInvoke<MitmCaInfo>("get_mitm_ca_status");
    if (import.meta.env.DEV && isDevMockEnabled()) return getDevMock().status.mitm.ca;
    return webBridge.getMitmCaStatus();
  },

  async generateMitmCa(forceReset?: boolean): Promise<MitmCaInfo> {
    if (isTauriRuntime()) return tauriInvoke<MitmCaInfo>("generate_mitm_ca", { forceReset });
    return webBridge.generateMitmCa(forceReset);
  },

  async installMitmCaTrust(): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<MitmCaInfo>("install_mitm_ca_trust");
  },

  async uninstallMitmCaTrust(): Promise<MitmCaInfo> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<MitmCaInfo>("uninstall_mitm_ca_trust");
  },

  async exportMitmCaPem(destinationPath?: string): Promise<CaExportPayload> {
    if (isTauriRuntime()) return tauriInvoke<CaExportPayload>("export_mitm_ca_pem", { destinationPath });
    const filename = await webBridge.downloadMitmCaPem();
    return { path: filename };
  },

  async downloadMitmCaPem(): Promise<string> {
    if (isTauriRuntime()) {
      const { path } = await tauriInvoke<CaExportPayload>("export_mitm_ca_pem", {});
      return path;
    }
    return webBridge.downloadMitmCaPem();
  },

  async getScriptLogs(scriptName?: string): Promise<ScriptLogsSnapshot> {
    if (isTauriRuntime()) return tauriInvoke<ScriptLogsSnapshot>("get_script_logs", { scriptName });
    if (import.meta.env.DEV && isDevMockEnabled()) return { ...EMPTY_SCRIPT_LOGS };
    return webBridge.getScriptLogs(scriptName);
  },

  async clearScriptLogs(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke<null>("clear_script_logs");
      return;
    }
    if (import.meta.env.DEV && isDevMockEnabled()) return;
    await webBridge.clearScriptLogs();
  },

  async listPersistentStoreEntries(): Promise<PersistentStoreEntrySummary[]> {
    if (isTauriRuntime()) return tauriInvoke<PersistentStoreEntrySummary[]>("list_persistent_store_entries");
    if (import.meta.env.DEV && isDevMockEnabled()) return [];
    return webBridge.listPersistentStoreEntries();
  },

  async deletePersistentStoreKey(key: string): Promise<boolean> {
    if (isTauriRuntime()) return tauriInvoke<boolean>("delete_persistent_store_key", { key });
    if (import.meta.env.DEV && isDevMockEnabled()) return false;
    return webBridge.deletePersistentStoreKey(key);
  },

  async clearPersistentStore(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke<null>("clear_persistent_store");
      return;
    }
    if (import.meta.env.DEV && isDevMockEnabled()) return;
    await webBridge.clearPersistentStore();
  },

  async revealRequestHeader(requestId: string, phase: HttpHeaderPhase, headerIndex: number): Promise<RawHeaderEntry | null> {
    if (isTauriRuntime()) return tauriInvoke<RawHeaderEntry | null>("reveal_request_header", { requestId, phase, headerIndex });
    if (import.meta.env.DEV && isDevMockEnabled()) return null;
    return webBridge.revealRequestHeader(requestId, phase, headerIndex);
  },

  async getExternalResourcesStatus(): Promise<ExternalResourcesSnapshot> {
    if (isTauriRuntime()) return tauriInvoke<ExternalResourcesSnapshot>("get_external_resources_status");
    if (import.meta.env.DEV && isDevMockEnabled()) return EMPTY_EXTERNAL_RESOURCES;
    return webBridge.getExternalResourcesStatus();
  },

  async refreshAllExternalResources(force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (isTauriRuntime()) return tauriInvoke<ExternalResourceRefreshResult>("refresh_all_external_resources", { force });
    if (import.meta.env.DEV && isDevMockEnabled()) return emptyRefreshResult("manual-all");
    return webBridge.refreshExternalResources({ scope: "all", force });
  },

  async refreshExternalResourcesByKind(kinds: ExternalResourceKind[], force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (isTauriRuntime()) return tauriInvoke<ExternalResourceRefreshResult>("refresh_external_resources_by_kind", { kinds, force });
    if (import.meta.env.DEV && isDevMockEnabled()) return emptyRefreshResult("manual-kind");
    return webBridge.refreshExternalResources({ scope: "kinds", kinds, force });
  },

  async refreshExternalResource(resourceId: string, force?: boolean): Promise<ExternalResourceRefreshResult> {
    if (isTauriRuntime()) return tauriInvoke<ExternalResourceRefreshResult>("refresh_external_resource", { resourceId, force });
    if (import.meta.env.DEV && isDevMockEnabled()) return emptyRefreshResult("manual-single");
    return webBridge.refreshExternalResources({ scope: "single", resourceId, force });
  },

  async subscribeRuntimeEvents(handler: (event: RuntimeEvent) => void): Promise<() => void> {
    if (isTauriRuntime()) {
      return tauriListen<RuntimeEvent>("surge://runtime-event", handler);
    }
    // Web mode uses `subscribeServerSse` directly in App.tsx for full SSE lifecycle & snapshot sync.
    return () => {};
  },

  async getTelemetrySnapshot(): Promise<TelemetrySnapshot> {
    if (isTauriRuntime()) return tauriInvoke<TelemetrySnapshot>("get_telemetry_snapshot");
    if (import.meta.env.DEV && isDevMockEnabled()) {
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
    return webBridge.getTelemetrySnapshot();
  },

  async clearRecentRequests(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke<void>("clear_recent_requests");
    if (import.meta.env.DEV && isDevMockEnabled()) return;
    return webBridge.clearRecentRequests();
  },

  async closeActiveConnection(connId: string): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke<void>("close_active_connection", { connId });
    if (import.meta.env.DEV && isDevMockEnabled()) return;
    return webBridge.closeActiveConnection(connId);
  },

  async getProfileSummary(): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("get_profile_summary");
    return webBridge.getProfileSummary();
  },

  async listProfiles(): Promise<string[]> {
    if (isTauriRuntime()) return tauriInvoke<string[]>("list_profiles");
    if (import.meta.env.DEV && isDevMockEnabled()) return ["default.conf"];
    return webBridge.listProfiles();
  },

  async validateProfile(rawContent: string): Promise<ValidateProfileResult> {
    if (isTauriRuntime()) {
      throw new Error(SERVER_ONLY);
    }
    return webBridge.validateProfile(rawContent);
  },

  async saveProfile(profileName: string, rawContent: string, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("save_profile", { profileName, rawContent });
    return webBridge.saveProfile(profileName, rawContent, expectedRevision);
  },

  async switchProfile(profileName: string, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("switch_profile", { profileName });
    return webBridge.switchProfile(profileName, expectedRevision);
  },

  async deleteProfile(profileName: string, expectedRevision?: number): Promise<string[]> {
    if (isTauriRuntime()) return tauriInvoke<string[]>("delete_profile", { profileName });
    return webBridge.deleteProfile(profileName, expectedRevision);
  },

  async exportProfileConf(profileName: string): Promise<string> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.exportProfileConf(profileName);
  },

  async applySgmodule(moduleText: string, args: Record<string, string>, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("apply_sgmodule", { moduleText, args });
    return webBridge.applySgmodule(moduleText, args, expectedRevision);
  },

  async evaluateRuleTrace(input: RuleEvalInput): Promise<RuleTraceResult> {
    if (isTauriRuntime()) return tauriInvoke<RuleTraceResult>("evaluate_rule_trace", { input });
    return webBridge.evaluateRuleTrace(input);
  },

  async startEngine(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("start_engine");
    return webBridge.startEngine();
  },

  async stopEngine(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("stop_engine");
    return webBridge.stopEngine();
  },

  async restartEngine(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("restart_engine");
    return webBridge.restartEngine();
  },

  async setSystemProxy(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<RuntimeStatus>("set_system_proxy", { enabled });
  },

  async setTunMode(enabled: boolean, expectedRevision?: number): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("set_tun_mode", { enabled });
    return webBridge.setLocalTun(enabled, expectedRevision);
  },

  async setOutboundMode(mode: OutboundMode): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("set_outbound_mode", { mode });
    if (import.meta.env.DEV && isDevMockEnabled()) {
      const mock = getDevMock();
      mock.status.outboundMode = mode;
      return { ...mock.status };
    }
    return webBridge.setOutboundMode(mode);
  },

  async setDemoMode(enabled: boolean): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<RuntimeStatus>("set_demo_mode", { enabled });
  },

  async selectPolicyGroup(groupName: string, policyName: string): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("select_policy_group", { groupName, policyName });
    return webBridge.selectPolicyGroup(groupName, policyName);
  },

  async testGroupLatencies(groupName: string): Promise<Record<string, number | null>> {
    if (isTauriRuntime()) return tauriInvoke<Record<string, number | null>>("test_group_latencies", { groupName });
    return webBridge.testGroupLatencies(groupName);
  },

  async installSingboxKernel(): Promise<KernelStatus> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<KernelStatus>("install_singbox_kernel");
  },

  async clearLastError(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return tauriInvoke<RuntimeStatus>("clear_last_error");
    if (import.meta.env.DEV && isDevMockEnabled()) {
      const mock = getDevMock();
      mock.status.lastError = null;
      return { ...mock.status };
    }
    return webBridge.clearLastError();
  },

  async getDesktopPreferences(): Promise<DesktopPreferences> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<DesktopPreferences>("get_desktop_preferences");
  },

  async updateDesktopPreferences(prefs: DesktopPreferences): Promise<DesktopPreferences> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<DesktopPreferences>("update_desktop_preferences", { prefs });
  },

  async relaunchAsAdmin(): Promise<void> {
    if (!isTauriRuntime()) throw new Error(DESKTOP_ONLY);
    return tauriInvoke<void>("relaunch_as_admin");
  },

  async importProfileFromUrl(url: string, profileName?: string | null, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) {
      return tauriInvoke<ProfileSummary>("import_profile_from_url", { url, profileName: profileName ?? null });
    }
    return webBridge.importProfileFromUrl(url, profileName, expectedRevision);
  },

  async updateManagedProfile(expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("update_managed_profile");
    return webBridge.updateManagedProfile(expectedRevision);
  },

  async listAppliedModules(): Promise<AppliedModuleRecord[]> {
    if (isTauriRuntime()) return tauriInvoke<AppliedModuleRecord[]>("list_applied_modules");
    if (import.meta.env.DEV && isDevMockEnabled()) return [];
    return webBridge.listAppliedModules();
  },

  async toggleAppliedModule(moduleId: string, enabled: boolean, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("toggle_applied_module", { moduleId, enabled });
    return webBridge.toggleAppliedModule(moduleId, enabled, expectedRevision);
  },

  async removeAppliedModule(moduleId: string, expectedRevision?: number): Promise<ProfileSummary> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary>("remove_applied_module", { moduleId });
    return webBridge.removeAppliedModule(moduleId, expectedRevision);
  },

  // --- Linux Server WebUI Endpoints ---
  async getGatewayOverview(): Promise<GatewayOverviewResponse> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.getGatewayOverview();
  },

  async preflightGateway(candidate: GatewayConfig): Promise<PreflightReport> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.preflightGateway(candidate);
  },

  async updateGatewayConfig(req: GatewayConfigUpdateRequest): Promise<GatewayConfigUpdateResponse> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.updateGatewayConfig(req);
  },

  async confirmGatewayTrial(trialId: string): Promise<TrialConfirmResponse> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.confirmGatewayTrial(trialId);
  },

  async rollbackGatewayTrial(trialId?: string): Promise<TrialRollbackResponse> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.rollbackGatewayTrial(trialId);
  },

  async setGatewayFallback(req: FallbackOverrideRequest): Promise<GatewayStatus> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.setGatewayFallback(req);
  },

  async setIpv6Confirmation(confirmedIpv4Only: boolean): Promise<GatewayStatus> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.setIpv6Confirmation(confirmedIpv4Only);
  },

  async setExplicitProxy(
    req: ExplicitProxyUpdateRequest
  ): Promise<GatewayConfigUpdateResponse | GatewayOverviewResponse | GatewayStatus | RuntimeStatus> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.setExplicitProxy(req);
  },

  async getSystemInfo(): Promise<SystemInfo> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.getSystemInfo();
  },

  async getSystemDiagnostics(): Promise<SystemDiagnostics> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.getSystemDiagnostics();
  },

  async exportSystemBackup(): Promise<string> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.exportSystemBackup();
  },

  async restoreSystemBackup(payload: unknown): Promise<SystemRestoreResult> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.restoreSystemBackup(payload);
  },

  async getServerTlsInfo(): Promise<TlsCertInfo> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.getServerTlsInfo();
  },

  async uploadServerTls(req: TlsCertUploadRequest): Promise<TlsCertInfo> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.uploadServerTls(req);
  },

  async getServerPreferences(): Promise<ServerPreferences> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.getServerPreferences();
  },

  async updateServerPreferences(req: ServerPreferencesUpdateRequest): Promise<ServerPreferencesUpdateResponse> {
    if (isTauriRuntime()) throw new Error(SERVER_ONLY);
    return webBridge.updateServerPreferences(req);
  },
};
