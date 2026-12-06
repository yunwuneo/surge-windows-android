import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  CaExportPayload,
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

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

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
    return invoke<ProfileSummary>("save_profile", { profileName, rawContent });
  },

  async switchProfile(profileName: string): Promise<ProfileSummary> {
    return invoke<ProfileSummary>("switch_profile", { profileName });
  },

  async applySgmodule(moduleText: string, args: Record<string, string>): Promise<ProfileSummary> {
    return invoke<ProfileSummary>("apply_sgmodule", { moduleText, args });
  },

  async evaluateRuleTrace(input: RuleEvalInput): Promise<RuleTraceResult> {
    return invoke<RuleTraceResult>("evaluate_rule_trace", { input });
  },

  async startEngine(): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("start_engine");
  },

  async stopEngine(): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("stop_engine");
  },

  async restartEngine(): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("restart_engine");
  },

  async setSystemProxy(enabled: boolean): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("set_system_proxy", { enabled });
  },

  async setTunMode(enabled: boolean): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("set_tun_mode", { enabled });
  },

  async setOutboundMode(mode: OutboundMode): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("set_outbound_mode", { mode });
  },

  async setDemoMode(enabled: boolean): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("set_demo_mode", { enabled });
  },

  async selectPolicyGroup(groupName: string, policyName: string): Promise<RuntimeStatus> {
    return invoke<RuntimeStatus>("select_policy_group", { groupName, policyName });
  },

  async testGroupLatencies(groupName: string): Promise<Record<string, number | null>> {
    return invoke<Record<string, number | null>>("test_group_latencies", { groupName });
  },

  async installSingboxKernel(): Promise<KernelStatus> {
    return invoke<KernelStatus>("install_singbox_kernel");
  },
};
