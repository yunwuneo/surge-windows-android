import { invoke } from "@tauri-apps/api/core";
import type {
  KernelStatus,
  OutboundMode,
  ProfileSummary,
  RuleEvalInput,
  RuleTraceResult,
  RuntimeStatus,
  TelemetrySnapshot,
} from "../types/surge";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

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
};

export const surgeBridge = {
  async getRuntimeStatus(): Promise<RuntimeStatus> {
    if (!isTauriRuntime()) return browserMockStatus;
    return invoke<RuntimeStatus>("get_runtime_status");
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
