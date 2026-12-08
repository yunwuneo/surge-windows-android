import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AlertCircle, BookOpen, Shield } from "lucide-react";
import { CommandPalette, type PaletteGroup } from "./components/CommandPalette";
import { resourceIssueTone, type ExternalResourceActions } from "./components/ExternalResourceUi";
import { MitmView, type MitmSubTab } from "./components/MitmView";
import { OverviewView } from "./components/OverviewView";
import { PoliciesView } from "./components/PoliciesView";
import { ProfilesView, type ProfilesSubTab } from "./components/ProfilesView";
import { RequestsView } from "./components/RequestsView";
import { RulesView } from "./components/RulesView";
import { MODE_OPTIONS, NAV_ITEMS, Sidebar, THEME_OPTIONS } from "./components/Sidebar";
import { UpdateModal } from "./components/UpdateModal";
import { WelcomeModal } from "./components/WelcomeModal";
import { Banner, Button, EmptyState, useToast, type ToastTone } from "./components/ui";
import { EMPTY_EXTERNAL_RESOURCES, EMPTY_MITM_STATUS, isTauriRuntime, surgeBridge } from "./lib/bridge";
import { loadDashboardLayout, saveDashboardLayout, type DashboardLayoutPrefs } from "./lib/dashboardLayout";
import { acceptDisclaimer, hasAcceptedDisclaimer } from "./lib/disclaimer";
import { SETTINGS_SECTIONS, type SettingsSection } from "./lib/settingsNavigation";
import { buildRefreshFeedback, sanitizeInspectionText, sanitizeRemoteText, type RefreshFeedback } from "./lib/format";
import { useTheme } from "./lib/theme";
import type {
  AppUpdateCheckResult,
  DesktopPreferences,
  ExternalResourceKind,
  ExternalResourceRefreshResult,
  ExternalResourcesSnapshot,
  MitmCaInfo,
  NavTab,
  OutboundMode,
  ProfileSummary,
  RuntimeEvent,
  RuntimeStatus,
  TelemetrySnapshot,
} from "./types/surge";

const INITIAL_STATUS: RuntimeStatus = {
  engineRunning: false,
  demoMode: false,
  outboundMode: "rule",
  systemProxy: { enabled: false, server: "127.0.0.1:6152", bypass: "" },
  tunEnabled: false,
  isElevated: false,
  platform: "windows",
  activeProfileName: "default.conf",
  mixedListen: "127.0.0.1:6152",
  controllerAddr: "127.0.0.1:19090",
  kernel: { installed: false, binaryPath: null, version: null, geoipSrsInstalled: false },
  lastError: null,
  selectedPolicies: {},
  profileRevision: 0,
  externalResourcesRevision: 0,
  mitm: EMPTY_MITM_STATUS,
  httpCaptureEnabled: false,
};

const INITIAL_TELEMETRY: TelemetrySnapshot = {
  uploadBps: 0,
  downloadBps: 0,
  totalUploadBytes: 0,
  totalDownloadBytes: 0,
  activeConnections: 0,
  history: [],
  requests: [],
  nodeDelaysMs: {},
};

type SyncScope =
  | { type: "all" }
  | { type: "kinds"; kinds: ExternalResourceKind[] }
  | { type: "resource"; id: string };

const REFRESH_TOAST_TONES: Record<RefreshFeedback["tone"], ToastTone> = {
  green: "success",
  gray: "info",
  orange: "warning",
  red: "error",
};

const SettingsView = lazy(() => import("./components/SettingsView"));

export function App() {
  const showToast = useToast();
  const [theme, setTheme] = useTheme();
  const [appVersion, setAppVersion] = useState<string | null>(null);
  const [welcomeMode, setWelcomeMode] = useState<"onboarding" | "review" | null>(() => hasAcceptedDisclaimer() ? null : "onboarding");
  const welcomeOpen = welcomeMode !== null;
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [updateAvailable, setUpdateAvailable] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [desktopPrefs, setDesktopPrefs] = useState<DesktopPreferences | null>(null);
  const [preferencesBusy, setPreferencesBusy] = useState(false);
  const [preferencesLoadFailed, setPreferencesLoadFailed] = useState(false);
  const preferencesInFlight = useRef(false);
  const automaticUpdateStarted = useRef(false);
  const updateCheckInFlight = useRef<Promise<AppUpdateCheckResult> | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("general");
  const [settingsVisited, setSettingsVisited] = useState(false);
  const [dashboardFocus, setDashboardFocus] = useState(0);
  const [dashboardLayout, setDashboardLayout] = useState(loadDashboardLayout);
  const main = useRef<HTMLElement>(null);
  const [initialSearchQuery, setInitialSearchQuery] = useState<string>();
  const [focusedPolicyGroup, setFocusedPolicyGroup] = useState<string | null>(null);
  const [status, setStatus] = useState<RuntimeStatus>(INITIAL_STATUS);
  const statusWriteVersion = useRef(0);
  const runtimeRefreshInFlight = useRef<Promise<void> | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot>(INITIAL_TELEMETRY);
  const telemetryReadVersion = useRef(0);
  const [profile, setProfile] = useState<ProfileSummary | null>(null);
  const currentProfile = useRef<ProfileSummary | null>(null);
  const [profileList, setProfileList] = useState<string[]>(["default.conf"]);
  const [requestedProfile, setRequestedProfile] = useState<string | null>(null);
  const [profilesSubTab, setProfilesSubTab] = useState<ProfilesSubTab>("conf");
  const [mitmSubTab, setMitmSubTab] = useState<MitmSubTab>("ca");
  const [scriptLogFilter, setScriptLogFilter] = useState<string | null>(null);
  const [focusedLogId, setFocusedLogId] = useState<string | null>(null);
  const [focusedRequestId, setFocusedRequestId] = useState<string | null>(null);
  const [scriptLogs, setScriptLogs] = useState({ revision: 0, errorCount: 0 });
  const [caBannerDismissed, setCaBannerDismissed] = useState(false);
  const [caBusy, setCaBusy] = useState(false);
  const caActionInFlight = useRef(false);
  const caLookup = useRef(0);
  const mitmStatusVersion = useRef(0);
  const [externalResources, setExternalResources] = useState(EMPTY_EXTERNAL_RESOURCES);
  const currentResources = useRef<ExternalResourcesSnapshot | null>(null);
  const [syncingScope, setSyncingScope] = useState<SyncScope | null>(null);
  const manualRefreshInFlight = useRef<{ cancelled: boolean } | null>(null);
  const viewingExternalResources = useRef(false);
  const lastFeedbackRevision = useRef(-1);
  const [manualFeedback, setManualFeedback] = useState<RefreshFeedback | null>(null);
  const [nowMs, setNowMs] = useState(Date.now);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const runtimeActionInFlight = useRef(false);
  const mitmToggleInFlight = useRef(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [dismissedStatusError, setDismissedStatusError] = useState<string | null>(null);
  const [ruleTesterPrefill, setRuleTesterPrefill] = useState<{
    host: string;
    process: string | null;
  } | null>(null);

  const openExternalResources = useCallback(() => {
    setProfilesSubTab("external");
    setActiveTab("profiles");
  }, []);

  const openMitm = useCallback((subTab: MitmSubTab) => {
    setMitmSubTab(subTab);
    setActiveTab("mitm");
  }, []);

  const openScriptLogs = useCallback((script: string, logId: string | null = null) => {
    setScriptLogFilter(script);
    setFocusedLogId(logId);
    openMitm("logs");
  }, [openMitm]);

  const showError = useCallback((error: unknown) => {
    const message = sanitizeRemoteText(error instanceof Error ? error.message : String(error));
    showToast({ tone: "error", message });
    return message;
  }, [showToast]);

  const updateProfile = useCallback((summary: ProfileSummary) => {
    const previous = currentProfile.current;
    if (summary.profileRevision < (previous?.profileRevision ?? 0)) return;
    if (previous && previous.name !== summary.name && manualRefreshInFlight.current) {
      manualRefreshInFlight.current.cancelled = true;
    }
    currentProfile.current = summary;
    setProfile(summary);
  }, []);

  const updateStatus = useCallback((next: RuntimeStatus, version = mitmStatusVersion.current) => {
    statusWriteVersion.current += 1;
    setStatus((previous) =>
      next.profileRevision < previous.profileRevision ||
      next.externalResourcesRevision < previous.externalResourcesRevision
        ? previous
        : version === mitmStatusVersion.current ? next : { ...next, mitm: previous.mitm }
    );
  }, []);

  const updateCa = useCallback((ca: MitmCaInfo) => {
    mitmStatusVersion.current += 1;
    setStatus((previous) => ({ ...previous, mitm: { ...previous.mitm, ca } }));
  }, []);

  const refreshCa = useCallback(async () => {
    if (caActionInFlight.current) return;
    const lookup = ++caLookup.current;
    try {
      const ca = await surgeBridge.getMitmCaStatus();
      if (lookup === caLookup.current) updateCa(ca);
    } catch {
      // Keep the latest runtime state if a background trust lookup fails.
    }
  }, [updateCa]);

  useEffect(() => {
    window.addEventListener("focus", refreshCa);
    return () => window.removeEventListener("focus", refreshCa);
  }, [refreshCa]);

  const viewingCa = activeTab === "mitm" && mitmSubTab === "ca";
  useEffect(() => {
    if (viewingCa) void refreshCa();
  }, [viewingCa, refreshCa]);

  const needsCaTrust = status.mitm.enabled && status.mitm.ca.trustStatus !== "trusted";
  useEffect(() => {
    setCaBannerDismissed(false);
  }, [needsCaTrust, status.mitm.ca.sha256Fingerprint, status.mitm.ca.trustStatus]);

  const updateResources = useCallback((snapshot: ExternalResourcesSnapshot) => {
    const previous = currentResources.current;
    if (previous && snapshot.revision <= previous.revision) return;
    currentResources.current = snapshot;
    setExternalResources(snapshot);
  }, []);

  const refreshProfileData = useCallback(async () => {
    try {
      const [summary, names] = await Promise.all([
        surgeBridge.getProfileSummary(),
        surgeBridge.listProfiles(),
      ]);
      updateProfile(summary);
      setProfileList(names);
    } catch {
      // Ignored in non-Tauri browser preview
    }
  }, [updateProfile]);

  const refreshResourcesData = useCallback(async () => {
    try {
      updateResources(await surgeBridge.getExternalResourcesStatus());
    } catch {
      // The next runtime status poll can reconcile a missed update.
    }
  }, [updateResources]);

  const refreshRuntimeData = useCallback(() => {
    if (runtimeRefreshInFlight.current) return runtimeRefreshInFlight.current;
    const writeVersion = statusWriteVersion.current;
    const mitmVersion = mitmStatusVersion.current;
    const refresh = surgeBridge.getRuntimeStatus().then(async (next) => {
      if (writeVersion !== statusWriteVersion.current) return;
      updateStatus(next, mitmVersion);
      await Promise.all([
        isTauriRuntime() && (!currentProfile.current || next.profileRevision > currentProfile.current.profileRevision)
          ? refreshProfileData() : null,
        next.externalResourcesRevision !== currentResources.current?.revision ? refreshResourcesData() : null,
      ]);
    }).catch(() => {
      // A later poll retries transient failures.
    }).finally(() => {
      runtimeRefreshInFlight.current = null;
    });
    runtimeRefreshInFlight.current = refresh;
    return refresh;
  }, [refreshProfileData, refreshResourcesData, updateStatus]);

  const refreshTelemetry = useCallback(async () => {
    const read = ++telemetryReadVersion.current;
    const snapshot = await surgeBridge.getTelemetrySnapshot();
    if (read === telemetryReadVersion.current) setTelemetry(snapshot);
  }, []);

  useLayoutEffect(() => {
    viewingExternalResources.current = activeTab === "profiles" && profilesSubTab === "external";
  }, [activeTab, profilesSubTab]);

  const showRefreshFeedback = useCallback((feedback: RefreshFeedback, manual: boolean) => {
    const viewing = viewingExternalResources.current;
    if (manual) {
      setManualFeedback(feedback);
    }
    showToast({
      tone: REFRESH_TOAST_TONES[feedback.tone],
      message: feedback.message,
      action: !viewing ? { label: "查看外部资源", onClick: openExternalResources } : undefined,
    });
  }, [openExternalResources, showToast]);

  const acceptRefreshResult = useCallback((result: ExternalResourceRefreshResult) => {
    updateResources(result.snapshot);
    if (result.profileRevision < (currentProfile.current?.profileRevision ?? 0)) return;
    const manual = result.trigger.startsWith("manual-");
    if (manual && (manualRefreshInFlight.current?.cancelled ||
      (result.checkedCount === 0 && (currentResources.current?.summary.total ?? 0) > 0))) return;
    // Manual refresh results arrive through both the event stream and the IPC reply.
    if (result.checkedCount || result.reloadError) {
      if (result.snapshot.revision <= lastFeedbackRevision.current) return;
      lastFeedbackRevision.current = result.snapshot.revision;
    }
    if (result.reloaded) void refreshProfileData();
    if (result.reloaded || result.profileRevision !== (currentProfile.current?.profileRevision ?? 0)) {
      void refreshRuntimeData();
    }
    const feedback = buildRefreshFeedback(result);
    if (feedback) showRefreshFeedback(feedback, manual);
  }, [refreshProfileData, refreshRuntimeData, showRefreshFeedback, updateResources]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    const onRuntimeEvent = (event: RuntimeEvent) => {
      if (disposed) return;
      if (event.type === "profileRevisionChanged") {
        if (event.profileRevision > (currentProfile.current?.profileRevision ?? 0)) {
          if (event.reason === "profile-switched" || event.reason === "profile-saved") {
            if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
            setManualFeedback(null);
          }
          void refreshProfileData();
        }
        void refreshRuntimeData();
        void refreshResourcesData();
      } else if (event.type === "externalResourcesUpdated") {
        updateResources(event.snapshot);
        if (event.result) acceptRefreshResult(event.result);
      } else if (event.type === "mitmStatusChanged") {
        mitmStatusVersion.current += 1;
        setStatus((previous) => ({ ...previous, mitm: event.mitm }));
      } else if (event.type === "scriptLogsUpdated") {
        setScriptLogs((previous) => event.revision > previous.revision
          ? { revision: event.revision, errorCount: event.errorCount } : previous);
      } else if (event.type === "scriptNotification") {
        const message = [event.scriptName, event.title, event.subtitle, event.body]
          .filter((value): value is string => Boolean(value)).map(sanitizeInspectionText).join(" · ");
        showToast({
          message: message.length > 240 ? message.slice(0, 240) + "…" : message,
          action: { label: "查看脚本日志", onClick: () => openScriptLogs(event.scriptName) },
        });
      }
    };
    void surgeBridge.subscribeRuntimeEvents(onRuntimeEvent).then((unsubscribe) => {
      if (disposed) unsubscribe();
      else unlisten = unsubscribe;
    }).catch(() => {
      // Revision polling still reconciles changes if event subscription fails.
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [acceptRefreshResult, openScriptLogs, refreshProfileData, refreshResourcesData, refreshRuntimeData, showToast, updateResources]);

  useEffect(() => {
    let disposed = false;
    let running = false;
    let refreshOnVisible = false;
    let lastStatusAt = -Infinity;
    let timer: number;

    async function poll(forceStatus: boolean) {
      running = true;
      const now = performance.now();
      const due = forceStatus || now - lastStatusAt >= 2200;
      if (due) lastStatusAt = now;
      await Promise.all([refreshTelemetry().catch(() => {}), due ? refreshRuntimeData() : null]);
      running = false;
      if (disposed) return;
      const refreshNow = refreshOnVisible && !document.hidden;
      refreshOnVisible = false;
      timer = window.setTimeout(() => void poll(refreshNow), refreshNow ? 0 : document.hidden ? 4000 : 800);
    }

    function onVisibilityChange() {
      window.clearTimeout(timer);
      if (running) {
        refreshOnVisible = !document.hidden;
      } else {
        const visible = !document.hidden;
        timer = window.setTimeout(() => void poll(visible), visible ? 0 : 4000);
      }
    }

    timer = window.setTimeout(() => void poll(true), 0);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [refreshRuntimeData, refreshTelemetry]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  const refreshExternalResources = async (scope: SyncScope, refresh: () => Promise<ExternalResourceRefreshResult>) => {
    if (manualRefreshInFlight.current || currentResources.current?.syncing) return;
    const request = { cancelled: false };
    manualRefreshInFlight.current = request;
    setSyncingScope(scope);
    try {
      acceptRefreshResult(await refresh());
    } catch {
      if (!request.cancelled) showRefreshFeedback({ tone: "red", message: "无法刷新外部资源，请重试" }, true);
      void refreshResourcesData();
    } finally {
      manualRefreshInFlight.current = null;
      setSyncingScope(null);
    }
  };

  const syncingResourceIds = new Set(externalResources.items.filter((item) =>
    item.status === "syncing" || syncingScope?.type === "all" ||
    (syncingScope?.type === "kinds" && syncingScope.kinds.includes(item.kind)) ||
    (syncingScope?.type === "resource" && syncingScope.id === item.id)
  ).map((item) => item.id));

  const resourceActions: ExternalResourceActions = {
    nowMs,
    isAnySyncing: syncingScope !== null || externalResources.syncing,
    isResourceSyncing: (id) => syncingResourceIds.has(id),
    refreshAll: () => refreshExternalResources({ type: "all" }, surgeBridge.refreshAllExternalResources),
    refreshByKind: (kinds) => refreshExternalResources({ type: "kinds", kinds }, () => surgeBridge.refreshExternalResourcesByKind(kinds)),
    refreshResource: (id) => refreshExternalResources({ type: "resource", id }, () => surgeBridge.refreshExternalResource(id)),
  };

  const openRequest = (id: string) => {
    setInitialSearchQuery(undefined);
    setFocusedRequestId(id);
    setActiveTab("requests");
  };

  const openRequests = (query?: string) => {
    setInitialSearchQuery(typeof query === "string" ? query : undefined);
    setActiveTab("requests");
  };

  const openPolicyGroup = (name: string) => {
    setFocusedPolicyGroup(name);
    setActiveTab("policies");
  };

  const selectTab = useCallback((tab: NavTab) => {
    if (tab === "requests") setInitialSearchQuery(undefined);
    if (tab === "settings") setSettingsVisited(true);
    setActiveTab(tab);
  }, []);

  const openProfileEditor = () => {
    setProfilesSubTab("conf");
    setActiveTab("profiles");
  };

  const openSettings = (section: SettingsSection) => {
    setSettingsSection(section);
    selectTab("settings");
  };
  const customizeDashboard = () => {
    openSettings("general");
    setDashboardFocus((previous) => previous + 1);
  };
  const changeDashboardLayout = (layout: DashboardLayoutPrefs) => {
    setDashboardLayout(layout);
    saveDashboardLayout(layout);
  };

  const requestProfileSwitch = (name: string) => {
    if (status.activeProfileName === name) return;
    setRequestedProfile(name);
    openProfileEditor();
  };

  const runAction = async (key: string, fn: () => Promise<void>, success: string | (() => string)) => {
    if (runtimeActionInFlight.current) {
      showToast({ tone: "info", message: "正在处理另一项操作，请稍后重试" });
      return;
    }
    runtimeActionInFlight.current = true;
    setBusyAction(key);
    setBannerError(null);
    try {
      await fn();
      showToast({ tone: "success", message: typeof success === "function" ? success() : success });
    } catch (error) {
      setBannerError(showError(error));
    } finally {
      runtimeActionInFlight.current = false;
      setBusyAction(null);
    }
  };

  const runCaAction = async (action: () => Promise<void>) => {
    if (caActionInFlight.current || mitmToggleInFlight.current) return;
    caActionInFlight.current = true;
    caLookup.current += 1;
    setCaBusy(true);
    try {
      await action();
    } catch (error) {
      showError(error);
    } finally {
      caActionInFlight.current = false;
      setCaBusy(false);
    }
  };

  const handleToggleMitm = async () => {
    if (caActionInFlight.current || mitmToggleInFlight.current || runtimeActionInFlight.current) return;
    mitmToggleInFlight.current = true;
    try {
      await runAction("mitm", async () => updateStatus(await surgeBridge.setMitmEnabled(!status.mitm.enabled)),
        status.mitm.enabled ? "已关闭 HTTPS 解密" : "已启用 HTTPS 解密");
    } finally {
      mitmToggleInFlight.current = false;
    }
  };

  const handleToggleCapture = () => {
    const enabled = !status.httpCaptureEnabled;
    return runAction("http-capture", async () => updateStatus(await surgeBridge.setHttpCaptureEnabled(enabled)),
      enabled ? "已开启 HTTP Body 捕获" : "已关闭 HTTP Body 捕获");
  };

  const handleOpenDataDir = async () => {
    try {
      await surgeBridge.openDataDir();
      showToast({ tone: "success", message: "已打开配置数据目录" });
    } catch (error) {
      showError(error);
    }
  };

  const handleToggleEngine = () =>
    runAction("engine", async () => {
      const next = status.engineRunning
        ? await surgeBridge.stopEngine()
        : await surgeBridge.startEngine();
      updateStatus(next);
    }, status.engineRunning ? "代理引擎已停止" : "代理引擎已启动");

  const handleRestartEngine = () =>
    runAction("restart", async () => updateStatus(await surgeBridge.restartEngine()), "代理引擎已重启");

  const handleChangeMode = (mode: OutboundMode) => {
    if (mode === status.outboundMode) return;
    return runAction("mode", async () => {
      const next = await surgeBridge.setOutboundMode(mode);
      updateStatus(next);
      await refreshProfileData();
    }, `已切换为${MODE_OPTIONS.find((option) => option.value === mode)?.label ?? mode}模式`);
  };

  const handleToggleSystemProxy = () =>
    runAction("sysproxy", async () => {
      const next = await surgeBridge.setSystemProxy(!status.systemProxy.enabled);
      updateStatus(next);
    }, status.systemProxy.enabled ? "已关闭系统代理" : "已启用系统代理");

  const handleToggleTun = () =>
    runAction("tun", async () => {
      const next = await surgeBridge.setTunMode(!status.tunEnabled);
      updateStatus(next);
      await refreshProfileData();
    }, status.tunEnabled ? "已关闭增强模式" : "已启用增强模式");

  const handleToggleDemo = () =>
    runAction("demo", async () => {
      const next = await surgeBridge.setDemoMode(!status.demoMode);
      updateStatus(next);
    }, status.demoMode ? "已退出演示模式" : "已开启演示模式");

  const handleInstallKernel = () =>
    runAction("kernel", async () => {
      await surgeBridge.installSingboxKernel();
      const st = await surgeBridge.getRuntimeStatus();
      updateStatus(st);
      await refreshProfileData();
    }, "sing-box 内核已安装");

  const handleDetectKernel = () => runAction("kernel-detect", async () => {
    const fresh = await surgeBridge.getRuntimeStatus();
    updateStatus(fresh);
  }, "已刷新内核状态");

  const handleSelectPolicy = (groupName: string, policyName: string) =>
    runAction("policy", async () => {
      updateStatus(await surgeBridge.selectPolicyGroup(groupName, policyName));
      await refreshProfileData();
    }, `${sanitizeRemoteText(groupName)} → ${sanitizeRemoteText(policyName)}`);

  const handleTestGroup = async (groupName: string, quiet = false) => {
    const results = Object.values(await surgeBridge.testGroupLatencies(groupName));
    await refreshTelemetry();
    if (quiet) return;
    const successful = results.filter((delay) => delay !== null).length;
    const group = sanitizeRemoteText(groupName);
    if (results.length === 0) {
      showToast({ tone: "info", message: `${group} 暂无测速结果` });
    } else {
      showToast({
        tone: successful === results.length ? "success" : "warning",
        message: `${group} 测速完成，${results.length} 个节点中 ${successful} 个返回延迟`,
      });
    }
  };

  const handleSwitchProfile = (name: string) =>
    runAction("profile", async () => {
      const summary = await surgeBridge.switchProfile(name);
      if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
      updateProfile(summary);
      setManualFeedback(null);
      await refreshRuntimeData();
    }, `已切换到 ${name}`);

  const handleSaveProfile = async (name: string, content: string) => {
    let saved: ProfileSummary | undefined;
    await runAction("profile", async () => {
      saved = await surgeBridge.saveProfile(name, content);
      if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
      updateProfile(saved);
      setManualFeedback(null);
      await refreshProfileData();
      await refreshRuntimeData();
    }, () => `已保存并热重载 · ${saved?.parsed.rules.length ?? 0} 条规则`);
    return saved;
  };

  const manageProfile = async (action: () => Promise<ProfileSummary | string[]>, message: string) => {
    let result: ProfileSummary | string[] | undefined;
    await runAction("profile", async () => {
      result = await action();
      if (Array.isArray(result)) setProfileList(result);
      else updateProfile(result);
      if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
      setManualFeedback(null);
      await refreshProfileData();
      await refreshRuntimeData();
    }, message);
    return result;
  };

  const handleApplyModule = (moduleText: string, args: Record<string, string>) =>
    runAction("module", async () => {
      updateProfile(await surgeBridge.applySgmodule(moduleText, args));
      await refreshRuntimeData();
    }, "模块已应用");

  const changeDesktopPreferences = async (prefs: DesktopPreferences) => {
    if (preferencesInFlight.current) return;
    preferencesInFlight.current = true;
    setPreferencesBusy(true);
    try {
      setDesktopPrefs(await surgeBridge.updateDesktopPreferences(prefs));
      showToast({ tone: "success", message: "桌面设置已保存" });
    } catch (error) {
      showError(error);
    } finally {
      preferencesInFlight.current = false;
      setPreferencesBusy(false);
    }
  };

  const loadDesktopPreferences = useCallback(async () => {
    if (preferencesInFlight.current) return;
    preferencesInFlight.current = true;
    setPreferencesLoadFailed(false);
    try {
      setDesktopPrefs(await surgeBridge.getDesktopPreferences());
    } catch {
      setPreferencesLoadFailed(true);
    } finally {
      preferencesInFlight.current = false;
    }
  }, []);

  useEffect(() => {
    void surgeBridge.getAppVersion().then(setAppVersion).catch(() => {});
    void loadDesktopPreferences();
  }, [loadDesktopPreferences]);

  const openWelcomeReview = () => {
    if (updateModalOpen) return;
    setWelcomeMode((mode) => mode ?? "review");
  };
  const closeWelcomeReview = () => setWelcomeMode((mode) => mode === "review" ? null : mode);
  const confirmWelcome = () => {
    acceptDisclaimer();
    setWelcomeMode(null);
  };

  const onUpdateChecked = useCallback((result: AppUpdateCheckResult) => setUpdateAvailable(result.updateAvailable), []);
  const checkForUpdates = useCallback(() => {
    if (updateCheckInFlight.current) return updateCheckInFlight.current;
    const check = surgeBridge.checkAppUpdate().finally(() => {
      updateCheckInFlight.current = null;
    });
    updateCheckInFlight.current = check;
    return check;
  }, []);

  const openUpdateModal = () => {
    if (welcomeOpen) return;
    automaticUpdateStarted.current = true;
    setUpdateModalOpen(true);
  };
  useEffect(() => {
    if (welcomeMode === "onboarding") return;
    if (!desktopPrefs?.autoCheckUpdates || !isTauriRuntime() || updateModalOpen || automaticUpdateStarted.current) return;
    const timer = window.setTimeout(() => {
      automaticUpdateStarted.current = true;
      void checkForUpdates().then(onUpdateChecked).catch(() => {});
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [checkForUpdates, desktopPrefs?.autoCheckUpdates, onUpdateChecked, updateModalOpen, welcomeMode]);

  useEffect(() => {
    if (status.lastError !== dismissedStatusError && dismissedStatusError !== null) setDismissedStatusError(null);
  }, [dismissedStatusError, status.lastError]);

  const dismissError = () => {
    setBannerError(null);
    setDismissedStatusError(status.lastError);
    const version = ++statusWriteVersion.current;
    void surgeBridge.clearLastError().then((next) => {
      if (version === statusWriteVersion.current) updateStatus(next);
    }).catch(() => {});
  };

  useLayoutEffect(() => {
    if (activeTab !== "policies" || focusedPolicyGroup === null) return;
    const frame = requestAnimationFrame(() => {
      const group = Array.from(main.current?.querySelectorAll<HTMLElement>("[data-policy-group]") ?? [])
        .find((section) => section.dataset.policyGroup === focusedPolicyGroup);
      group?.focus({ preventScroll: true });
      group?.scrollIntoView({ block: "start" });
      setFocusedPolicyGroup(null);
    });
    return () => cancelAnimationFrame(frame);
  }, [activeTab, focusedPolicyGroup]);

  useEffect(() => {
    function handleShortcut(event: KeyboardEvent) {
      if (welcomeOpen) return;
      if (event.defaultPrevented || !event.ctrlKey || event.altKey || event.metaKey || event.shiftKey || event.isComposing) return;
      const key = event.key.toLowerCase();
      if (key === "k" && !updateModalOpen) {
        event.preventDefault();
        if (!event.repeat) setPaletteOpen((open) => !open);
        return;
      }
      if (updateModalOpen || paletteOpen) return;
      const target = event.target;
      const editing = target instanceof HTMLElement &&
        (target.isContentEditable || target.matches("input, textarea, select"));
      const page = /^[1-7]$/.test(key) ? NAV_ITEMS[Number(key) - 1] : undefined;
      if (page && !editing) {
        event.preventDefault();
        selectTab(page.id);
      }
      if (key === "f") {
        const search = Array.from(main.current?.querySelectorAll<HTMLInputElement>('input[type="search"], input[data-search-input]') ?? [])
          .find((input) => !input.disabled && input.getClientRects().length > 0 && getComputedStyle(input).visibility === "visible");
        if (search) {
          event.preventDefault();
          search.focus();
          search.select();
        }
      }
      if (key === "s" && ((activeTab === "profiles" && profilesSubTab === "conf") || activeTab === "settings")) {
        const save = main.current?.querySelector<HTMLButtonElement>(activeTab === "settings" ? "[data-settings-save]" : "[data-save-profile]");
        event.preventDefault();
        if (!event.repeat) save?.click();
      }
    }
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, [activeTab, paletteOpen, profilesSubTab, selectTab, updateModalOpen, welcomeOpen]);

  const activeError = bannerError ?? (status.lastError === dismissedStatusError ? null : status.lastError);
  const mitmHostnameCount = profile?.parsed.mitm.hostnames.filter((hostname) => !hostname.startsWith("-")).length ?? 0;

  const paletteGroups: PaletteGroup[] = paletteOpen ? [
    {
      title: "页面导航",
      commands: NAV_ITEMS.map(({ id, label, icon: Icon, tint, keywords }, index) => ({
        id, label, keywords, icon: <Icon className={`size-4 ${tint}`} aria-hidden="true" />,
        shortcut: `Ctrl+${index + 1}`,
        run: () => selectTab(id),
      })),
    },
    {
      title: "引擎与代理",
      commands: [
        { id: "engine", label: status.engineRunning ? "停止代理引擎" : "启动代理引擎", keywords: "engine start stop qd tz yq", run: handleToggleEngine },
        ...(status.engineRunning ? [
          { id: "restart", label: "重启内核", keywords: "engine restart cqnh", run: handleRestartEngine },
        ] : []),
        ...MODE_OPTIONS.map(({ value, label }) => ({
          id: `mode:${value}`, label: `出站模式 · ${label}`,
          keywords: `mode ${value} czms ${value === "direct" ? "zl" : value === "rule" ? "gz" : "qj"}`,
          detail: status.outboundMode === value ? "当前模式" : undefined,
          run: () => handleChangeMode(value),
        })),
        { id: "system-proxy", label: status.systemProxy.enabled ? "关闭系统代理" : "启用系统代理", keywords: "system proxy wininet xtdl", run: handleToggleSystemProxy },
        { id: "tun", label: status.tunEnabled ? "关闭增强模式" : "启用增强模式", keywords: "tun wintun zqms",
          detail: status.isElevated || status.tunEnabled ? undefined : "需要管理员权限",
          run: () => status.isElevated || status.tunEnabled ? handleToggleTun() : openSettings("network") },
        { id: "mitm-toggle", label: status.mitm.enabled ? "关闭 HTTPS 解密" : "启用 HTTPS 解密", keywords: "mitm https decryption jm", run: handleToggleMitm },
        { id: "capture-toggle", label: status.httpCaptureEnabled ? "关闭 HTTP Body 捕获" : "开启 HTTP Body 捕获",
          keywords: "capture body 抓包 捕获", run: handleToggleCapture },
      ],
    },
    {
      title: "设置快捷操作",
      commands: [
        { id: "data-dir", label: "打开配置数据目录", keywords: "profile data directory folder 目录 备份", run: handleOpenDataDir },
        { id: "dashboard-layout", label: "自定义首页模块", keywords: "overview dashboard 概览 布局 密度", run: customizeDashboard },
        { id: "force-resource-sync", label: "强制刷新全部外部资源", keywords: "force refresh sync resources",
          searchOnly: true, run: () => refreshExternalResources({ type: "all" }, () => surgeBridge.refreshAllExternalResources(true)) },
        ...SETTINGS_SECTIONS.map(({ value, label, keywords }) => ({
          id: `settings:${value}`, label, keywords: `settings 设置 ${keywords}`, searchOnly: true, run: () => openSettings(value),
        })),
      ],
    },
    {
      title: "配置档快切",
      commands: profileList.map((name) => ({
        id: `profile:${name}`, label: name, keywords: "profile conf config 配置 切换 pzd",
        detail: status.activeProfileName === name ? "当前配置" : undefined,
        run: () => requestProfileSwitch(name),
      })),
    },
    {
      title: "策略组快切",
      commands: (profile?.parsed.proxyGroups ?? []).filter((group) => !group.hidden).flatMap((group) => [
        {
          id: `group:${group.name}`, label: group.name, detail: "定位策略组", keywords: "policies group 策略组 clz",
          run: () => openPolicyGroup(group.name),
        },
        ...(group.kind === "select" ? [...new Set(group.proxies)].map((node) => ({
          id: JSON.stringify(["node", group.name, node]), label: node, detail: group.name,
          keywords: "node select 节点 策略组 jd", searchOnly: true,
          run: () => handleSelectPolicy(group.name, node),
        })) : []),
      ]),
    },
    {
      title: "工具与外观",
      commands: [
        { id: "resources", label: "刷新全部外部资源", keywords: "refresh sync resources sxwbzy",
          detail: resourceActions.isAnySyncing ? "正在同步" : undefined, run: resourceActions.refreshAll },
        { id: "update", label: "检查应用更新", keywords: "update check version jcgx gx", run: openUpdateModal },
        { id: "welcome", label: "查看欢迎页与免责声明", keywords: "welcome disclaimer notice 非官方 免责 声明",
          icon: <BookOpen className="size-4 text-secondary" aria-hidden="true" />, run: openWelcomeReview },
        ...THEME_OPTIONS.map(({ value, label, keywords, icon: Icon }) => ({
          id: `theme:${value}`, label: `主题 · ${label}`, keywords: `theme zt ${keywords}`,
          icon: <Icon className="size-4 text-secondary" aria-hidden="true" />,
          detail: theme === value ? "当前主题" : undefined,
          run: () => setTheme(value),
        })),
      ],
    },
  ] : [];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-backdrop text-primary">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={selectTab}
        status={status}
        telemetry={telemetry}
        resourceIssue={resourceIssueTone(externalResources.summary)}
        busyAction={busyAction}
        mitmBusy={caBusy || busyAction !== null}
        mitmHostCount={mitmHostnameCount}
        scriptErrorCount={scriptLogs.errorCount}
        appVersion={appVersion}
        updateAvailable={updateAvailable}
        theme={theme}
        onThemeChange={setTheme}
        profileList={profileList}
        onSwitchProfile={requestProfileSwitch}
        onOpenCommands={() => setPaletteOpen(true)}
        onCheckForUpdates={openUpdateModal}
        onOpenWelcome={openWelcomeReview}
        onToggleEngine={handleToggleEngine}
        onRestartEngine={handleRestartEngine}
        onChangeMode={handleChangeMode}
        onToggleSystemProxy={handleToggleSystemProxy}
        onToggleTun={handleToggleTun}
        onToggleMitm={handleToggleMitm}
      />

      {/*
        Inset main panel on the backdrop (SGMMainBackgroundVisualEffectView): 8px margin on top,
        right and bottom, 12px radius. The fill is MainViewBackgroundColor as an rgba over the
        backdrop, so the panel can later sit on a real Mica / vibrancy window.
      */}
      <main ref={main} className="flex min-w-0 flex-1 flex-col py-2 pr-2">
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-panel border border-edge bg-window shadow-panel">
          {activeError && (
            <div className="shrink-0 px-6 pt-4 pb-2">
              <Banner
                icon={<AlertCircle className="size-3.5" />}
                onDismiss={dismissError}
              >
                {sanitizeRemoteText(activeError)}
              </Banner>
            </div>
          )}
          {needsCaTrust && !viewingCa && !caBannerDismissed && (
            <div className="shrink-0 px-6 pt-4 pb-2">
              <Banner
                tone={status.mitm.ca.trustStatus === "expired" ? "red" : "orange"}
                icon={<Shield className="size-3.5" />}
                onDismiss={() => setCaBannerDismissed(true)}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>{status.mitm.ca.trustStatus === "expired" ? "HTTPS 解密的根证书已过期。" : "HTTPS 解密需要受系统信任的根证书。"}</span>
                  <Button variant="plain" onClick={() => openMitm("ca")}>前往 CA 管理</Button>
                </div>
              </Banner>
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-hidden">
            {activeTab === "overview" && (
              <OverviewView
                status={status}
                telemetry={telemetry}
                profile={profile}
                externalResources={externalResources}
                resourceActions={resourceActions}
                onOpenExternalResources={openExternalResources}
                installingKernel={busyAction === "kernel"}
                onInstallKernel={handleInstallKernel}
                onEnableDemo={handleToggleDemo}
                onOpenRequests={openRequests}
                onOpenPolicyGroup={openPolicyGroup}
                onSelectPolicy={handleSelectPolicy}
                onOpenMitm={() => openMitm("ca")}
                layout={dashboardLayout}
                onCustomize={customizeDashboard}
              />
            )}

            {activeTab === "requests" && (
              <RequestsView
                status={status}
                mitmConfig={profile?.parsed.mitm}
                runtimeBusy={busyAction !== null}
                onToggleCapture={handleToggleCapture}
                onEnableMitm={handleToggleMitm}
                onOpenCa={() => openMitm("ca")}
                onOpenCaptureSettings={() => openSettings("capture")}
                onAddMitmHostname={(hostname) => void manageProfile(() => surgeBridge.addMitmHostname(hostname), "已添加 MITM 主机名 · 新连接将应用配置")}
                initialSearchQuery={initialSearchQuery}
                onConsumeSearchQuery={() => setInitialSearchQuery(undefined)}
                requests={telemetry.requests}
                focusedRequestId={focusedRequestId}
                onFocusHandled={() => setFocusedRequestId(null)}
                onOpenScriptLogs={openScriptLogs}
                onClear={async () => {
                  try {
                    await surgeBridge.clearRecentRequests();
                    await refreshTelemetry();
                    showToast({ tone: "success", message: "已清空最近请求" });
                  } catch (error) {
                    showError(error);
                  }
                }}
                onTerminate={async (connId) => {
                  await surgeBridge.closeActiveConnection(connId);
                  await refreshTelemetry();
                }}
                onInspectInRuleTester={(host, proc) => {
                  setRuleTesterPrefill({ host, process: proc });
                  setActiveTab("rules");
                }}
              />
            )}

            {activeTab === "mitm" && (
              <MitmView
                status={status}
                config={profile?.parsed}
                subTab={mitmSubTab}
                onChangeSubTab={setMitmSubTab}
                externalResources={externalResources}
                resourceActions={resourceActions}
                requests={telemetry.requests}
                scriptLogsRevision={scriptLogs.revision}
                scriptErrorCount={scriptLogs.errorCount}
                scriptLogFilter={scriptLogFilter}
                focusedLogId={focusedLogId}
                onLogFilterChange={(script) => {
                  setFocusedLogId(null);
                  setScriptLogFilter(script);
                }}
                onOpenScriptLogs={openScriptLogs}
                onOpenRequest={openRequest}
                onEditConfig={openProfileEditor}
                onToggleMitm={handleToggleMitm}
                mitmBusy={busyAction !== null}
                caBusy={caBusy}
                runCaAction={runCaAction}
                onCaChanged={updateCa}
              />
            )}

            {activeTab === "policies" && (
              <div className="h-full" data-policies-view>
                <PoliciesView
                  profile={profile}
                  status={status}
                  externalResources={externalResources}
                  resourceActions={resourceActions}
                  nodeDelaysMs={telemetry.nodeDelaysMs}
                  focusedGroup={focusedPolicyGroup}
                  onSelectPolicy={handleSelectPolicy}
                  onTestGroup={handleTestGroup}
                />
              </div>
            )}

            {activeTab === "rules" && (
              <RulesView
                profile={profile}
                externalResources={externalResources}
                resourceActions={resourceActions}
                prefillHost={ruleTesterPrefill?.host}
                prefillProcess={ruleTesterPrefill?.process}
                onEvaluate={(input) => surgeBridge.evaluateRuleTrace(input)}
              />
            )}

            {settingsVisited && <div className="h-full" hidden={activeTab !== "settings"}>
              <Suspense fallback={<EmptyState title="正在加载设置…" />}>
              <SettingsView
                active={activeTab === "settings"}
                section={settingsSection}
                onChangeSection={setSettingsSection}
                dashboardFocus={dashboardFocus}
                layout={dashboardLayout}
                onChangeLayout={changeDashboardLayout}
                preferences={desktopPrefs}
                preferencesBusy={preferencesBusy}
                preferencesLoadFailed={preferencesLoadFailed}
                onReloadPreferences={loadDesktopPreferences}
                onChangePreferences={changeDesktopPreferences}
                status={status}
                profile={profile}
                runtimeBusy={busyAction !== null}
                onSaveProfile={handleSaveProfile}
                onUpdateManaged={() => manageProfile(surgeBridge.updateManagedProfile, "已更新托管配置")}
                onImportManaged={(url, name) => manageProfile(() => surgeBridge.importProfileFromUrl(url, name), "已导入配置")}
                externalResources={externalResources}
                syncing={resourceActions.isAnySyncing}
                onRefreshAll={() => refreshExternalResources({ type: "all" }, () => surgeBridge.refreshAllExternalResources(true))}
                onOpenDataDir={handleOpenDataDir}
                onEditConfig={openProfileEditor}
                onOpenCa={() => openMitm("ca")}
                onToggleMitm={handleToggleMitm}
                onToggleCapture={handleToggleCapture}
                onInstallKernel={handleInstallKernel}
                onDetectKernel={handleDetectKernel}
                theme={theme}
                onThemeChange={setTheme}
                appVersion={appVersion}
                updateAvailable={updateAvailable}
                onCheckForUpdates={openUpdateModal}
                onOpenWelcome={openWelcomeReview}
              />
              </Suspense>
            </div>}

            <div className="h-full" hidden={activeTab !== "profiles"} data-profile-editor>
              <ProfilesView
                profile={profile}
                profileList={profileList}
                subTab={profilesSubTab}
                onChangeSubTab={setProfilesSubTab}
                externalResources={externalResources}
                resourceActions={resourceActions}
                manualFeedback={manualFeedback}
                onDismissFeedback={() => setManualFeedback(null)}
                onOpenMitm={() => openMitm("ca")}
                onSwitchProfile={handleSwitchProfile}
                onSaveProfile={handleSaveProfile}
                onApplyModule={handleApplyModule}
                manageProfile={manageProfile}
                requestedProfile={requestedProfile}
                onRequestedProfileHandled={() => setRequestedProfile(null)}
                active={activeTab === "profiles"}
              />
            </div>
          </div>
        </div>
      </main>
      {updateModalOpen && (
        <UpdateModal currentVersion={appVersion} checkForUpdates={checkForUpdates} onChecked={onUpdateChecked} onClose={() => setUpdateModalOpen(false)} />
      )}
      {paletteOpen && <CommandPalette groups={paletteGroups} onClose={() => setPaletteOpen(false)} />}
      <WelcomeModal open={welcomeOpen} mode={welcomeMode ?? "review"} appVersion={appVersion} onAccept={confirmWelcome} onClose={closeWelcomeReview} />
    </div>
  );
}
