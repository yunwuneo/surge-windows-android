import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, BookOpen, LogOut } from "lucide-react";
import { AuthGate } from "./components/AuthGate";
import { CommandPalette, type PaletteGroup } from "./components/CommandPalette";
import { ConflictModal, type ConflictFieldDiff, type ConflictModalData } from "./components/ConflictModal";
import { resourceIssueTone, type ExternalResourceActions } from "./components/ExternalResourceUi";
import { useGatewayShortBadge } from "./components/GatewayPanel";
import { GlobalStatusStack } from "./components/GlobalStatusStack";
import { MitmView, type MitmSubTab } from "./components/MitmView";
import { MobileMoreSheet, MobileTabBar, MobileTopBar, QuickControlSheet, TabletRail } from "./components/MobileNav";
import { OverviewView } from "./components/OverviewView";
import { PoliciesView } from "./components/PoliciesView";
import { ProfilesView, type ProfilesSubTab } from "./components/ProfilesView";
import { RequestsView } from "./components/RequestsView";
import { RulesView } from "./components/RulesView";
import { MODE_OPTIONS, NAV_ITEMS, Sidebar, THEME_OPTIONS, type SidebarProps } from "./components/Sidebar";
import { UpdateModal } from "./components/UpdateModal";
import { WelcomeModal } from "./components/WelcomeModal";
import { Button, EmptyState, useToast, type ToastTone } from "./components/ui";
import { EMPTY_EXTERNAL_RESOURCES, EMPTY_MITM_STATUS, isTauriRuntime, surgeBridge } from "./lib/bridge";
import {
  CapabilitiesProvider,
  DEFAULT_LINUX_CAPABILITIES,
  DESKTOP_CAPABILITIES,
  isLinuxServerCapabilities,
  LINUX_SETTINGS_SECTIONS,
  useCapabilities,
  type LinuxSettingsSection,
  type PlatformCapabilities,
} from "./lib/capabilities";
import { loadDashboardLayout, saveDashboardLayout, type DashboardLayoutPrefs } from "./lib/dashboardLayout";
import { acceptDisclaimer, hasAcceptedDisclaimer } from "./lib/disclaimer";
import { draftStore } from "./lib/draftStore";
import { buildRefreshFeedback, sanitizeInspectionText, sanitizeRemoteText, type RefreshFeedback } from "./lib/format";
import { SETTINGS_SECTIONS, type SettingsSection } from "./lib/settingsNavigation";
import { useTheme, type ThemePreference } from "./lib/theme";
import { useVisualViewportKeyboard } from "./lib/viewport";
import {
  isDevMockEnabled,
  isRevisionConflictError,
  subscribeServerSse,
  webBridge,
  type RevisionConflictApiError,
  type SseConnectionState,
  type SseSubscriptionHandle,
} from "./lib/webBridge";
import type { GatewayStatus, ServerSseEvent, SessionInfo } from "./types/server";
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
  platform: isTauriRuntime() ? "windows" : "linux-server",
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
  const [theme, setTheme] = useTheme();
  const [capabilities, setCapabilities] = useState<PlatformCapabilities>(() =>
    isTauriRuntime() ? DESKTOP_CAPABILITIES : DEFAULT_LINUX_CAPABILITIES
  );
  const [sessionInfo, setSessionInfo] = useState<SessionInfo | null>(null);
  const [logoutSignal, setLogoutSignal] = useState(0);
  const [reauthNonce, setReauthNonce] = useState(0);

  const handleCapabilitiesReady = useCallback((caps: PlatformCapabilities, session: SessionInfo | null) => {
    setCapabilities(caps);
    setSessionInfo(session);
  }, []);

  const handleReauthenticated = useCallback((session: SessionInfo) => {
    setSessionInfo(session);
    setReauthNonce((n) => n + 1);
  }, []);

  const triggerLoggedOut = useCallback(() => {
    setSessionInfo(null);
    setLogoutSignal((n) => n + 1);
  }, []);

  return (
    <AuthGate
      theme={theme}
      onThemeChange={setTheme}
      logoutSignal={logoutSignal}
      onCapabilitiesReady={handleCapabilitiesReady}
      onReauthenticated={handleReauthenticated}
    >
      <CapabilitiesProvider value={capabilities}>
        <SurgeWorkspace
          theme={theme}
          setTheme={setTheme}
          sessionInfo={sessionInfo}
          reauthNonce={reauthNonce}
          onLoggedOut={triggerLoggedOut}
        />
      </CapabilitiesProvider>
    </AuthGate>
  );
}

function SurgeWorkspace({
  theme,
  setTheme,
  sessionInfo,
  reauthNonce,
  onLoggedOut,
}: {
  theme: ThemePreference;
  setTheme: (theme: ThemePreference) => void;
  sessionInfo: SessionInfo | null;
  reauthNonce: number;
  onLoggedOut: () => void;
}) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const isRealWeb = !isTauriRuntime() && !isDevMockEnabled();
  const { keyboardOpen, viewportHeight, offsetTop } = useVisualViewportKeyboard();
  const showToast = useToast();

  const [appVersion, setAppVersion] = useState<string | null>(() => capabilities.version || null);
  const [welcomeMode, setWelcomeMode] = useState<"onboarding" | "review" | null>(() =>
    isTauriRuntime() && !hasAcceptedDisclaimer() ? "onboarding" : null
  );
  const welcomeOpen = welcomeMode !== null;
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [updateAvailable, setUpdateAvailable] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false);
  const [quickControlOpen, setQuickControlOpen] = useState(false);

  const [desktopPrefs, setDesktopPrefs] = useState<DesktopPreferences | null>(null);
  const [preferencesBusy, setPreferencesBusy] = useState(false);
  const [preferencesLoadFailed, setPreferencesLoadFailed] = useState(false);
  const preferencesInFlight = useRef(false);
  const automaticUpdateStarted = useRef(false);
  const updateCheckInFlight = useRef<Promise<AppUpdateCheckResult> | null>(null);

  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("general");
  const [linuxSettingsSection, setLinuxSettingsSection] = useState<LinuxSettingsSection>("gateway");
  const [settingsVisited, setSettingsVisited] = useState(false);
  const [dashboardFocus, setDashboardFocus] = useState(0);
  const [dashboardLayout, setDashboardLayout] = useState(loadDashboardLayout);
  const main = useRef<HTMLElement>(null);

  const [initialSearchQuery, setInitialSearchQuery] = useState<string>();
  const [focusedPolicyGroup, setFocusedPolicyGroup] = useState<string | null>(null);
  const [status, setStatus] = useState<RuntimeStatus>(INITIAL_STATUS);
  const [gatewayStatus, setGatewayStatus] = useState<GatewayStatus | null>(null);
  const [sseState, setSseState] = useState<SseConnectionState | null>(null);
  const sseHandleRef = useRef<SseSubscriptionHandle | null>(null);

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
  const [trialBusy, setTrialBusy] = useState(false);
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
    srcIp?: string | null;
  } | null>(null);

  // 409 Conflict & logout draft-guard state
  const [conflictModal, setConflictModal] = useState<ConflictModalData | null>(null);
  const [profileConflictHint, setProfileConflictHint] = useState<{ revision: number; nonce: number } | null>(null);
  const [reloadProfileDraftNonce, setReloadProfileDraftNonce] = useState(0);
  const [logoutConfirm, setLogoutConfirm] = useState<{ kind: "single" | "all"; draftLabels: string[] } | null>(null);

  const writeDisabled = isRealWeb && Boolean(sseState?.stale);

  useEffect(() => {
    document.title = isLinux ? "Surge for Linux Server" : "Surge for Windows";
  }, [isLinux]);

  const openExternalResources = useCallback(() => {
    setProfilesSubTab("external");
    setActiveTab("profiles");
  }, []);

  const openMitm = useCallback((subTab: MitmSubTab) => {
    setMitmSubTab(subTab);
    setActiveTab("mitm");
  }, []);

  const openScriptLogs = useCallback(
    (script: string, logId: string | null = null) => {
      setScriptLogFilter(script);
      setFocusedLogId(logId);
      openMitm("logs");
    },
    [openMitm]
  );

  const showError = useCallback(
    (error: unknown) => {
      const message = sanitizeRemoteText(error instanceof Error ? error.message : String(error));
      showToast({ tone: "error", message });
      return message;
    },
    [showToast]
  );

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
      next.profileRevision < previous.profileRevision || next.externalResourcesRevision < previous.externalResourcesRevision
        ? previous
        : version === mitmStatusVersion.current
          ? next
          : { ...next, mitm: previous.mitm }
    );
  }, []);

  const applyGatewayStatus = useCallback((gw: GatewayStatus) => {
    setGatewayStatus(gw);
    setStatus((prev) => ({
      ...prev,
      dataPlaneState: gw.dataPlaneState,
      ipv4GatewayState: gw.ipv4GatewayState,
      ipv6Coverage: gw.ipv6Coverage,
      takeoverStatus: gw.takeoverStatus,
      tunEnabled: gw.localTunEnabled,
      networkRevision: gw.networkRevision,
      pendingTrial: gw.pendingTrial,
    }));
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

  const needsCaTrust = isLinux
    ? status.mitm.enabled && (status.mitm.ca.trustStatus === "expired" || status.mitm.ca.trustStatus === "missing")
    : status.mitm.enabled && status.mitm.ca.trustStatus !== "trusted";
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
      const [summary, names] = await Promise.all([surgeBridge.getProfileSummary(), surgeBridge.listProfiles()]);
      updateProfile(summary);
      setProfileList(names);
    } catch {
      // Handled gracefully when unavailable
    }
  }, [updateProfile]);

  const refreshResourcesData = useCallback(async () => {
    try {
      updateResources(await surgeBridge.getExternalResourcesStatus());
    } catch {
      // Reconciled on next sync
    }
  }, [updateResources]);

  const refreshGatewayData = useCallback(async () => {
    if (!capabilities.features.lanGateway || isTauriRuntime() || isDevMockEnabled()) return;
    try {
      const gw = await surgeBridge.getGatewayOverview();
      applyGatewayStatus(gw.status);
    } catch {
      // Reconciled on next sync
    }
  }, [applyGatewayStatus, capabilities.features.lanGateway]);

  const refreshRuntimeData = useCallback(() => {
    if (runtimeRefreshInFlight.current) return runtimeRefreshInFlight.current;
    const writeVersion = statusWriteVersion.current;
    const mitmVersion = mitmStatusVersion.current;
    const refresh = surgeBridge
      .getRuntimeStatus()
      .then(async (next) => {
        if (writeVersion !== statusWriteVersion.current) return;
        updateStatus(next, mitmVersion);
        await Promise.all([
          !currentProfile.current || next.profileRevision > currentProfile.current.profileRevision
            ? refreshProfileData()
            : null,
          next.externalResourcesRevision !== currentResources.current?.revision ? refreshResourcesData() : null,
        ]);
      })
      .catch(() => {
        // Later poll / SSE retries transient failures.
      })
      .finally(() => {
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

  const syncFullSnapshot = useCallback(async () => {
    await Promise.all([
      refreshRuntimeData(),
      refreshTelemetry().catch(() => {}),
      refreshProfileData(),
      refreshResourcesData(),
      refreshGatewayData(),
    ]);
  }, [refreshGatewayData, refreshProfileData, refreshResourcesData, refreshRuntimeData, refreshTelemetry]);

  useLayoutEffect(() => {
    viewingExternalResources.current = activeTab === "profiles" && profilesSubTab === "external";
  }, [activeTab, profilesSubTab]);

  const showRefreshFeedback = useCallback(
    (feedback: RefreshFeedback, manual: boolean) => {
      const viewing = viewingExternalResources.current;
      if (manual) {
        setManualFeedback(feedback);
      }
      showToast({
        tone: REFRESH_TOAST_TONES[feedback.tone],
        message: feedback.message,
        action: !viewing ? { label: "查看外部资源", onClick: openExternalResources } : undefined,
      });
    },
    [openExternalResources, showToast]
  );

  const acceptRefreshResult = useCallback(
    (result: ExternalResourceRefreshResult) => {
      updateResources(result.snapshot);
      if (result.profileRevision < (currentProfile.current?.profileRevision ?? 0)) return;
      const manual = result.trigger.startsWith("manual-");
      if (
        manual &&
        (manualRefreshInFlight.current?.cancelled ||
          (result.checkedCount === 0 && (currentResources.current?.summary.total ?? 0) > 0))
      ) {
        return;
      }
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
    },
    [refreshProfileData, refreshRuntimeData, showRefreshFeedback, updateResources]
  );

  // Desktop Tauri event subscription
  useEffect(() => {
    if (!isTauriRuntime()) return;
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
        setScriptLogs((previous) =>
          event.revision > previous.revision ? { revision: event.revision, errorCount: event.errorCount } : previous
        );
      } else if (event.type === "scriptNotification") {
        const message = [event.scriptName, event.title, event.subtitle, event.body]
          .filter((value): value is string => Boolean(value))
          .map(sanitizeInspectionText)
          .join(" · ");
        showToast({
          message: message.length > 240 ? message.slice(0, 240) + "…" : message,
          action: { label: "查看脚本日志", onClick: () => openScriptLogs(event.scriptName) },
        });
      }
    };
    void surgeBridge
      .subscribeRuntimeEvents(onRuntimeEvent)
      .then((unsubscribe) => {
        if (disposed) unsubscribe();
        else unlisten = unsubscribe;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [acceptRefreshResult, openScriptLogs, refreshProfileData, refreshResourcesData, refreshRuntimeData, showToast, updateResources]);

  // Linux Web SSE subscription + automatic snapshot reconciliation
  useEffect(() => {
    if (!isRealWeb) return;
    void syncFullSnapshot();

    const handleSseEvent = (evt: ServerSseEvent) => {
      switch (evt.event) {
        case "runtimeStatus":
          updateStatus(evt.data);
          break;
        case "telemetry":
          telemetryReadVersion.current += 1;
          setTelemetry(evt.data);
          break;
        case "gatewayStatus":
          applyGatewayStatus(evt.data);
          break;
        case "trialState":
          setGatewayStatus((prev) => (prev ? { ...prev, pendingTrial: evt.data.trial } : prev));
          setStatus((prev) => ({ ...prev, pendingTrial: evt.data.trial }));
          break;
        case "profileRevisionChanged":
          if (evt.data.profileRevision > (currentProfile.current?.profileRevision ?? 0)) {
            if (evt.data.reason === "profile-switched" || evt.data.reason === "profile-saved") {
              if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
              setManualFeedback(null);
            }
            void refreshProfileData();
          }
          void refreshRuntimeData();
          void refreshResourcesData();
          break;
        case "externalResourcesUpdated":
          updateResources(evt.data.snapshot);
          if (evt.data.result) acceptRefreshResult(evt.data.result);
          break;
        case "mitmStatusChanged":
          mitmStatusVersion.current += 1;
          setStatus((previous) => ({ ...previous, mitm: evt.data.mitm }));
          break;
        case "scriptLogsUpdated":
          setScriptLogs((previous) =>
            evt.data.revision > previous.revision
              ? { revision: evt.data.revision, errorCount: evt.data.errorCount }
              : previous
          );
          break;
        case "scriptNotification": {
          const message = [evt.data.scriptName, evt.data.title, evt.data.subtitle, evt.data.body]
            .filter((value): value is string => Boolean(value))
            .map(sanitizeInspectionText)
            .join(" · ");
          showToast({
            message: message.length > 240 ? message.slice(0, 240) + "…" : message,
            action: { label: "查看脚本日志", onClick: () => openScriptLogs(evt.data.scriptName) },
          });
          break;
        }
        case "snapshotRequired":
          // Triggered via onSnapshotRequired callback below
          break;
      }
    };

    const handle = subscribeServerSse({
      onEvent: handleSseEvent,
      onStateChange: setSseState,
      onSnapshotRequired: () => syncFullSnapshot(),
    });
    sseHandleRef.current = handle;

    return () => {
      handle.close();
      sseHandleRef.current = null;
    };
  }, [
    acceptRefreshResult,
    applyGatewayStatus,
    isRealWeb,
    openScriptLogs,
    reauthNonce,
    refreshProfileData,
    refreshResourcesData,
    refreshRuntimeData,
    showToast,
    syncFullSnapshot,
    updateResources,
    updateStatus,
  ]);

  // Desktop Tauri / Dev mock polling loop (real Web mode relies on SSE + snapshotRequired!)
  useEffect(() => {
    if (isRealWeb) return;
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
  }, [isRealWeb, refreshRuntimeData, refreshTelemetry]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  const refreshExternalResources = async (scope: SyncScope, refresh: () => Promise<ExternalResourceRefreshResult>) => {
    if (writeDisabled || manualRefreshInFlight.current || currentResources.current?.syncing) return;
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

  const syncingResourceIds = new Set(
    externalResources.items
      .filter(
        (item) =>
          item.status === "syncing" ||
          syncingScope?.type === "all" ||
          (syncingScope?.type === "kinds" && syncingScope.kinds.includes(item.kind)) ||
          (syncingScope?.type === "resource" && syncingScope.id === item.id)
      )
      .map((item) => item.id)
  );

  const resourceActions: ExternalResourceActions = {
    nowMs,
    isAnySyncing: syncingScope !== null || externalResources.syncing,
    writeDisabled,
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
    if (isLinux) {
      if (section === "network" || section === "dns" || section === "capture") setLinuxSettingsSection("gateway");
      else if (section === "general" || section === "about") setLinuxSettingsSection("system");
    }
    selectTab("settings");
  };

  const openLinuxSettings = (section: LinuxSettingsSection) => {
    setLinuxSettingsSection(section);
    selectTab("settings");
  };

  const customizeDashboard = () => {
    if (isLinux) openLinuxSettings("system");
    else openSettings("general");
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
    if (writeDisabled) {
      showToast({ tone: "warning", message: "当前处于断线状态，已暂停写操作，请等待或点击立即重连" });
      return;
    }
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
      if (isRevisionConflictError(error)) {
        // Re-throw to caller if it handles structured 409 conflicts, otherwise open default conflict dialog
        throw error;
      }
      setBannerError(showError(error));
    } finally {
      runtimeActionInFlight.current = false;
      setBusyAction(null);
    }
  };

  const runCaAction = async (action: () => Promise<void>) => {
    if (caActionInFlight.current || mitmToggleInFlight.current || writeDisabled) return;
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
    if (caActionInFlight.current || mitmToggleInFlight.current || runtimeActionInFlight.current || writeDisabled) return;
    mitmToggleInFlight.current = true;
    try {
      await runAction(
        "mitm",
        async () => updateStatus(await surgeBridge.setMitmEnabled(!status.mitm.enabled)),
        status.mitm.enabled ? "已关闭 HTTPS 解密" : "已启用 HTTPS 解密"
      );
    } catch (error) {
      showError(error);
    } finally {
      mitmToggleInFlight.current = false;
    }
  };

  const handleToggleCapture = () => {
    const enabled = !status.httpCaptureEnabled;
    return runAction(
      "http-capture",
      async () => updateStatus(await surgeBridge.setHttpCaptureEnabled(enabled)),
      enabled ? "已开启 HTTP Body 捕获" : "已关闭 HTTP Body 捕获"
    ).catch(showError);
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
    void runAction(
      "engine",
      async () => {
        const next = status.engineRunning ? await surgeBridge.stopEngine() : await surgeBridge.startEngine();
        updateStatus(next);
        if (isLinux) void refreshGatewayData();
      },
      status.engineRunning ? "代理引擎已停止" : "代理引擎已启动"
    ).catch(showError);

  const handleRestartEngine = () =>
    void runAction(
      "restart",
      async () => {
        updateStatus(await surgeBridge.restartEngine());
        if (isLinux) void refreshGatewayData();
      },
      "代理引擎已重启"
    ).catch(showError);

  const handleChangeMode = (mode: OutboundMode) => {
    if (mode === status.outboundMode) return;
    void runAction(
      "mode",
      async () => {
        const next = await surgeBridge.setOutboundMode(mode);
        updateStatus(next);
        await refreshProfileData();
      },
      `已切换为${MODE_OPTIONS.find((option) => option.value === mode)?.label ?? mode}模式`
    ).catch(showError);
  };

  const handleToggleSystemProxy = () =>
    void runAction(
      "sysproxy",
      async () => {
        const next = await surgeBridge.setSystemProxy(!status.systemProxy.enabled);
        updateStatus(next);
      },
      status.systemProxy.enabled ? "已关闭系统代理" : "已启用系统代理"
    ).catch(showError);

  const handleToggleTun = () =>
    void runAction(
      "tun",
      async () => {
        const expectedRev = gatewayStatus?.networkRevision ?? status.networkRevision;
        const next = await surgeBridge.setTunMode(!status.tunEnabled, expectedRev);
        updateStatus(next);
        await refreshProfileData();
        if (isLinux) void refreshGatewayData();
      },
      isLinux
        ? status.tunEnabled
          ? "已关闭本机 TUN"
          : "已启用本机 TUN (surgetun0)"
        : status.tunEnabled
          ? "已关闭增强模式"
          : "已启用增强模式"
    ).catch((error) => {
      if (isRevisionConflictError(error)) {
        setConflictModal({
          resource: "network",
          title: "切换本机 TUN 时检测到网络配置版本冲突",
          expectedRevision: error.expectedRevision,
          currentRevision: error.currentRevision,
          updatedAt: error.updatedAt,
          onKeepLocalDraft: () => {
            void refreshGatewayData();
            showToast({ tone: "info", message: `已同步最新网络版本 #${error.currentRevision}，请重试操作` });
          },
          onLoadServerLatest: () => {
            void syncFullSnapshot();
            showToast({ tone: "info", message: "已刷新服务器最新网络状态" });
          },
        });
      } else {
        showError(error);
      }
    });

  const handleToggleDemo = () =>
    void runAction(
      "demo",
      async () => {
        const next = await surgeBridge.setDemoMode(!status.demoMode);
        updateStatus(next);
      },
      status.demoMode ? "已退出演示模式" : "已开启演示模式"
    ).catch(showError);

  const handleInstallKernel = () =>
    void runAction(
      "kernel",
      async () => {
        await surgeBridge.installSingboxKernel();
        const st = await surgeBridge.getRuntimeStatus();
        updateStatus(st);
        await refreshProfileData();
      },
      "sing-box 内核已安装"
    ).catch(showError);

  const handleDetectKernel = () =>
    void runAction(
      "kernel-detect",
      async () => {
        const fresh = await surgeBridge.getRuntimeStatus();
        updateStatus(fresh);
      },
      "已刷新内核状态"
    ).catch(showError);

  const handleSelectPolicy = async (groupName: string, policyName: string) => {
    try {
      await runAction(
        "policy",
        async () => {
          updateStatus(await surgeBridge.selectPolicyGroup(groupName, policyName));
          await refreshProfileData();
        },
        `${sanitizeRemoteText(groupName)} → ${sanitizeRemoteText(policyName)}`
      );
    } catch (error) {
      showError(error);
    }
  };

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

  const openProfileConflictDialog = async (
    error: RevisionConflictApiError,
    context: {
      title: string;
      filename?: string;
      localText?: string;
      onKeepLocalDraft?: (nextRevision: number) => void;
      onLoadServerLatest?: () => void;
    }
  ) => {
    const latest = await surgeBridge.getProfileSummary().catch(() => null);
    if (latest) updateProfile(latest);
    const currentRevision = latest?.profileRevision ?? error.currentRevision;
    setConflictModal({
      resource: "profile",
      title: context.title,
      expectedRevision: error.expectedRevision,
      currentRevision,
      updatedAt: error.updatedAt,
      filename: context.filename ?? latest?.name,
      localText: context.localText,
      serverText: latest?.rawContent,
      onKeepLocalDraft: (nextRevision) => {
        if (context.onKeepLocalDraft) {
          context.onKeepLocalDraft(nextRevision);
        } else {
          setProfileConflictHint({ revision: nextRevision, nonce: Date.now() });
          showToast({ tone: "info", message: `已同步最新配置基准版本 #${nextRevision}，核对后可重试操作` });
        }
      },
      onLoadServerLatest: () => {
        if (context.onLoadServerLatest) {
          context.onLoadServerLatest();
        } else {
          void refreshProfileData().then(() => {
            setReloadProfileDraftNonce((n) => n + 1);
            showToast({ tone: "info", message: "已加载服务器最新配置内容" });
          });
        }
      },
    });
  };

  const handleSwitchProfile = async (name: string, expectedRevision?: number): Promise<ProfileSummary | undefined> => {
    let switched: ProfileSummary | undefined;
    try {
      await runAction(
        "profile",
        async () => {
          const rev = expectedRevision ?? currentProfile.current?.profileRevision;
          const summary = await surgeBridge.switchProfile(name, rev);
          switched = summary;
          if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
          updateProfile(summary);
          setManualFeedback(null);
          await refreshRuntimeData();
        },
        `已切换到 ${name}`
      );
    } catch (error) {
      if (isRevisionConflictError(error)) {
        await openProfileConflictDialog(error, {
          title: `切换至配置档 ${name} 时检测到版本冲突`,
        });
      } else {
        showError(error);
      }
    }
    return switched;
  };

  const handleSaveProfile = async (
    name: string,
    content: string,
    expectedRevision?: number,
    conflictHooks?: {
      title?: string;
      onKeepLocalDraft?: (nextRev: number) => void;
      onLoadServerLatest?: () => void;
    }
  ) => {
    let saved: ProfileSummary | undefined;
    try {
      await runAction(
        "profile",
        async () => {
          const rev = expectedRevision ?? currentProfile.current?.profileRevision;
          saved = await surgeBridge.saveProfile(name, content, rev);
          if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
          updateProfile(saved);
          setManualFeedback(null);
          await refreshProfileData();
          await refreshRuntimeData();
        },
        () => `已保存并热重载 · ${saved?.parsed.rules.length ?? 0} 条规则`
      );
      return saved;
    } catch (error) {
      if (isRevisionConflictError(error)) {
        await openProfileConflictDialog(error, {
          title: conflictHooks?.title ?? `配置文件 ${name} 在其他终端已有新版本`,
          filename: name,
          localText: content,
          onKeepLocalDraft: conflictHooks?.onKeepLocalDraft,
          onLoadServerLatest: conflictHooks?.onLoadServerLatest,
        });
        return undefined;
      }
      showError(error);
      return undefined;
    }
  };

  const manageProfile = async (
    action: () => Promise<ProfileSummary | string[]>,
    message: string,
    conflictTitle?: string
  ) => {
    let result: ProfileSummary | string[] | undefined;
    try {
      await runAction(
        "profile",
        async () => {
          result = await action();
          if (Array.isArray(result)) setProfileList(result);
          else updateProfile(result);
          if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
          setManualFeedback(null);
          await refreshProfileData();
          await refreshRuntimeData();
        },
        message
      );
      return result;
    } catch (error) {
      if (isRevisionConflictError(error)) {
        await openProfileConflictDialog(error, {
          title: conflictTitle ?? "配置或模块在服务端已有更新，请先核对版本",
        });
      } else {
        showError(error);
      }
      return undefined;
    }
  };

  const handleApplyModule = async (moduleText: string, args: Record<string, string>, expectedRevision?: number) => {
    try {
      await runAction(
        "module",
        async () => {
          const rev = expectedRevision ?? currentProfile.current?.profileRevision;
          updateProfile(await surgeBridge.applySgmodule(moduleText, args, rev));
          await refreshRuntimeData();
        },
        "模块已应用"
      );
    } catch (error) {
      if (isRevisionConflictError(error)) {
        await openProfileConflictDialog(error, {
          title: "挂载模块时检测到配置版本冲突",
        });
      } else {
        showError(error);
      }
    }
  };

  const handleConfirmTrial = async (trialId: string) => {
    if (trialBusy || writeDisabled) return;
    setTrialBusy(true);
    try {
      const res = await surgeBridge.confirmGatewayTrial(trialId);
      applyGatewayStatus(res.status);
      showToast({ tone: "success", message: "网络变更已确认并永久生效" });
    } catch (error) {
      showError(error);
    } finally {
      setTrialBusy(false);
    }
  };

  const handleRollbackTrial = async (trialId?: string) => {
    if (trialBusy || writeDisabled) return;
    setTrialBusy(true);
    try {
      const res = await surgeBridge.rollbackGatewayTrial(trialId);
      applyGatewayStatus(res.status);
      showToast({ tone: "info", message: "已立即回滚至上一确认网络配置" });
    } catch (error) {
      showError(error);
    } finally {
      setTrialBusy(false);
    }
  };

  const executeLogout = async (kind: "single" | "all") => {
    try {
      if (kind === "all") await webBridge.logoutAll();
      else await webBridge.logout();
    } catch {
      // Clear local session state regardless
    }
    sseHandleRef.current?.close();
    onLoggedOut();
  };

  const handleLogout = async () => {
    if (draftStore.hasAny()) {
      setLogoutConfirm({ kind: "single", draftLabels: draftStore.getAll().map((d) => d.label) });
      return;
    }
    await executeLogout("single");
  };

  const handleLogoutAll = async () => {
    if (draftStore.hasAny()) {
      setLogoutConfirm({ kind: "all", draftLabels: draftStore.getAll().map((d) => d.label) });
      return;
    }
    await executeLogout("all");
  };

  const handlePasswordChanged = () => {
    webBridge.setCsrfToken(null);
    sseHandleRef.current?.close();
    onLoggedOut();
  };

  const handleSettingsConflict = useCallback(
    (
      err: RevisionConflictApiError,
      context: {
        title: string;
        fieldDiffs?: ConflictFieldDiff[];
        onKeepLocalDraft: (nextRev: number) => void;
        onLoadServerLatest: () => void;
      }
    ) => {
      setConflictModal({
        resource: err.resource,
        title: context.title,
        expectedRevision: err.expectedRevision,
        currentRevision: err.currentRevision,
        updatedAt: err.updatedAt,
        fieldDiffs: context.fieldDiffs,
        onKeepLocalDraft: context.onKeepLocalDraft,
        onLoadServerLatest: context.onLoadServerLatest,
      });
    },
    []
  );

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
    if (!isTauriRuntime() || preferencesInFlight.current) return;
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
    void surgeBridge.getAppVersion().then((v) => v && setAppVersion(v)).catch(() => {});
    if (isTauriRuntime()) void loadDesktopPreferences();
  }, [loadDesktopPreferences]);

  const openWelcomeReview = () => {
    if (updateModalOpen) return;
    setWelcomeMode((mode) => mode ?? "review");
  };
  const closeWelcomeReview = () => setWelcomeMode((mode) => (mode === "review" ? null : mode));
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
    if (welcomeOpen || !capabilities.features.appSelfUpdate) return;
    automaticUpdateStarted.current = true;
    setUpdateModalOpen(true);
  };

  useEffect(() => {
    if (welcomeMode === "onboarding") return;
    if (!capabilities.features.appSelfUpdate || !desktopPrefs?.autoCheckUpdates || !isTauriRuntime() || updateModalOpen || automaticUpdateStarted.current) return;
    const timer = window.setTimeout(() => {
      automaticUpdateStarted.current = true;
      void checkForUpdates().then(onUpdateChecked).catch(() => {});
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [capabilities.features.appSelfUpdate, checkForUpdates, desktopPrefs?.autoCheckUpdates, onUpdateChecked, updateModalOpen, welcomeMode]);

  useEffect(() => {
    if (status.lastError !== dismissedStatusError && dismissedStatusError !== null) setDismissedStatusError(null);
  }, [dismissedStatusError, status.lastError]);

  const dismissError = () => {
    setBannerError(null);
    setDismissedStatusError(status.lastError);
    const version = ++statusWriteVersion.current;
    void surgeBridge
      .clearLastError()
      .then((next) => {
        if (version === statusWriteVersion.current) updateStatus(next);
      })
      .catch(() => {});
  };

  useLayoutEffect(() => {
    if (activeTab !== "policies" || focusedPolicyGroup === null) return;
    const frame = requestAnimationFrame(() => {
      const group = Array.from(main.current?.querySelectorAll<HTMLElement>("[data-policy-group]") ?? []).find(
        (section) => section.dataset.policyGroup === focusedPolicyGroup
      );
      group?.focus({ preventScroll: true });
      group?.scrollIntoView({ block: "start" });
      setFocusedPolicyGroup(null);
    });
    return () => cancelAnimationFrame(frame);
  }, [activeTab, focusedPolicyGroup]);

  useEffect(() => {
    function handleShortcut(event: KeyboardEvent) {
      if (welcomeOpen) return;
      if (event.defaultPrevented || !(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.isComposing) return;
      const key = event.key.toLowerCase();
      if (key === "k" && !updateModalOpen) {
        event.preventDefault();
        if (!event.repeat) setPaletteOpen((open) => !open);
        return;
      }
      if (updateModalOpen || paletteOpen) return;
      const target = event.target;
      const editing = target instanceof HTMLElement && (target.isContentEditable || target.matches("input, textarea, select"));
      const page = /^[1-7]$/.test(key) ? NAV_ITEMS[Number(key) - 1] : undefined;
      if (page && !editing) {
        event.preventDefault();
        selectTab(page.id);
      }
      if (key === "f") {
        const search = Array.from(main.current?.querySelectorAll<HTMLInputElement>('input[type="search"], input[data-search-input]') ?? []).find(
          (input) => !input.disabled && input.getClientRects().length > 0 && getComputedStyle(input).visibility === "visible"
        );
        if (search) {
          event.preventDefault();
          search.focus();
          search.select();
        }
      }
      if (key === "s" && ((activeTab === "profiles" && profilesSubTab === "conf") || activeTab === "settings")) {
        const save = main.current?.querySelector<HTMLButtonElement>(
          activeTab === "settings" ? "[data-settings-save]" : "[data-save-profile], [data-save-profile-mobile]"
        );
        event.preventDefault();
        if (!event.repeat) save?.click();
      }
    }
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, [activeTab, paletteOpen, profilesSubTab, selectTab, updateModalOpen, welcomeOpen]);

  const activeError = bannerError ?? (status.lastError === dismissedStatusError ? null : status.lastError);
  const mitmHostnameCount = profile?.parsed.mitm.hostnames.filter((hostname) => !hostname.startsWith("-")).length ?? 0;
  const pendingTrial = gatewayStatus?.pendingTrial ?? status.pendingTrial ?? null;
  const gatewayBadge = useGatewayShortBadge(status, gatewayStatus);

  const knownSourceIps = useMemo(() => {
    const ips = new Set<string>();
    for (const req of telemetry.requests) {
      if (req.sourceIp) ips.add(req.sourceIp);
    }
    for (const cidr of gatewayStatus?.config.managedClients ?? []) {
      const ip = cidr.split("/")[0]?.trim();
      if (ip) ips.add(ip);
    }
    return Array.from(ips);
  }, [gatewayStatus?.config.managedClients, telemetry.requests]);

  const paletteGroups: PaletteGroup[] = paletteOpen
    ? [
        {
          title: "页面导航",
          commands: NAV_ITEMS.map(({ id, label, icon: Icon, tint, keywords }, index) => ({
            id,
            label,
            keywords,
            icon: <Icon className={`size-4 ${tint}`} aria-hidden="true" />,
            shortcut: `Ctrl+${index + 1}`,
            run: () => selectTab(id),
          })),
        },
        {
          title: "引擎与代理",
          commands: [
            {
              id: "engine",
              label: status.engineRunning ? "停止代理引擎" : "启动代理引擎",
              keywords: "engine start stop qd tz yq",
              run: handleToggleEngine,
            },
            ...(status.engineRunning
              ? [{ id: "restart", label: "重启内核", keywords: "engine restart cqnh", run: handleRestartEngine }]
              : []),
            ...MODE_OPTIONS.map(({ value, label }) => ({
              id: `mode:${value}`,
              label: `出站模式 · ${label}`,
              keywords: `mode ${value} czms ${value === "direct" ? "zl" : value === "rule" ? "gz" : "qj"}`,
              detail: status.outboundMode === value ? "当前模式" : undefined,
              run: () => handleChangeMode(value),
            })),
            ...(capabilities.features.systemProxy
              ? [
                  {
                    id: "system-proxy",
                    label: status.systemProxy.enabled ? "关闭系统代理" : "启用系统代理",
                    keywords: "system proxy wininet xtdl",
                    run: handleToggleSystemProxy,
                  },
                ]
              : []),
            ...(capabilities.features.localTun
              ? [
                  {
                    id: "tun",
                    label: isLinux
                      ? status.tunEnabled
                        ? "关闭本机 TUN (surgetun0)"
                        : "启用本机 TUN (surgetun0)"
                      : status.tunEnabled
                        ? "关闭增强模式"
                        : "启用增强模式",
                    keywords: "tun wintun surgetun0 zqms",
                    detail: isLinux
                      ? capabilities.localTunCapable || status.tunEnabled
                        ? undefined
                        : "需配置 systemd tun.conf"
                      : status.isElevated || status.tunEnabled
                        ? undefined
                        : "需要管理员权限",
                    run: () => {
                      if (isLinux) {
                        if (capabilities.localTunCapable || status.tunEnabled) handleToggleTun();
                        else openLinuxSettings("gateway");
                      } else {
                        if (status.isElevated || status.tunEnabled) handleToggleTun();
                        else openSettings("network");
                      }
                    },
                  },
                ]
              : []),
            {
              id: "mitm-toggle",
              label: status.mitm.enabled ? "关闭 HTTPS 解密" : "启用 HTTPS 解密",
              keywords: "mitm https decryption jm",
              run: () => void handleToggleMitm(),
            },
            {
              id: "capture-toggle",
              label: status.httpCaptureEnabled ? "关闭 HTTP Body 捕获" : "开启 HTTP Body 捕获",
              keywords: "capture body 抓包 捕获",
              run: () => void handleToggleCapture(),
            },
          ],
        },
        {
          title: "设置快捷操作",
          commands: [
            ...(capabilities.features.openDataDir
              ? [
                  {
                    id: "data-dir",
                    label: "打开配置数据目录",
                    keywords: "profile data directory folder 目录 备份",
                    run: () => void handleOpenDataDir(),
                  },
                ]
              : []),
            {
              id: "dashboard-layout",
              label: "自定义首页模块",
              keywords: "overview dashboard 概览 布局 密度",
              run: customizeDashboard,
            },
            {
              id: "force-resource-sync",
              label: "强制刷新全部外部资源",
              keywords: "force refresh sync resources",
              searchOnly: true,
              run: () => void refreshExternalResources({ type: "all" }, () => surgeBridge.refreshAllExternalResources(true)),
            },
            ...(isLinux
              ? LINUX_SETTINGS_SECTIONS.map(({ value, label }) => ({
                  id: `linux-settings:${value}`,
                  label: `设置 · ${label}`,
                  keywords: `settings 设置 ${value} ${label} gateway 网关 安全 证书 备份 恢复${value === "security" ? " 遥测 隐私 telemetry" : ""}`,
                  run: () => openLinuxSettings(value),
                }))
              : SETTINGS_SECTIONS.map(({ value, label, keywords }) => ({
                  id: `settings:${value}`,
                  label,
                  keywords: `settings 设置 ${keywords}`,
                  searchOnly: true,
                  run: () => openSettings(value),
                }))),
          ],
        },
        {
          title: "配置档快切",
          commands: profileList.map((name) => ({
            id: `profile:${name}`,
            label: name,
            keywords: "profile conf config 配置 切换 pzd",
            detail: status.activeProfileName === name ? "当前配置" : undefined,
            run: () => requestProfileSwitch(name),
          })),
        },
        {
          title: "策略组快切",
          commands: (profile?.parsed.proxyGroups ?? [])
            .filter((group) => !group.hidden)
            .flatMap((group) => [
              {
                id: `group:${group.name}`,
                label: group.name,
                detail: "定位策略组",
                keywords: "policies group 策略组 clz",
                run: () => openPolicyGroup(group.name),
              },
              ...(group.kind === "select"
                ? [...new Set(group.proxies)].map((node) => ({
                    id: JSON.stringify(["node", group.name, node]),
                    label: node,
                    detail: group.name,
                    keywords: "node select 节点 策略组 jd",
                    searchOnly: true,
                    run: () => void handleSelectPolicy(group.name, node),
                  }))
                : []),
            ]),
        },
        {
          title: "工具与外观",
          commands: [
            {
              id: "resources",
              label: "刷新全部外部资源",
              keywords: "refresh sync resources sxwbzy",
              detail: resourceActions.isAnySyncing ? "正在同步" : undefined,
              run: resourceActions.refreshAll,
            },
            ...(capabilities.features.appSelfUpdate
              ? [{ id: "update", label: "检查应用更新", keywords: "update check version jcgx gx", run: openUpdateModal }]
              : []),
            {
              id: "welcome",
              label: "查看欢迎页与免责声明",
              keywords: "welcome disclaimer notice 非官方 免责 声明",
              icon: <BookOpen className="size-4 text-secondary" aria-hidden="true" />,
              run: openWelcomeReview,
            },
            ...THEME_OPTIONS.map(({ value, label, keywords, icon: Icon }) => ({
              id: `theme:${value}`,
              label: `主题 · ${label}`,
              keywords: `theme zt ${keywords}`,
              icon: <Icon className="size-4 text-secondary" aria-hidden="true" />,
              detail: theme === value ? "当前主题" : undefined,
              run: () => setTheme(value),
            })),
            ...(isRealWeb
              ? [
                  {
                    id: "logout",
                    label: "退出当前登录",
                    keywords: "logout exit signout 登出 退出",
                    icon: <LogOut className="size-4 text-red-fg" aria-hidden="true" />,
                    run: () => void handleLogout(),
                  },
                ]
              : []),
          ],
        },
      ]
    : [];

  const sidebarSharedProps: SidebarProps = {
    activeTab,
    onSelectTab: selectTab,
    status,
    gatewayStatus,
    telemetry,
    resourceIssue: resourceIssueTone(externalResources.summary),
    busyAction,
    mitmBusy: caBusy || busyAction !== null,
    mitmHostCount: mitmHostnameCount,
    scriptErrorCount: scriptLogs.errorCount,
    appVersion,
    updateAvailable,
    theme,
    onThemeChange: setTheme,
    profileList,
    onSwitchProfile: requestProfileSwitch,
    onOpenCommands: () => setPaletteOpen(true),
    onCheckForUpdates: openUpdateModal,
    onOpenWelcome: openWelcomeReview,
    onOpenGatewaySettings: () => openLinuxSettings("gateway"),
    onOpenSystemDiagnostics: () => openLinuxSettings("system"),
    onLogout: isRealWeb ? () => void handleLogout() : undefined,
    onToggleEngine: handleToggleEngine,
    onRestartEngine: handleRestartEngine,
    onChangeMode: handleChangeMode,
    onToggleSystemProxy: handleToggleSystemProxy,
    onToggleTun: handleToggleTun,
    onToggleMitm: () => void handleToggleMitm(),
    writeDisabled,
  };

  return (
    <div
      className="flex h-[100dvh] w-full max-w-full flex-col overflow-hidden bg-backdrop text-primary md:flex-row"
      style={
        keyboardOpen && viewportHeight !== null
          ? {
              height: `${viewportHeight}px`,
              transform: offsetTop > 0 ? `translateY(${offsetTop}px)` : undefined,
            }
          : undefined
      }
    >
      {/* Desktop sidebar (>=1024px) */}
      <Sidebar {...sidebarSharedProps} className="hidden lg:flex" />

      {/* Tablet collapsed icon rail + 236px slide-over drawer (768-1023px) */}
      <TabletRail {...sidebarSharedProps} />

      {/* Mobile top bar (<768px) */}
      <MobileTopBar
        activeTab={activeTab}
        status={status}
        gatewayStatus={gatewayStatus}
        onOpenQuickControl={() => setQuickControlOpen(true)}
        onOpenMore={() => setMobileMoreOpen(true)}
      />

      {/* Main content container: full-bleed on mobile, inset rounded panel on tablet/desktop */}
      <main
        ref={main}
        className="flex min-h-0 min-w-0 flex-1 flex-col md:pt-[max(0.5rem,var(--safe-top))] md:pr-[max(0.5rem,var(--safe-right))] md:pb-[max(0.5rem,var(--safe-bottom))]"
      >
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-window md:rounded-panel md:border md:border-edge md:shadow-panel">
          <GlobalStatusStack
            pendingTrial={pendingTrial}
            sseState={isRealWeb ? sseState : null}
            gatewayStatus={gatewayStatus}
            runtimeStatus={status}
            activeTab={activeTab}
            viewingGatewaySettings={activeTab === "settings" && linuxSettingsSection === "gateway"}
            activeError={activeError}
            needsCaTrust={needsCaTrust}
            viewingCa={viewingCa}
            caBannerDismissed={caBannerDismissed}
            isLinuxServer={isLinux}
            trialBusy={trialBusy}
            onConfirmTrial={(trialId) => void handleConfirmTrial(trialId)}
            onRollbackTrial={(trialId) => void handleRollbackTrial(trialId)}
            onReconnectSse={() => sseHandleRef.current?.reconnectNow()}
            onDismissError={dismissError}
            onDismissCaBanner={() => setCaBannerDismissed(true)}
            onOpenMitmCa={() => openMitm("ca")}
            onOpenGatewaySettings={() => openLinuxSettings("gateway")}
          />

          <div className="relative min-h-0 flex-1 overflow-hidden">
            {activeTab === "overview" && (
              <OverviewView
                status={status}
                gatewayStatus={gatewayStatus}
                telemetry={telemetry}
                profile={profile}
                externalResources={externalResources}
                resourceActions={resourceActions}
                onOpenExternalResources={openExternalResources}
                installingKernel={busyAction === "kernel"}
                busyAction={busyAction}
                writeDisabled={writeDisabled}
                onInstallKernel={handleInstallKernel}
                onEnableDemo={handleToggleDemo}
                onToggleEngine={handleToggleEngine}
                onRestartEngine={handleRestartEngine}
                onChangeMode={handleChangeMode}
                onOpenGatewaySettings={() => openLinuxSettings("gateway")}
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
                writeDisabled={writeDisabled}
                onToggleCapture={() => void handleToggleCapture()}
                onEnableMitm={() => void handleToggleMitm()}
                onOpenCa={() => openMitm("ca")}
                onOpenCaptureSettings={() => openSettings("capture")}
                onAddMitmHostname={(hostname) =>
                  void manageProfile(
                    () => surgeBridge.addMitmHostname(hostname, currentProfile.current?.profileRevision),
                    "已添加 MITM 主机名 · 新连接将应用配置",
                    "添加 MITM 主机名时检测到配置版本冲突"
                  )
                }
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
                onInspectInRuleTester={(host, proc, srcIp) => {
                  setRuleTesterPrefill({ host, process: proc, srcIp });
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
                onToggleMitm={() => void handleToggleMitm()}
                mitmBusy={busyAction !== null}
                caBusy={caBusy}
                writeDisabled={writeDisabled}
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
                  writeDisabled={writeDisabled}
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
                writeDisabled={writeDisabled}
                prefillHost={ruleTesterPrefill?.host}
                prefillProcess={ruleTesterPrefill?.process}
                prefillSrcIp={ruleTesterPrefill?.srcIp}
                knownSourceIps={knownSourceIps}
                onEvaluate={(input) => surgeBridge.evaluateRuleTrace(input)}
              />
            )}

            {settingsVisited && (
              <div className="h-full" hidden={activeTab !== "settings"}>
                <Suspense fallback={<EmptyState title="正在加载设置…" />}>
                  <SettingsView
                    active={activeTab === "settings"}
                    section={settingsSection}
                    onChangeSection={setSettingsSection}
                    linuxSection={linuxSettingsSection}
                    onChangeLinuxSection={setLinuxSettingsSection}
                    dashboardFocus={dashboardFocus}
                    layout={dashboardLayout}
                    onChangeLayout={changeDashboardLayout}
                    preferences={desktopPrefs}
                    preferencesBusy={preferencesBusy}
                    preferencesLoadFailed={preferencesLoadFailed}
                    onReloadPreferences={loadDesktopPreferences}
                    onChangePreferences={changeDesktopPreferences}
                    status={status}
                    gatewayStatus={gatewayStatus}
                    sessionInfo={sessionInfo}
                    profile={profile}
                    runtimeBusy={busyAction !== null}
                    writeDisabled={writeDisabled}
                    onSaveProfile={(name, raw, expectedRevision, conflictHooks) =>
                      handleSaveProfile(name, raw, expectedRevision, conflictHooks)
                    }
                    onUpdateManaged={() =>
                      manageProfile(
                        () => surgeBridge.updateManagedProfile(currentProfile.current?.profileRevision),
                        "已更新托管配置",
                        "更新托管配置时检测到版本冲突"
                      )
                    }
                    onImportManaged={(url, name) =>
                      manageProfile(
                        () => surgeBridge.importProfileFromUrl(url, name, currentProfile.current?.profileRevision),
                        "已导入配置",
                        "从 URL 导入配置时检测到版本冲突"
                      )
                    }
                    externalResources={externalResources}
                    syncing={resourceActions.isAnySyncing}
                    onRefreshAll={() => refreshExternalResources({ type: "all" }, () => surgeBridge.refreshAllExternalResources(true))}
                    onOpenDataDir={handleOpenDataDir}
                    onEditConfig={openProfileEditor}
                    onOpenCa={() => openMitm("ca")}
                    onToggleMitm={() => void handleToggleMitm()}
                    onToggleCapture={() => void handleToggleCapture()}
                    onToggleTun={handleToggleTun}
                    onRestartEngine={handleRestartEngine}
                    onGatewayUpdated={applyGatewayStatus}
                    onConfirmTrial={(trialId) => void handleConfirmTrial(trialId)}
                    onRollbackTrial={(trialId) => void handleRollbackTrial(trialId)}
                    onConflictError={handleSettingsConflict}
                    onLogout={() => void handleLogout()}
                    onLogoutAll={() => void handleLogoutAll()}
                    onPasswordChanged={handlePasswordChanged}
                    onAfterRestore={syncFullSnapshot}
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
              </div>
            )}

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
                writeDisabled={writeDisabled}
                conflictRevisionHint={profileConflictHint}
                reloadServerDraftNonce={reloadProfileDraftNonce}
              />
            </div>
          </div>
        </div>
      </main>

      {/* Mobile bottom 5-tab bar (auto-hidden when soft keyboard is open) */}
      <MobileTabBar
        activeTab={activeTab}
        activeConnections={telemetry.activeConnections}
        resourceIssue={resourceIssueTone(externalResources.summary)}
        scriptErrorCount={scriptLogs.errorCount}
        gatewayFault={isLinux && gatewayBadge.fault}
        hidden={keyboardOpen}
        onSelectTab={selectTab}
        onOpenMore={() => setMobileMoreOpen(true)}
      />

      <MobileMoreSheet
        open={mobileMoreOpen}
        activeTab={activeTab}
        scriptErrorCount={scriptLogs.errorCount}
        gatewayFault={isLinux && gatewayBadge.fault}
        theme={theme}
        onThemeChange={setTheme}
        onSelectTab={selectTab}
        onOpenWelcome={openWelcomeReview}
        onLogout={isRealWeb ? () => void handleLogout() : undefined}
        onClose={() => setMobileMoreOpen(false)}
      />

      <QuickControlSheet
        open={quickControlOpen}
        status={status}
        gatewayStatus={gatewayStatus}
        telemetry={telemetry}
        profileList={profileList}
        busyAction={busyAction}
        mitmBusy={caBusy || busyAction !== null}
        writeDisabled={writeDisabled}
        onToggleEngine={handleToggleEngine}
        onRestartEngine={handleRestartEngine}
        onChangeMode={handleChangeMode}
        onSwitchProfile={requestProfileSwitch}
        onToggleSystemProxy={handleToggleSystemProxy}
        onToggleTun={handleToggleTun}
        onToggleMitm={() => void handleToggleMitm()}
        onOpenGatewaySettings={() => openLinuxSettings("gateway")}
        onLogout={isRealWeb ? () => void handleLogout() : undefined}
        onClose={() => setQuickControlOpen(false)}
      />

      {updateModalOpen && capabilities.features.appSelfUpdate && (
        <UpdateModal
          currentVersion={appVersion}
          checkForUpdates={checkForUpdates}
          onChecked={onUpdateChecked}
          onClose={() => setUpdateModalOpen(false)}
        />
      )}
      {paletteOpen && <CommandPalette groups={paletteGroups} onClose={() => setPaletteOpen(false)} />}
      <ConflictModal conflict={conflictModal} onClose={() => setConflictModal(null)} />
      {logoutConfirm && (
        <LogoutDraftConfirmModal
          kind={logoutConfirm.kind}
          draftLabels={logoutConfirm.draftLabels}
          onCancel={() => setLogoutConfirm(null)}
          onConfirm={() => {
            const targetKind = logoutConfirm.kind;
            setLogoutConfirm(null);
            void executeLogout(targetKind);
          }}
        />
      )}
      <WelcomeModal
        open={welcomeOpen}
        mode={welcomeMode ?? "review"}
        appVersion={appVersion}
        onAccept={confirmWelcome}
        onClose={closeWelcomeReview}
      />
    </div>
  );
}

function LogoutDraftConfirmModal({
  kind,
  draftLabels,
  onCancel,
  onConfirm,
}: {
  kind: "single" | "all";
  draftLabels: string[];
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (!modal.open) modal.showModal();
    return () => {
      if (modal.open) modal.close();
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="logout-draft-title"
      className="fixed inset-0 m-auto max-h-[calc(100dvh-2rem)] w-[min(28rem,calc(100%-2rem))] overflow-y-auto rounded-panel border border-orange/50 bg-panel-solid p-5 text-primary shadow-overlay"
      onCancel={(e) => {
        e.preventDefault();
        onCancel();
      }}
    >
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-orange/15 text-orange-fg">
            <AlertTriangle className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <h2 id="logout-draft-title" className="text-body font-semibold text-primary">
              {kind === "all" ? "注销全部设备会话前请确认草稿" : "退出登录前请确认未保存草稿"}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-secondary">
              当前内存中有尚未保存的更改（{draftLabels.join("、")}）。
              {kind === "all"
                ? "注销全部设备会话（含当前浏览器）将立即退出工作区并丢失以上未保存修改。"
                : "退出当前登录将立即卸载工作区并丢失以上未保存修改。"}
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Button size="lg" variant="secondary" block onClick={onCancel}>
            返回继续编辑
          </Button>
          <Button size="lg" variant="destructive" block onClick={onConfirm}>
            {kind === "all" ? "放弃草稿并注销全部" : "放弃草稿并退出"}
          </Button>
        </div>
      </div>
    </dialog>
  );
}
