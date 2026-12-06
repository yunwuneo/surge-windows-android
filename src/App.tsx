import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AlertCircle, Shield } from "lucide-react";
import { resourceIssueTone, type ExternalResourceActions } from "./components/ExternalResourceUi";
import { MitmView, type MitmSubTab } from "./components/MitmView";
import { OverviewView } from "./components/OverviewView";
import { PoliciesView } from "./components/PoliciesView";
import { ProfilesView, type ProfilesSubTab } from "./components/ProfilesView";
import { RequestsView } from "./components/RequestsView";
import { RulesView } from "./components/RulesView";
import { Sidebar } from "./components/Sidebar";
import { Banner, Button, SyncStatusToast } from "./components/ui";
import { EMPTY_EXTERNAL_RESOURCES, EMPTY_MITM_STATUS, surgeBridge } from "./lib/bridge";
import { buildRefreshFeedback, sanitizeInspectionText, sanitizeRemoteText, type RefreshFeedback } from "./lib/format";
import type {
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

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [status, setStatus] = useState<RuntimeStatus>(INITIAL_STATUS);
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot>(INITIAL_TELEMETRY);
  const [profile, setProfile] = useState<ProfileSummary | null>(null);
  const currentProfile = useRef<ProfileSummary | null>(null);
  const [profileList, setProfileList] = useState<string[]>(["default.conf"]);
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
  const [toastFeedback, setToastFeedback] = useState<(RefreshFeedback & { scriptName?: string }) | null>(null);
  const [toastFading, setToastFading] = useState(false);
  const [nowMs, setNowMs] = useState(Date.now);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const mitmToggleInFlight = useRef(false);
  const [installingKernel, setInstallingKernel] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [ruleTesterPrefill, setRuleTesterPrefill] = useState<{
    host: string;
    process: string | null;
  } | null>(null);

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

  const refreshRuntimeData = useCallback(async () => {
    try {
      const version = mitmStatusVersion.current;
      const next = await surgeBridge.getRuntimeStatus();
      updateStatus(next, version);
      if (next.profileRevision !== (currentProfile.current?.profileRevision ?? 0)) void refreshProfileData();
      if (next.externalResourcesRevision !== currentResources.current?.revision) void refreshResourcesData();
    } catch {
      // Ignore transient poll errors.
    }
  }, [refreshProfileData, refreshResourcesData, updateStatus]);

  useLayoutEffect(() => {
    viewingExternalResources.current = activeTab === "profiles" && profilesSubTab === "external";
  }, [activeTab, profilesSubTab]);

  const showRefreshFeedback = useCallback((feedback: RefreshFeedback, manual: boolean) => {
    if (manual) {
      setManualFeedback(feedback);
      if (viewingExternalResources.current) return;
    }
    setToastFading(false);
    setToastFeedback(feedback);
  }, []);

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
        setToastFading(false);
        setToastFeedback({ tone: "gray", message: message.length > 240 ? message.slice(0, 240) + "…" : message, scriptName: event.scriptName });
      }
    };
    void surgeBridge.subscribeRuntimeEvents(onRuntimeEvent).then((unsubscribe) => {
      if (disposed) unsubscribe();
      else unlisten = unsubscribe;
    }).catch(() => {
      // Revision polling still reconciles changes if event subscription fails.
    });
    void refreshRuntimeData();
    void refreshResourcesData();
    void surgeBridge.getTelemetrySnapshot().then(setTelemetry).catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [acceptRefreshResult, refreshProfileData, refreshResourcesData, refreshRuntimeData, updateResources]);

  // Poll live telemetry at 800ms & runtime status every 2.4s
  useEffect(() => {
    let tick = 0;
    const timer = setInterval(() => {
      tick += 1;
      void surgeBridge.getTelemetrySnapshot().then(setTelemetry).catch(() => {});
      if (tick % 3 === 0) void refreshRuntimeData();
    }, 800);
    return () => clearInterval(timer);
  }, [refreshRuntimeData]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!toastFeedback) return;
    const delay = toastFeedback.tone === "red" ? 10_000 : 5000;
    const fade = setTimeout(() => setToastFading(true), delay - 200);
    const dismiss = setTimeout(() => setToastFeedback(null), delay);
    return () => {
      clearTimeout(fade);
      clearTimeout(dismiss);
    };
  }, [toastFeedback]);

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

  const openExternalResources = () => {
    setProfilesSubTab("external");
    setActiveTab("profiles");
  };

  const openMitm = (subTab: MitmSubTab) => {
    setMitmSubTab(subTab);
    setActiveTab("mitm");
  };

  const openScriptLogs = (script: string, logId: string | null = null) => {
    setScriptLogFilter(script);
    setFocusedLogId(logId);
    openMitm("logs");
  };

  const openRequest = (id: string) => {
    setFocusedRequestId(id);
    setActiveTab("requests");
  };

  const openProfileEditor = () => {
    setProfilesSubTab("conf");
    setActiveTab("profiles");
  };

  const runAction = async (key: string, fn: () => Promise<void>) => {
    setBusyAction(key);
    setBannerError(null);
    try {
      await fn();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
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
    } finally {
      caActionInFlight.current = false;
      setCaBusy(false);
    }
  };

  const handleToggleMitm = async () => {
    if (caActionInFlight.current || mitmToggleInFlight.current || busyAction !== null) return;
    mitmToggleInFlight.current = true;
    try {
      await runAction("mitm", async () => updateStatus(await surgeBridge.setMitmEnabled(!status.mitm.enabled)));
    } finally {
      mitmToggleInFlight.current = false;
    }
  };

  const handleToggleEngine = () =>
    runAction("engine", async () => {
      const next = status.engineRunning
        ? await surgeBridge.stopEngine()
        : await surgeBridge.startEngine();
      updateStatus(next);
    });

  const handleChangeMode = (mode: OutboundMode) =>
    runAction("mode", async () => {
      const next = await surgeBridge.setOutboundMode(mode);
      updateStatus(next);
      await refreshProfileData();
    });

  const handleToggleSystemProxy = () =>
    runAction("sysproxy", async () => {
      const next = await surgeBridge.setSystemProxy(!status.systemProxy.enabled);
      updateStatus(next);
    });

  const handleToggleTun = () =>
    runAction("tun", async () => {
      const next = await surgeBridge.setTunMode(!status.tunEnabled);
      updateStatus(next);
      await refreshProfileData();
    });

  const handleToggleDemo = () =>
    runAction("demo", async () => {
      const next = await surgeBridge.setDemoMode(!status.demoMode);
      updateStatus(next);
    });

  const handleInstallKernel = async () => {
    setInstallingKernel(true);
    setBannerError(null);
    try {
      await surgeBridge.installSingboxKernel();
      const st = await surgeBridge.getRuntimeStatus();
      updateStatus(st);
      await refreshProfileData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setInstallingKernel(false);
    }
  };

  const activeError = bannerError ?? status.lastError;
  const mitmHostnameCount = profile?.parsed.mitm.hostnames.filter((hostname) => !hostname.startsWith("-")).length ?? 0;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-backdrop text-primary">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        status={status}
        telemetry={telemetry}
        resourceIssue={resourceIssueTone(externalResources.summary)}
        busyAction={busyAction}
        mitmBusy={caBusy || busyAction !== null}
        mitmHostCount={mitmHostnameCount}
        scriptErrorCount={scriptLogs.errorCount}
        onToggleEngine={handleToggleEngine}
        onChangeMode={handleChangeMode}
        onToggleSystemProxy={handleToggleSystemProxy}
        onToggleTun={handleToggleTun}
        onToggleDemo={handleToggleDemo}
        onToggleMitm={handleToggleMitm}
      />

      {/*
        Inset main panel on the backdrop (SGMMainBackgroundVisualEffectView): 8px margin on top,
        right and bottom, 12px radius. The fill is MainViewBackgroundColor as an rgba over the
        backdrop, so the panel can later sit on a real Mica / vibrancy window.
      */}
      <main className="flex min-w-0 flex-1 flex-col py-2 pr-2">
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-panel border border-edge bg-window shadow-panel">
          {activeError && (
            <div className="shrink-0 px-6 pt-4 pb-2">
              <Banner
                icon={<AlertCircle className="size-3.5" />}
                onDismiss={() => setBannerError(null)}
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
                installingKernel={installingKernel}
                onInstallKernel={handleInstallKernel}
                onEnableDemo={handleToggleDemo}
                onOpenRequests={() => setActiveTab("requests")}
                onOpenMitm={() => openMitm("ca")}
              />
            )}

            {activeTab === "requests" && (
              <RequestsView
                requests={telemetry.requests}
                mitmEnabled={status.mitm.enabled}
                focusedRequestId={focusedRequestId}
                onFocusHandled={() => setFocusedRequestId(null)}
                onOpenScriptLogs={openScriptLogs}
                onClear={async () => {
                  await surgeBridge.clearRecentRequests();
                  setTelemetry(await surgeBridge.getTelemetrySnapshot());
                }}
                onTerminate={async (connId) => {
                  await surgeBridge.closeActiveConnection(connId);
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
              <PoliciesView
                profile={profile}
                status={status}
                externalResources={externalResources}
                resourceActions={resourceActions}
                nodeDelaysMs={telemetry.nodeDelaysMs}
                onSelectPolicy={async (groupName, policyName) => {
                  await runAction("policy", async () => {
                    const st = await surgeBridge.selectPolicyGroup(groupName, policyName);
                    updateStatus(st);
                    await refreshProfileData();
                  });
                }}
                onTestGroup={async (groupName) => {
                  await surgeBridge.testGroupLatencies(groupName);
                  setTelemetry(await surgeBridge.getTelemetrySnapshot());
                }}
              />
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

            <div className="h-full" hidden={activeTab !== "profiles"}>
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
                onSwitchProfile={async (name) => {
                  await runAction("profile", async () => {
                    const summary = await surgeBridge.switchProfile(name);
                    if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
                    updateProfile(summary);
                    setManualFeedback(null);
                    await refreshRuntimeData();
                  });
                }}
                onSaveProfile={async (name, content) => {
                  await runAction("profile", async () => {
                    const summary = await surgeBridge.saveProfile(name, content);
                    if (manualRefreshInFlight.current) manualRefreshInFlight.current.cancelled = true;
                    updateProfile(summary);
                    setManualFeedback(null);
                    setProfileList(await surgeBridge.listProfiles());
                    await refreshRuntimeData();
                  });
                }}
                onApplyModule={async (moduleText, args) => {
                  await runAction("module", async () => {
                    const summary = await surgeBridge.applySgmodule(moduleText, args);
                    updateProfile(summary);
                    await refreshRuntimeData();
                  });
                }}
              />
            </div>
          </div>
        </div>
      </main>
      {toastFeedback && (
        <div className="pointer-events-none fixed right-5 bottom-5 z-20">
          <SyncStatusToast
            feedback={toastFeedback}
            fading={toastFading}
            onView={toastFeedback.scriptName === undefined && activeTab === "profiles" && profilesSubTab === "external" ? undefined : () => {
              if (toastFeedback.scriptName !== undefined) openScriptLogs(toastFeedback.scriptName);
              else openExternalResources();
              setToastFeedback(null);
            }}
            onDismiss={() => setToastFeedback(null)}
          />
        </div>
      )}
    </div>
  );
}
