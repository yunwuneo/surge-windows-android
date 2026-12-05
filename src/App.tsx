import { useCallback, useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";
import { OverviewView } from "./components/OverviewView";
import { PoliciesView } from "./components/PoliciesView";
import { ProfilesView } from "./components/ProfilesView";
import { RequestsView } from "./components/RequestsView";
import { RulesView } from "./components/RulesView";
import { Sidebar } from "./components/Sidebar";
import { Banner } from "./components/ui";
import { surgeBridge } from "./lib/bridge";
import type {
  NavTab,
  OutboundMode,
  ProfileSummary,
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

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [status, setStatus] = useState<RuntimeStatus>(INITIAL_STATUS);
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot>(INITIAL_TELEMETRY);
  const [profile, setProfile] = useState<ProfileSummary | null>(null);
  const [profileList, setProfileList] = useState<string[]>(["default.conf"]);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [installingKernel, setInstallingKernel] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [ruleTesterPrefill, setRuleTesterPrefill] = useState<{
    host: string;
    process: string | null;
  } | null>(null);

  const refreshProfileData = useCallback(async () => {
    try {
      const [summary, names] = await Promise.all([
        surgeBridge.getProfileSummary(),
        surgeBridge.listProfiles(),
      ]);
      setProfile(summary);
      setProfileList(names);
    } catch {
      // Ignored in non-Tauri browser preview
    }
  }, []);

  useEffect(() => {
    void (async () => {
      const [st, snap] = await Promise.all([
        surgeBridge.getRuntimeStatus(),
        surgeBridge.getTelemetrySnapshot(),
      ]);
      setStatus(st);
      setTelemetry(snap);
      await refreshProfileData();
    })();
  }, [refreshProfileData]);

  // Poll live telemetry at 800ms & runtime status every 2.4s
  useEffect(() => {
    let tick = 0;
    const timer = setInterval(async () => {
      tick += 1;
      try {
        const snap = await surgeBridge.getTelemetrySnapshot();
        setTelemetry(snap);
        if (tick % 3 === 0) {
          const st = await surgeBridge.getRuntimeStatus();
          setStatus(st);
        }
      } catch {
        // Ignore transient poll errors
      }
    }, 800);
    return () => clearInterval(timer);
  }, []);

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

  const handleToggleEngine = () =>
    runAction("engine", async () => {
      const next = status.engineRunning
        ? await surgeBridge.stopEngine()
        : await surgeBridge.startEngine();
      setStatus(next);
    });

  const handleChangeMode = (mode: OutboundMode) =>
    runAction("mode", async () => {
      const next = await surgeBridge.setOutboundMode(mode);
      setStatus(next);
      await refreshProfileData();
    });

  const handleToggleSystemProxy = () =>
    runAction("sysproxy", async () => {
      const next = await surgeBridge.setSystemProxy(!status.systemProxy.enabled);
      setStatus(next);
    });

  const handleToggleTun = () =>
    runAction("tun", async () => {
      const next = await surgeBridge.setTunMode(!status.tunEnabled);
      setStatus(next);
      await refreshProfileData();
    });

  const handleToggleDemo = () =>
    runAction("demo", async () => {
      const next = await surgeBridge.setDemoMode(!status.demoMode);
      setStatus(next);
    });

  const handleInstallKernel = async () => {
    setInstallingKernel(true);
    setBannerError(null);
    try {
      await surgeBridge.installSingboxKernel();
      const st = await surgeBridge.getRuntimeStatus();
      setStatus(st);
      await refreshProfileData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setInstallingKernel(false);
    }
  };

  const activeError = bannerError ?? status.lastError;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-backdrop text-primary">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        status={status}
        telemetry={telemetry}
        busyAction={busyAction}
        onToggleEngine={handleToggleEngine}
        onChangeMode={handleChangeMode}
        onToggleSystemProxy={handleToggleSystemProxy}
        onToggleTun={handleToggleTun}
        onToggleDemo={handleToggleDemo}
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
                {activeError}
              </Banner>
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-hidden">
          {activeTab === "overview" && (
            <OverviewView
              status={status}
              telemetry={telemetry}
              profile={profile}
              installingKernel={installingKernel}
              onInstallKernel={handleInstallKernel}
              onEnableDemo={handleToggleDemo}
              onOpenRequests={() => setActiveTab("requests")}
            />
          )}

          {activeTab === "requests" && (
            <RequestsView
              requests={telemetry.requests}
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

          {activeTab === "policies" && (
            <PoliciesView
              profile={profile}
              status={status}
              nodeDelaysMs={telemetry.nodeDelaysMs}
              onSelectPolicy={async (groupName, policyName) => {
                await runAction("policy", async () => {
                  const st = await surgeBridge.selectPolicyGroup(groupName, policyName);
                  setStatus(st);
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
              prefillHost={ruleTesterPrefill?.host}
              prefillProcess={ruleTesterPrefill?.process}
              onEvaluate={(input) => surgeBridge.evaluateRuleTrace(input)}
            />
          )}

          {activeTab === "profiles" && (
            <ProfilesView
              profile={profile}
              profileList={profileList}
              onSwitchProfile={async (name) => {
                await runAction("profile", async () => {
                  const summary = await surgeBridge.switchProfile(name);
                  setProfile(summary);
                  setStatus(await surgeBridge.getRuntimeStatus());
                });
              }}
              onSaveProfile={async (name, content) => {
                await runAction("profile", async () => {
                  const summary = await surgeBridge.saveProfile(name, content);
                  setProfile(summary);
                  setProfileList(await surgeBridge.listProfiles());
                  setStatus(await surgeBridge.getRuntimeStatus());
                });
              }}
              onApplyModule={async (moduleText, args) => {
                await runAction("module", async () => {
                  const summary = await surgeBridge.applySgmodule(moduleText, args);
                  setProfile(summary);
                  setStatus(await surgeBridge.getRuntimeStatus());
                });
              }}
            />
          )}
          </div>
        </div>
      </main>
    </div>
  );
}
