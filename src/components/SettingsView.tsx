import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { BookOpen, Copy, Download, FileCode2, FolderOpen, Monitor, Radio, RotateCw, Save, Shield, TriangleAlert } from "lucide-react";
import { surgeBridge } from "../lib/bridge";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { readHostSection, replaceHostSection, updateGeneralKeys, updateMitmKeys } from "../lib/confEditor";
import { DEFAULT_DASHBOARD_LAYOUT, type DashboardLayoutPrefs } from "../lib/dashboardLayout";
import { DISCLAIMER_HEADING, DISCLAIMER_SUMMARY, UNOFFICIAL_BADGE_FULL, UNOFFICIAL_BADGE_SHORT } from "../lib/disclaimer";
import { downloadText } from "../lib/download";
import { draftStore } from "../lib/draftStore";
import { formatExactTime, formatInterval, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { SETTINGS_SECTIONS, type SettingsSection } from "../lib/settingsNavigation";
import type { ThemePreference } from "../lib/theme";
import type { RevisionConflictApiError } from "../lib/webBridge";
import type { GatewayStatus, SessionInfo } from "../types/server";
import type { DesktopPreferences, ExternalResourcesSnapshot, ProfileSummary, RuntimeStatus } from "../types/surge";
import type { ConflictFieldDiff } from "./ConflictModal";
import { DisclaimerPoints } from "./DisclaimerPoints";
import { LinuxGatewaySettings, type LinuxSettingsSection } from "./LinuxGatewaySettings";
import { THEME_OPTIONS } from "./Sidebar";
import {
  DnsSettings, GENERAL_KEYS, MITM_KEYS, MitmProfileSettings, NetworkSettings, ProbeSettings, parseListener,
  type GeneralDraft, type HostMapping, type MitmDraft,
} from "./SettingsProfilePanels";
import { Banner, Button, EmptyState, Field, GroupedList, PageHeader, Row, Section, SegmentedControl, Switch, Tag, TextField, useToast } from "./ui";

interface SettingsViewProps {
  active: boolean;
  section: SettingsSection;
  onChangeSection: (section: SettingsSection) => void;
  linuxSection?: LinuxSettingsSection;
  onChangeLinuxSection?: (section: LinuxSettingsSection) => void;
  dashboardFocus: number;
  layout: DashboardLayoutPrefs;
  onChangeLayout: (layout: DashboardLayoutPrefs) => void;
  preferences: DesktopPreferences | null;
  preferencesBusy: boolean;
  preferencesLoadFailed: boolean;
  onReloadPreferences: () => void;
  onChangePreferences: (preferences: DesktopPreferences) => void;
  status: RuntimeStatus;
  gatewayStatus?: GatewayStatus | null;
  sessionInfo?: SessionInfo | null;
  profile: ProfileSummary | null;
  runtimeBusy: boolean;
  writeDisabled?: boolean;
  onSaveProfile: (
    name: string,
    raw: string,
    expectedRevision?: number,
    conflictHooks?: {
      title?: string;
      onKeepLocalDraft?: (nextRev: number) => void;
      onLoadServerLatest?: () => void;
    }
  ) => Promise<ProfileSummary | undefined>;
  onUpdateManaged: () => Promise<ProfileSummary | string[] | undefined>;
  onImportManaged: (url: string, name: string | null) => Promise<ProfileSummary | string[] | undefined>;
  externalResources: ExternalResourcesSnapshot;
  syncing: boolean;
  onRefreshAll: () => void;
  onOpenDataDir: () => void;
  onEditConfig: () => void;
  onOpenCa: () => void;
  onToggleMitm: () => void;
  onToggleCapture: () => void;
  onToggleTun?: () => void;
  onRestartEngine?: () => void;
  onGatewayUpdated?: (gw: GatewayStatus) => void;
  onConfirmTrial?: (trialId: string) => void;
  onRollbackTrial?: (trialId?: string) => void;
  onConflictError?: (
    err: RevisionConflictApiError,
    context: {
      title: string;
      fieldDiffs?: ConflictFieldDiff[];
      onKeepLocalDraft: (nextRev: number) => void;
      onLoadServerLatest: () => void;
    }
  ) => void;
  onLogout?: () => void;
  onLogoutAll?: () => void;
  onPasswordChanged?: () => void;
  onAfterRestore?: () => Promise<void>;
  onInstallKernel: () => void;
  onDetectKernel: () => void;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  appVersion: string | null;
  updateAvailable: boolean;
  onCheckForUpdates: () => void;
  onOpenWelcome: () => void;
}

type SettingsDraft = {
  name: string;
  rawContent: string;
  baseRevision: number;
  general: Partial<GeneralDraft>;
  mitm: Partial<MitmDraft>;
  hosts?: HostMapping[];
};

const STARTUP_PREFERENCES: Array<[keyof DesktopPreferences, string, string]> = [
  ["launchAtLogin", "开机自动启动", "登录当前 Windows 用户时启动 Surge"],
  ["closeToTray", "关闭窗口时最小化到托盘", "关闭窗口后在后台运行"],
  ["startMinimized", "启动时最小化到托盘", "启动应用时隐藏主窗口"],
  ["autoStartEngine", "启动后自动开启代理引擎", "启动应用时加载当前配置档"],
  ["autoEnableSystemProxy", "自动启动引擎时开启系统代理", "与启动时自动开启代理引擎配合使用"],
];

const DASHBOARD_MODULES: Array<[Exclude<keyof DashboardLayoutPrefs, "density">, string]> = [
  ["showKpi", "KPI 指标卡"], ["showThroughputChart", "实时吞吐量波形图"], ["showPolicyStrip", "当前策略组速览"],
  ["showProcessTable", "本地进程流量"], ["showDiagnostics", "诊断状态"], ["showPolicyBreakdown", "出站策略分布"],
];

const SHORTCUTS = [
  ["Ctrl+K", "打开或关闭命令面板"], ["Ctrl+1…7", "切换主页面"],
  ["Ctrl+F", "聚焦当前页面的搜索框"], ["Ctrl+S", "在配置编辑页或设置中保存 .conf"],
  ["↑ / ↓", "选择命令、请求或分段选项"], ["Enter", "执行所选命令"],
  ["← / →", "切换分段或调整详情栏宽度"], ["Shift+方向键", "大步调整详情栏大小"],
  ["Home / End", "定位首尾请求或将详情栏调到边界"], ["Esc", "关闭对话框、请求详情或清空搜索"],
];

function configUpdates<T extends object>(changes: Partial<T>, keyNames: Record<keyof T, string>) {
  const updates: Record<string, string | null> = {};
  for (const key of Object.keys(changes) as Array<keyof T>) {
    const value = changes[key];
    const name = keyNames[key];
    if (Array.isArray(value)) {
      updates[name] = value.map((item: string) => item.includes(",") ? '"' + item + '"' : item).join(", ");
    } else if (typeof value === "boolean") {
      updates[name] = String(value);
    } else if (typeof value === "string") {
      updates[name] = value.trim() || null;
    }
  }
  return updates;
}

function validationMessage(draft: SettingsDraft): string | null {
  const { general, hosts } = draft;
  const addresses = [general.httpListen, general.socks5Listen];
  if (addresses.some((address) => address?.trim() && !parseListener(address))) return "监听地址需要包含有效的主机与端口（1–65535），IPv6 地址需加方括号。";
  if (general.testTimeoutSecs !== undefined && (!/^\d+$/.test(general.testTimeoutSecs) ||
    Number(general.testTimeoutSecs) < 1 || Number(general.testTimeoutSecs) > 60)) return "测速超时必须是 1–60 秒的整数。";
  for (const address of [general.internetTestUrl, general.proxyTestUrl]) {
    if (!address?.trim()) continue;
    try {
      const url = new URL(address.trim());
      if (!["http:", "https:"].includes(url.protocol) || !url.hostname) throw new Error();
    } catch {
      return "测速 URL 需要使用有效的 HTTP 或 HTTPS 地址。";
    }
  }
  if (hosts?.some(({ pattern, value }) => !pattern.trim() || /[\s=#;]/.test(pattern.trim()) ||
    pattern.trim().startsWith("//") || !value.trim() || /\s(?:[#;]|\/\/)/.test(value.trim()))) return "请填写完整的 Hosts 映射，行内注释可在 .conf 中编辑。";
  return null;
}

export default function SettingsView(props: SettingsViewProps) {
  const { active, section, onChangeSection, dashboardFocus, layout, onChangeLayout, status, profile,
    runtimeBusy, onSaveProfile, onEditConfig, theme, onThemeChange } = props;
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const showToast = useToast();
  const [draft, setDraft] = useState<SettingsDraft | null>(null);
  const [saving, setSaving] = useState(false);
  const inFlight = useRef(false);
  const scroll = useRef<HTMLDivElement>(null);
  const dashboard = useRef<HTMLDivElement>(null);
  const lastFocus = useRef(0);
  const originalHosts = useMemo(() => readHostSection(profile?.rawContent ?? ""), [profile?.rawContent]);
  const changedBase = Boolean(
    draft &&
      (draft.name !== profile?.name ||
        draft.rawContent !== profile?.rawContent ||
        (profile?.profileRevision !== undefined && draft.baseRevision < profile.profileRevision))
  );
  const originalGeneral = profile && { ...profile.parsed.general, testTimeoutSecs: String(profile.parsed.general.testTimeoutSecs) };
  const general = originalGeneral && { ...originalGeneral, ...draft?.general };
  const mitm = profile && { ...profile.parsed.mitm, ...draft?.mitm };
  const hosts = draft?.hosts ?? originalHosts;

  // Register SettingsView .conf draft in global draftStore for 401 reauth preservation & logout draft guard
  useEffect(() => {
    if (draft) {
      draftStore.set({
        key: "settings",
        label: `设置页配置草稿 (${draft.name})`,
        filename: draft.name,
        baseRevision: draft.baseRevision,
      });
    } else {
      draftStore.clear("settings");
    }
  }, [draft]);

  useEffect(() => () => draftStore.clear("settings"), []);

  useLayoutEffect(() => {
    if (!active) return;
    if (section === "general" && lastFocus.current !== dashboardFocus) {
      lastFocus.current = dashboardFocus;
      dashboard.current?.scrollIntoView({ block: "start" });
      dashboard.current?.focus({ preventScroll: true });
    } else if (scroll.current) scroll.current.scrollTop = 0;
  }, [active, dashboardFocus, section]);

  const update = (change: (previous: SettingsDraft) => SettingsDraft) => {
    if (!profile || inFlight.current) return;
    setDraft((current) => {
      const next = change(
        current ?? {
          name: profile.name,
          rawContent: profile.rawContent,
          baseRevision: profile.profileRevision,
          general: {},
          mitm: {},
        }
      );
      return Object.keys(next.general).length || Object.keys(next.mitm).length || next.hosts !== undefined ? next : null;
    });
  };
  const editGeneral = <K extends keyof GeneralDraft>(key: K, value: GeneralDraft[K]) => update((current) => {
    const general = { ...current.general, [key]: value };
    if (JSON.stringify(value) === JSON.stringify(originalGeneral?.[key])) delete general[key];
    return { ...current, general };
  });
  const editMitm = <K extends keyof MitmDraft>(key: K, value: MitmDraft[K]) => update((current) => {
    const mitm = { ...current.mitm, [key]: value };
    if (JSON.stringify(value) === JSON.stringify(profile?.parsed.mitm[key])) delete mitm[key];
    return { ...current, mitm };
  });
  const editHosts = (entries: HostMapping[]) => update((current) => ({
    ...current, hosts: JSON.stringify(entries) === JSON.stringify(originalHosts) ? undefined : entries,
  }));

  const save = async () => {
    if (!draft || !profile || runtimeBusy || inFlight.current) return;
    const error = validationMessage(draft);
    if (error) {
      showToast({ tone: "warning", message: error });
      return;
    }
    const baseText = draft.rawContent;
    let raw = updateGeneralKeys(baseText, configUpdates(draft.general, GENERAL_KEYS));
    raw = updateMitmKeys(raw, configUpdates(draft.mitm, MITM_KEYS));
    if (draft.hosts) raw = replaceHostSection(raw, draft.hosts.map(({ pattern, value }) => ({ pattern: pattern.trim(), value: value.trim() })));
    if (raw === profile.rawContent && !changedBase) {
      setDraft(null);
      return;
    }
    inFlight.current = true;
    setSaving(true);
    try {
      const saved = await onSaveProfile(draft.name, raw, draft.baseRevision, {
        title: `设置页配置草稿 (${draft.name}) 与服务器最新配置存在版本冲突`,
        onKeepLocalDraft: (nextRev) => {
          setDraft((cur) => (cur ? { ...cur, baseRevision: nextRev } : cur));
          showToast({ tone: "info", message: `已保留设置草稿并同步基准版本 #${nextRev}，复核后可再次保存` });
        },
        onLoadServerLatest: () => {
          setDraft(null);
          showToast({ tone: "info", message: "已放弃本地设置草稿并加载服务器最新配置" });
        },
      });
      if (saved) setDraft(null);
    } finally {
      inFlight.current = false;
      setSaving(false);
    }
  };
  const configWaiting = <EmptyState title="正在读取当前配置档…" />;

  if (isLinux) {
    return (
      <LinuxGatewaySettings
        active={active}
        section={props.linuxSection ?? "gateway"}
        onChangeSection={props.onChangeLinuxSection ?? (() => {})}
        dashboardFocus={dashboardFocus}
        status={status}
        gatewayStatus={props.gatewayStatus ?? null}
        sessionInfo={props.sessionInfo ?? null}
        profile={profile}
        runtimeBusy={runtimeBusy}
        writeDisabled={props.writeDisabled ?? false}
        layout={layout}
        onChangeLayout={onChangeLayout}
        theme={theme}
        onThemeChange={onThemeChange}
        appVersion={props.appVersion}
        general={general ?? undefined}
        mitm={mitm ?? undefined}
        hosts={hosts}
        profileDraftDirty={Boolean(draft)}
        profileSaving={saving}
        profileChangedBase={changedBase}
        profileDraftBaseRev={draft?.baseRevision}
        onEditGeneral={editGeneral}
        onEditMitm={editMitm}
        onEditHosts={editHosts}
        onSaveProfileDraft={save}
        onDiscardProfileDraft={() => setDraft(null)}
        onEditConfig={onEditConfig}
        onOpenCa={props.onOpenCa}
        onToggleMitm={props.onToggleMitm}
        onToggleCapture={props.onToggleCapture}
        onToggleTun={props.onToggleTun ?? (() => {})}
        onRestartEngine={props.onRestartEngine ?? (() => {})}
        onGatewayUpdated={props.onGatewayUpdated ?? (() => {})}
        onConfirmTrial={props.onConfirmTrial ?? (() => {})}
        onRollbackTrial={props.onRollbackTrial ?? (() => {})}
        onConflictError={props.onConflictError ?? (() => {})}
        onOpenWelcome={props.onOpenWelcome}
        onLogout={props.onLogout ?? (() => {})}
        onLogoutAll={props.onLogoutAll ?? (() => {})}
        onPasswordChanged={props.onPasswordChanged}
        onAfterRestore={props.onAfterRestore ?? (async () => {})}
      />
    );
  }

  return (
    <div className="flex h-full min-w-0 flex-col">
      <PageHeader title="设置" subtitle="管理桌面行为与当前配置档" />
      <div className="shrink-0 overflow-x-auto px-4 pb-3 sm:px-7">
        <SegmentedControl fill scrollable aria-label="设置分类" options={[...SETTINGS_SECTIONS]} value={section} onChange={onChangeSection} />
      </div>
      {draft && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-y border-separator bg-surface-subtle px-4 py-2 sm:px-7">
          <Tag tone="orange">未保存</Tag>
          <span className="min-w-0 flex-1 text-xs text-secondary" role="status">
            {changedBase
              ? `${draft.name} 已在其他视图更新，为避免覆盖最新配置已暂停保存，请先放弃当前草稿再重新编辑。`
              : draft.name}
          </span>
          <Button disabled={saving} variant="plain" onClick={() => setDraft(null)}>放弃</Button>
          <Button data-settings-save variant="primary" disabled={saving || runtimeBusy || changedBase} onClick={() => void save()} icon={<Save className="size-3.5" />}>
            {saving ? "保存中…" : "保存并热重载"}
          </Button>
        </div>
      )}
      <div ref={scroll} className="min-h-0 flex-1 space-y-4 overflow-auto px-4 py-2 pb-6 sm:px-7">
        {section === "general" && (
          <>
            <Section title="Windows 桌面行为">
              <GroupedList>
                {STARTUP_PREFERENCES.map(([key, label, description]) => <PreferenceRow key={key} {...props} name={key} label={label} description={description} />)}
              </GroupedList>
            </Section>
            <Section title="外观">
              <GroupedList>
                <Row icon={<Monitor className="size-4 text-secondary" />} label="应用主题" sub="自动同步 Win32 标题栏" trailing={
                  <SegmentedControl aria-label="应用主题" options={[...THEME_OPTIONS]} value={theme} onChange={onThemeChange} />
                } />
              </GroupedList>
            </Section>
            <div ref={dashboard} tabIndex={-1} className="scroll-mt-2 rounded-md">
              <Section title="首页模块" action={<Button onClick={() => onChangeLayout(DEFAULT_DASHBOARD_LAYOUT)}>恢复默认</Button>}>
                <GroupedList>
                  <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
                    {DASHBOARD_MODULES.map(([name, label]) => (
                      <Row key={name} label={label} trailing={<Switch label={label} checked={layout[name]}
                        onChange={() => onChangeLayout({ ...layout, [name]: !layout[name] })} />} />
                    ))}
                  </div>
                  <Row label="布局密度" trailing={<SegmentedControl aria-label="布局密度" value={layout.density}
                    options={[{ value: "comfortable", label: "标准" }, { value: "compact", label: "紧凑" }]}
                    onChange={(density) => onChangeLayout({ ...layout, density })} />} />
                </GroupedList>
              </Section>
            </div>
            <Section
              title="隐私与诊断遥测"
              footer="仅在部署环境已启用遥测并配置上报地址时才会发送脱敏运行与错误日志；环境未配置时开启不会报错，也不会外发任何数据。不会采集代理节点凭据、流量内容或隐私配置。"
            >
              <GroupedList>
                <PreferenceRow
                  {...props}
                  name="telemetryEnabled"
                  label="上报脱敏诊断日志"
                  description="默认关闭 · 仅在环境启用上报配置时生效"
                />
              </GroupedList>
            </Section>
          </>
        )}
        {section === "network" && (
          <>
            {general ? <fieldset className="min-w-0 space-y-4" disabled={runtimeBusy || saving}>
              <NetworkSettings values={general} edit={editGeneral} status={status} compiledJson={profile?.compiledSingboxJson} />
            </fieldset> : configWaiting}
            <AdminSettings status={status} busy={runtimeBusy} />
          </>
        )}
        {section === "dns" && (general ? <fieldset className="min-w-0 space-y-4" disabled={runtimeBusy || saving}>
          <DnsSettings values={general} edit={editGeneral} hosts={hosts} onHosts={editHosts} onEditConfig={onEditConfig} />
        </fieldset> : configWaiting)}
        {section === "sync" && (
          <>
            {general ? <fieldset className="min-w-0" disabled={runtimeBusy || saving}>
              <ProbeSettings values={general} edit={editGeneral} />
            </fieldset> : configWaiting}
            <SyncSettings {...props} dirty={Boolean(draft)} />
          </>
        )}
        {section === "capture" && (
          <>
            <CaptureSettings {...props} />
            {mitm ? <fieldset className="min-w-0" disabled={runtimeBusy || saving}>
              <MitmProfileSettings values={mitm} edit={editMitm} />
            </fieldset> : configWaiting}
          </>
        )}
        {section === "about" && <AboutSettings {...props} />}
      </div>
    </div>
  );
}

function PreferenceRow({ preferences, preferencesBusy, preferencesLoadFailed, onReloadPreferences, onChangePreferences, name, label, description }: Pick<SettingsViewProps,
  "preferences" | "preferencesBusy" | "preferencesLoadFailed" | "onReloadPreferences" | "onChangePreferences"> & {
    name: keyof DesktopPreferences; label: string; description: string;
  }) {
  return <Row label={label} sub={description} trailing={preferences ? (
    <Switch label={label} checked={preferences[name] ?? false} disabled={preferencesBusy}
      onChange={() => onChangePreferences({ ...preferences, [name]: !preferences[name] })} />
  ) : preferencesLoadFailed ? <Button onClick={onReloadPreferences}>重试</Button> : <span className="text-caption">读取中…</span>} />;
}

function AdminSettings({ status, busy }: { status: RuntimeStatus; busy: boolean }) {
  const showToast = useToast();
  const [confirm, setConfirm] = useState(false);
  const [relaunching, setRelaunching] = useState(false);
  const request = useRef(false);
  const relaunch = async () => {
    if (request.current) return;
    request.current = true;
    setRelaunching(true);
    try {
      await surgeBridge.relaunchAsAdmin();
      setConfirm(false);
      showToast({ tone: "success", message: "已发起管理员重启" });
    } catch (error) {
      showToast({ tone: "error", message: sanitizeRemoteText(String(error)) });
    } finally {
      request.current = false;
      setRelaunching(false);
    }
  };
  return (
    <Section title="WinTun 权限">
      <GroupedList>
        <Row icon={<Shield className="size-4 text-teal-fg" />} label="当前进程权限" sub={status.isElevated ? "管理员" : "标准用户"}
          trailing={!status.isElevated && !confirm && <Button disabled={busy} onClick={() => setConfirm(true)}>以管理员身份重启</Button>} />
        {!status.isElevated && confirm && <div className="p-2">
          <Banner tone="orange">
            <p className="mb-2">Windows 将弹出 UAC 确认，重启期间代理连接会暂时中断。</p>
            <div className="flex gap-2">
              <Button disabled={relaunching} onClick={() => setConfirm(false)}>取消</Button>
              <Button variant="primary" disabled={busy || relaunching} onClick={() => void relaunch()}>{relaunching ? "正在重启…" : "确认重启"}</Button>
            </div>
          </Banner>
        </div>}
      </GroupedList>
    </Section>
  );
}

function SyncSettings(props: SettingsViewProps & { dirty: boolean }) {
  const { profile, dirty, runtimeBusy, onUpdateManaged, onImportManaged, onRefreshAll, syncing, externalResources, onOpenDataDir } = props;
  const [importOpen, setImportOpen] = useState(false);
  const [importUrl, setImportUrl] = useState("");
  const [importName, setImportName] = useState("");
  const showToast = useToast();
  const managed = profile?.parsed.managed;
  const blocked = !profile || runtimeBusy || dirty;
  const summary = externalResources.summary;
  const healthy = externalResources.items.filter(({ status }) => ["cached", "updated", "not-modified"].includes(status)).length;
  const importManaged = async () => {
    if (blocked) return;
    const input = importUrl.trim();
    try {
      const parsed = new URL(input);
      if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) throw new Error();
    } catch {
      showToast({ tone: "warning", message: "请输入有效的 HTTPS 配置链接" });
      return;
    }
    if (await onImportManaged(input, importName.trim() || null)) {
      setImportOpen(false);
      setImportUrl("");
      setImportName("");
    }
  };
  const backup = () => {
    if (!profile) return;
    try {
      const filename = profile.name.replace(/[<>:"/\\|?*]/g, "_").replace(/\.conf$/i, "") + ".backup.conf";
      downloadText(filename, profile.rawContent, "text/plain;charset=utf-8");
      showToast({ tone: "success", message: "已导出当前配置备份" });
    } catch {
      showToast({ tone: "error", message: "无法导出配置备份" });
    }
  };
  return (
    <>
      <Section title="配置文件同步与托管" footer={dirty ? "请先保存或放弃草稿，再替换配置文件。"
        : importOpen ? "远程配置中的 #!MANAGED-CONFIG 头决定后续的更新地址和周期。" : undefined}>
        <GroupedList>
          <Row label={profile?.name ?? "当前配置档"} sub={managed ? sanitizeRemoteUrl(managed.url) + " · " + formatInterval(managed.intervalSecs) : "本地配置，无托管头"}
            trailing={managed ? <Tag tone="accent">托管配置</Tag> : <Tag>本地</Tag>} />
          <div className="flex flex-wrap gap-2 px-3.5 py-2">
            {managed && <Button disabled={blocked} icon={<RotateCw className="size-3" />} onClick={onUpdateManaged}>立即更新托管配置</Button>}
            <Button disabled={blocked} aria-expanded={importOpen} onClick={() => setImportOpen(!importOpen)}>从 URL 导入托管配置</Button>
          </div>
          {importOpen && (
            <form className="flex flex-wrap items-end gap-2 px-3.5 py-2" onSubmit={(event) => { event.preventDefault(); void importManaged(); }}>
              <div className="min-w-44 flex-1"><Field label="HTTPS 配置 URL">
                <TextField type="url" required value={importUrl} onChange={(event) => setImportUrl(event.target.value)} />
              </Field></div>
              <Field label="文件名（可选）"><TextField value={importName} onChange={(event) => setImportName(event.target.value)} /></Field>
              <Button size="md" variant="primary" disabled={blocked} type="submit">导入配置</Button>
            </form>
          )}
        </GroupedList>
      </Section>
      <Section title="外部资源同步" action={<Button disabled={syncing || runtimeBusy} icon={<RotateCw className="size-3" />} onClick={onRefreshAll}>
        {syncing ? "同步中…" : "强制刷新全部外部资源"}
      </Button>}>
        <GroupedList>
          <div className="flex flex-wrap gap-2 px-3.5 py-2">
            <Tag>总计 {summary.total}</Tag><Tag tone="green">正常 {healthy}</Tag>
            <Tag tone="orange">回退 {summary.fallbackCount}</Tag><Tag tone="red">错误 {summary.errorCount}</Tag>
            <span className="self-center text-caption text-secondary">
              {summary.lastSyncAt ? "上次同步 " + formatExactTime(summary.lastSyncAt) : "尚未同步"}
            </span>
          </div>
          <PreferenceRow {...props} name="autoSyncOnStartup" label="启动时自动同步外部资源" description="同步订阅、规则集与远程脚本" />
        </GroupedList>
      </Section>
      <Section title="备份与网盘同步">
        <GroupedList>
          <Row label="配置数据目录" sub="可以将 profiles/ 配合 OneDrive、iCloud 或 Dropbox 同步" trailing={
            <Button onClick={onOpenDataDir} icon={<FolderOpen className="size-3.5" />}>打开配置数据目录</Button>
          } />
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2">
            <div className="min-w-0 flex-1 text-xs text-secondary">
              备份保留界面提供的凭据占位符，仍可能包含订阅链接或密码。分享前请检查并脱敏。
            </div>
            <Button disabled={!profile} onClick={backup} icon={<Download className="size-3.5" />}>导出当前 .conf 备份</Button>
          </div>
        </GroupedList>
      </Section>
    </>
  );
}

function CaptureSettings({ status, runtimeBusy, onOpenCa, onToggleMitm, onToggleCapture }: SettingsViewProps) {
  const trust = status.mitm.ca.trustStatus;
  const caLabel = { trusted: "已信任", untrusted: "未信任", missing: "未生成", expired: "已过期", "manual-required": "需手动信任" }[trust];
  return (
    <Section title="解密与 Body 缓存">
      <GroupedList>
        <Row label="HTTPS 解密（MITM）" trailing={<Switch label="HTTPS 解密" checked={status.mitm.enabled} disabled={runtimeBusy} onChange={onToggleMitm} />} />
        <Row label="CA 根证书" trailing={<>
          <Tag tone={trust === "trusted" ? "green" : "orange"}>{caLabel}</Tag><Button onClick={onOpenCa}>解密与脚本</Button>
        </>} />
        <Row label="HTTP 请求与响应 Body" sub="单侧最多 64 KiB · 全局 16 MiB 环形内存缓存" trailing={
          <Switch label="捕获 HTTP Body" checked={status.httpCaptureEnabled ?? false} disabled={runtimeBusy} onChange={onToggleCapture} />
        } />
      </GroupedList>
    </Section>
  );
}

function AboutSettings(props: SettingsViewProps) {
  const { status, runtimeBusy, onInstallKernel, onDetectKernel, appVersion, updateAvailable, onCheckForUpdates, onOpenWelcome } = props;
  const showToast = useToast();
  const run = async (action: () => Promise<void>, success?: string) => {
    try {
      await action();
      if (success) showToast({ tone: "success", message: success });
    } catch (error) {
      showToast({ tone: "error", message: sanitizeRemoteText(String(error)) });
    }
  };
  return (
    <>
      <Section title="重要声明与免责">
        <div className="overflow-hidden rounded-xl border border-orange/30 bg-surface shadow-card forced-colors:border-[Mark]">
          <div className="flex items-start gap-2.5 border-b border-orange/30 bg-orange/10 px-3.5 py-2.5">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-orange-fg" aria-hidden="true" />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <h3 className="text-body font-semibold text-orange-fg">{DISCLAIMER_HEADING}</h3>
                <Tag tone="orange">{UNOFFICIAL_BADGE_FULL}</Tag>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-primary select-text">{DISCLAIMER_SUMMARY}</p>
            </div>
          </div>
          <DisclaimerPoints compact />
          <div className="flex flex-wrap items-center gap-2 border-t border-separator bg-surface-subtle px-3.5 py-2">
            <span className="text-caption text-secondary">首次启动时已展示完整声明</span>
            <Button icon={<BookOpen className="size-3" aria-hidden="true" />} onClick={onOpenWelcome} className="ml-auto">
              重新查看欢迎页与免责声明
            </Button>
          </div>
        </div>
      </Section>
      <Section title="版本与项目信息">
        <GroupedList>
          <Row
            icon={<span className="grid size-7 shrink-0 place-items-center rounded-lg bg-selected-soft text-accent-fg"><Radio className="size-4" aria-hidden="true" /></span>}
            label="Surge for Windows"
            sub={`${appVersion ? `v${appVersion}` : "版本未知"} · 独立第三方开源项目（非正版 Surge）`}
            trailing={<>
              <Tag tone="orange">{UNOFFICIAL_BADGE_SHORT}</Tag>
              <Tag mono>beta</Tag>
              {updateAvailable && <Tag tone="accent">发现新版本</Tag>}
            </>}
          />
          <Row label="项目性质与许可" sub="社区独立开源 · 仅兼容 Surge 配置语法，与 NSSurge 官方无关" trailing={<Tag mono>MIT License</Tag>} />
          <PreferenceRow {...props} name="autoCheckUpdates" label="后台静默检查更新" description="启动后检查 beta 渠道的新版本" />
          <div className="flex flex-wrap gap-2 px-3.5 py-2">
            <Button onClick={onCheckForUpdates}>立即检查更新</Button>
            <Button onClick={() => void run(surgeBridge.openUpdatePortal)}>打开下载门户</Button>
          </div>
        </GroupedList>
      </Section>
      <Section title="代理内核">
        <GroupedList>
          <Row icon={<FileCode2 className="size-4 text-secondary" />} label="sing-box" sub={status.kernel.version ?? "未检测到版本"} trailing={
            <>
              <Tag tone={status.kernel.installed ? "green" : "orange"}>{status.kernel.installed ? "已安装" : "未安装"}</Tag>
              {!status.kernel.installed && <Button disabled={runtimeBusy} onClick={onInstallKernel}>安装</Button>}
              <Button disabled={runtimeBusy} onClick={onDetectKernel}>重新检测</Button>
            </>
          } />
          {status.kernel.binaryPath && <p className="px-3.5 py-2 font-mono text-xs wrap-anywhere text-secondary select-text">{status.kernel.binaryPath}</p>}
          <Row label="geoip-cn.srs" trailing={<Tag tone={status.kernel.geoipSrsInstalled ? "green" : "orange"}>{status.kernel.geoipSrsInstalled ? "已安装" : "缺失"}</Tag>} />
          <Row label="Clash API 控制面" sub={status.controllerAddr || "未配置"} trailing={status.controllerAddr && <>
            {status.platform !== "browser-preview" && <Tag tone="green">随机密钥鉴权已启用</Tag>}
            <Button title="复制控制面地址" icon={<Copy className="size-3" />}
              onClick={() => void run(() => navigator.clipboard.writeText(status.controllerAddr), "已复制控制面地址")}>复制</Button>
          </>} />
        </GroupedList>
      </Section>
      <Section title="开源组件与致谢" footer="以上项目及商标均归各自权利人所有；本项目遵循 MIT 许可证发布">
        <GroupedList>
          <Row label="sing-box" sub="代理数据面内核" trailing={<Tag mono>GPL-3.0-or-later</Tag>} />
          <Row label="Tauri v2 / React" sub="桌面应用框架与用户界面库" trailing={<><Tag mono>Apache-2.0 OR MIT</Tag><Tag mono>MIT</Tag></>} />
          <Row label="QuickJS (rquickjs)" sub="通过 rquickjs 执行 JavaScript 脚本" trailing={<Tag mono>MIT</Tag>} />
          <Row label="WinTun" sub="由 sing-box 调用的 Windows TUN 驱动，预编译 DLL 使用独立许可" trailing={<Tag mono>GPL-2.0 源码</Tag>} />
        </GroupedList>
      </Section>
      <Section title="键盘快捷键">
        <GroupedList>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 px-3.5 py-3 sm:grid-cols-2">
            {SHORTCUTS.map(([keys, description]) => (
              <div key={keys} className="flex min-w-0 items-center gap-2.5 text-xs">
                <dt><kbd className="inline-flex min-w-20 justify-center rounded-md border border-outline-strong bg-surface-subtle px-1.5 py-0.5 font-mono text-caption text-primary shadow-card">{keys}</kbd></dt>
                <dd className="text-secondary">{description}</dd>
              </div>
            ))}
          </dl>
        </GroupedList>
      </Section>
    </>
  );
}
