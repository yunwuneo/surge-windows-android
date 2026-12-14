import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  Monitor,
  Network,
  Radio,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  TriangleAlert,
  Upload,
  XCircle,
} from "lucide-react";
import { surgeBridge } from "../lib/bridge";
import {
  LINUX_SETTINGS_SECTIONS,
  useCapabilities,
  type LinuxSettingsSection,
} from "../lib/capabilities";
import { DEFAULT_DASHBOARD_LAYOUT, type DashboardLayoutPrefs } from "../lib/dashboardLayout";
import { DISCLAIMER_HEADING, DISCLAIMER_SUMMARY, UNOFFICIAL_BADGE_FULL, UNOFFICIAL_BADGE_SHORT } from "../lib/disclaimer";
import { downloadText } from "../lib/download";
import { draftStore } from "../lib/draftStore";
import { formatExactTime, sanitizeRemoteText } from "../lib/format";
import type { ThemePreference } from "../lib/theme";
import { isRevisionConflictError, isUnauthorizedError, webBridge, type RevisionConflictApiError } from "../lib/webBridge";
import type {
  ExplicitProxyConfig,
  FailurePolicy,
  GatewayConfig,
  GatewayOverviewResponse,
  GatewayStatus,
  PreflightReport,
  ServerPreferences,
  SessionInfo,
  SystemDiagnostics,
  SystemInfo,
  SystemRestoreResult,
  TlsCertInfo,
} from "../types/server";
import type { ProfileSummary, RuntimeStatus } from "../types/surge";
import type { ConflictFieldDiff } from "./ConflictModal";
import { DisclaimerPoints } from "./DisclaimerPoints";
import { LayeredHealthCard } from "./GatewayPanel";
import {
  Chips,
  DnsSettings,
  MitmProfileSettings,
  ProbeSettings,
  type GeneralDraft,
  type HostMapping,
  type MitmDraft,
} from "./SettingsProfilePanels";
import { THEME_OPTIONS } from "./Sidebar";
import {
  Banner,
  Button,
  Card,
  cn,
  Field,
  GroupedList,
  PageHeader,
  Row,
  Section,
  SegmentedControl,
  Select,
  Switch,
  Tag,
  TextArea,
  TextField,
  useToast,
} from "./ui";

export type { LinuxSettingsSection };

export interface LinuxSettingsViewProps {
  active: boolean;
  section: LinuxSettingsSection;
  onChangeSection: (section: LinuxSettingsSection) => void;
  dashboardFocus?: number;
  status: RuntimeStatus;
  gatewayStatus: GatewayStatus | null;
  sessionInfo: SessionInfo | null;
  profile: ProfileSummary | null;
  runtimeBusy: boolean;
  writeDisabled: boolean;
  layout: DashboardLayoutPrefs;
  onChangeLayout: (layout: DashboardLayoutPrefs) => void;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  appVersion: string | null;
  general?: GeneralDraft;
  mitm?: MitmDraft;
  hosts: HostMapping[];
  profileDraftDirty: boolean;
  profileSaving: boolean;
  profileChangedBase: boolean;
  profileDraftBaseRev?: number;
  onEditGeneral: <K extends keyof GeneralDraft>(key: K, value: GeneralDraft[K]) => void;
  onEditMitm: <K extends keyof MitmDraft>(key: K, value: MitmDraft[K]) => void;
  onEditHosts: (entries: HostMapping[]) => void;
  onSaveProfileDraft: () => Promise<void>;
  onDiscardProfileDraft: () => void;
  onEditConfig: () => void;
  onOpenCa: () => void;
  onToggleMitm: () => void;
  onToggleCapture: () => void;
  onToggleTun: () => void;
  onRestartEngine: () => void;
  onGatewayUpdated: (gw: GatewayStatus) => void;
  onConfirmTrial: (trialId: string) => void;
  onRollbackTrial: (trialId?: string) => void;
  onConflictError: (
    err: RevisionConflictApiError,
    context: {
      title: string;
      fieldDiffs?: ConflictFieldDiff[];
      onKeepLocalDraft: (nextRev: number) => void;
      onLoadServerLatest: () => void;
    }
  ) => void;
  onOpenWelcome: () => void;
  onLogout: () => void;
  onLogoutAll: () => void;
  onPasswordChanged?: () => void;
  onAfterRestore: () => Promise<void>;
}

const DEFAULT_GATEWAY_CONFIG: GatewayConfig = {
  enabled: false,
  lanInterface: "eth0",
  gatewayIp: null,
  upstreamRouterIp: null,
  managedClients: [],
  bypassDestinations: ["192.168.0.0/16"],
  dnsAllowedCidrs: [],
  dnsInternalPort: 1053,
  failurePolicy: "fail_closed",
  fallbackDns: null,
  dnsProbeDomain: null,
  watchdogIntervalMs: 3000,
  watchdogFailureThreshold: 3,
  watchdogRecoveryThreshold: 3,
  webuiPort: 8443,
  webuiAllowedCidrs: [],
};

const DEFAULT_EXPLICIT_PROXY: ExplicitProxyConfig = {
  lanEnabled: false,
  listenInterface: null,
  listenIp: null,
  httpPort: 6152,
  socksPort: null,
  allowedCidrs: [],
};

const DASHBOARD_MODULES: Array<[Exclude<keyof DashboardLayoutPrefs, "density">, string]> = [
  ["showKpi", "KPI 指标卡"],
  ["showThroughputChart", "实时吞吐量波形图"],
  ["showPolicyStrip", "当前策略组速览"],
  ["showProcessTable", "设备/进程流量"],
  ["showDiagnostics", "诊断状态"],
  ["showPolicyBreakdown", "出站策略分布"],
];

function evaluatePasswordStrength(password: string): { level: 0 | 1 | 2 | 3 | 4; label: string; tone: string } {
  if (!password) return { level: 0, label: "12–128 位字符", tone: "text-secondary" };
  if (password.length > 128) return { level: 1, label: "长度超限（最多 128 位）", tone: "text-red-fg" };
  if (password.length < 12) return { level: 1, label: "长度不足（至少 12 位）", tone: "text-red-fg" };
  let score = 1;
  if (password.length >= 16) score += 1;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  if (classes >= 2) score += 1;
  if (classes >= 3) score += 1;
  if (score <= 2) return { level: 2, label: "强度一般", tone: "text-orange-fg" };
  if (score === 3) return { level: 3, label: "强度良好", tone: "text-accent-fg" };
  return { level: 4, label: "强度优秀", tone: "text-green-fg" };
}

function parseIntInRange(raw: string, min: number, max: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < min || num > max) return null;
  return num;
}

function buildGatewayDiffs(local: GatewayConfig, server: GatewayConfig): ConflictFieldDiff[] {
  const diffs: ConflictFieldDiff[] = [];
  const listStr = (arr: string[]) => arr.join(", ") || "空";
  if (local.enabled !== server.enabled) {
    diffs.push({ field: "旁路网关开关", localValue: local.enabled ? "开启" : "关闭", serverValue: server.enabled ? "开启" : "关闭" });
  }
  if (local.lanInterface !== server.lanInterface) {
    diffs.push({ field: "LAN 接口", localValue: local.lanInterface || "空", serverValue: server.lanInterface || "空" });
  }
  if ((local.gatewayIp ?? "") !== (server.gatewayIp ?? "")) {
    diffs.push({ field: "本机静态 IPv4", localValue: local.gatewayIp || "自动", serverValue: server.gatewayIp || "自动" });
  }
  if ((local.upstreamRouterIp ?? "") !== (server.upstreamRouterIp ?? "")) {
    diffs.push({ field: "原主路由 IPv4", localValue: local.upstreamRouterIp || "自动", serverValue: server.upstreamRouterIp || "自动" });
  }
  if (JSON.stringify(local.managedClients) !== JSON.stringify(server.managedClients)) {
    diffs.push({ field: "受管设备 CIDR", localValue: listStr(local.managedClients), serverValue: listStr(server.managedClients) });
  }
  if (JSON.stringify(local.bypassDestinations) !== JSON.stringify(server.bypassDestinations)) {
    diffs.push({ field: "旁路目标 CIDR", localValue: listStr(local.bypassDestinations), serverValue: listStr(server.bypassDestinations) });
  }
  if (JSON.stringify(local.dnsAllowedCidrs) !== JSON.stringify(server.dnsAllowedCidrs)) {
    diffs.push({ field: "DNS 允许来源 CIDR", localValue: listStr(local.dnsAllowedCidrs), serverValue: listStr(server.dnsAllowedCidrs) });
  }
  if (local.failurePolicy !== server.failurePolicy) {
    diffs.push({ field: "故障策略", localValue: local.failurePolicy, serverValue: server.failurePolicy });
  }
  if ((local.fallbackDns ?? "") !== (server.fallbackDns ?? "")) {
    diffs.push({ field: "故障备用 DNS", localValue: local.fallbackDns || "空", serverValue: server.fallbackDns || "空" });
  }
  if ((local.dnsProbeDomain ?? "") !== (server.dnsProbeDomain ?? "")) {
    diffs.push({ field: "DNS 探测域名", localValue: local.dnsProbeDomain || "默认", serverValue: server.dnsProbeDomain || "默认" });
  }
  if (local.dnsInternalPort !== server.dnsInternalPort) {
    diffs.push({ field: "内部 DNS 端口", localValue: String(local.dnsInternalPort), serverValue: String(server.dnsInternalPort) });
  }
  if (JSON.stringify(local.webuiAllowedCidrs) !== JSON.stringify(server.webuiAllowedCidrs)) {
    diffs.push({ field: "WebUI 来源 CIDR", localValue: listStr(local.webuiAllowedCidrs), serverValue: listStr(server.webuiAllowedCidrs) });
  }
  return diffs;
}

function buildExplicitProxyDiffs(local: ExplicitProxyConfig, server: ExplicitProxyConfig): ConflictFieldDiff[] {
  const diffs: ConflictFieldDiff[] = [];
  const listStr = (arr: string[]) => arr.join(", ") || "空";
  if (local.lanEnabled !== server.lanEnabled) {
    diffs.push({ field: "允许局域网访问", localValue: local.lanEnabled ? "开启" : "关闭", serverValue: server.lanEnabled ? "开启" : "关闭" });
  }
  if ((local.listenInterface ?? "") !== (server.listenInterface ?? "")) {
    diffs.push({ field: "监听网卡", localValue: local.listenInterface || "自动", serverValue: server.listenInterface || "自动" });
  }
  if ((local.listenIp ?? "") !== (server.listenIp ?? "")) {
    diffs.push({ field: "监听 IP", localValue: local.listenIp || "自动", serverValue: server.listenIp || "自动" });
  }
  if (local.httpPort !== server.httpPort) {
    diffs.push({ field: "HTTP / Mixed 端口", localValue: String(local.httpPort), serverValue: String(server.httpPort) });
  }
  if ((local.socksPort ?? null) !== (server.socksPort ?? null)) {
    diffs.push({ field: "SOCKS5 端口", localValue: local.socksPort != null ? String(local.socksPort) : "复用 Mixed", serverValue: server.socksPort != null ? String(server.socksPort) : "复用 Mixed" });
  }
  if (JSON.stringify(local.allowedCidrs) !== JSON.stringify(server.allowedCidrs)) {
    diffs.push({ field: "来源 CIDR 白名单", localValue: listStr(local.allowedCidrs), serverValue: listStr(server.allowedCidrs) });
  }
  return diffs;
}

function buildServerPrefsDiffs(local: ServerPreferences, server: ServerPreferences): ConflictFieldDiff[] {
  const diffs: ConflictFieldDiff[] = [];
  const listStr = (arr: string[]) => arr.join(", ") || "空";
  if (local.sessionIdleMinutes !== server.sessionIdleMinutes) {
    diffs.push({ field: "会话空闲超时", localValue: `${local.sessionIdleMinutes} 分钟`, serverValue: `${server.sessionIdleMinutes} 分钟` });
  }
  if (JSON.stringify(local.allowedHosts) !== JSON.stringify(server.allowedHosts)) {
    diffs.push({ field: "Host 白名单", localValue: listStr(local.allowedHosts), serverValue: listStr(server.allowedHosts) });
  }
  if (JSON.stringify(local.webuiAllowedCidrs) !== JSON.stringify(server.webuiAllowedCidrs)) {
    diffs.push({ field: "WebUI 来源 CIDR", localValue: listStr(local.webuiAllowedCidrs), serverValue: listStr(server.webuiAllowedCidrs) });
  }
  if ((local.telemetryEnabled ?? false) !== (server.telemetryEnabled ?? false)) {
    diffs.push({
      field: "上报脱敏诊断日志",
      localValue: local.telemetryEnabled ? "开启" : "关闭",
      serverValue: server.telemetryEnabled ? "开启" : "关闭",
    });
  }
  return diffs;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function buildRecoveryText(params: {
  hostname: string;
  lanIp: string;
  upstreamRouter: string;
  explicitProxy: string;
  fallbackDns: string;
}): string {
  return [
    "================================================================",
    "Surge for Linux Server · 客户端网络离线应急恢复手册",
    "================================================================",
    `生成时间: ${new Date().toLocaleString("zh-CN")}`,
    `服务器主机: ${params.hostname}`,
    `Linux 旁路网关 IP: ${params.lanIp}`,
    `原主路由器网关 IP: ${params.upstreamRouter}`,
    `显式代理地址: ${params.explicitProxy}`,
    `备用直连 DNS: ${params.fallbackDns}`,
    "",
    "一、当 Linux 服务器断电、断网或管理端不可达时，请按以下任一方式恢复设备上网：",
    "",
    "1) iOS / iPadOS",
    `   设置 → 无线局域网 → 点击当前 Wi-Fi 右侧 (i) → 配置 IP 改为「自动」（或手动将路由器改回 ${params.upstreamRouter}）→ 配置 DNS 改为「自动」。`,
    "",
    "2) Android",
    `   设置 → 网络和互联网 → Wi-Fi → 当前网络详情 → IP 设置改回「DHCP」（或手动网关改回 ${params.upstreamRouter}，DNS 改回 ${params.upstreamRouter}）。`,
    "",
    "3) macOS",
    `   系统设置 → 网络 → 当前连接 → 详细信息 → TCP/IP 改为「使用 DHCP」，DNS 列表清空还原为默认。`,
    "",
    "4) Windows",
    `   设置 → 网络和 Internet → 当前连接 → IP 分配与 DNS 服务器分配均改为「自动 (DHCP)」。`,
    "",
    "二、若您正在 Linux 服务器本机控制台或 SSH 中排查，可执行以下命令应急恢复：",
    "",
    "  # 查看旁路网关与数据面状态",
    "  sudo surge-server gateway status",
    "",
    "  # 立即回滚尚未确认的试用网络变更",
    "  sudo surge-server gateway rollback",
    "",
    "  # 彻底关闭旁路网关并清理 nftables / 路由表 / sysctl",
    "  sudo surge-server gateway recover --disable",
    "",
    "  # 清理本机 TUN 残留路由",
    "  sudo surge-server cleanup-tun",
    "",
    "  # 查看服务日志",
    "  sudo journalctl -u surge-netd -u surge-webd -n 100",
    "",
    "  # 重置 WebUI 管理员密码（重置后所有旧会话失效）",
    "  sudo surge-server web reset-password",
    "",
  ].join("\n");
}

function buildRecoveryHtml(params: {
  hostname: string;
  lanIp: string;
  upstreamRouter: string;
  explicitProxy: string;
  fallbackDns: string;
}): string {
  const plain = buildRecoveryText(params);
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Surge for Linux Server · 离线应急恢复手册</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei UI", sans-serif; }
  body { max-width: 760px; margin: 0 auto; padding: 24px 16px 48px; line-height: 1.6; }
  h1 { font-size: 22px; margin-bottom: 4px; }
  h2 { font-size: 16px; margin-top: 24px; border-bottom: 1px solid rgba(128,128,128,.25); padding-bottom: 6px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin: 16px 0; }
  .card { border: 1px solid rgba(128,128,128,.3); border-radius: 10px; padding: 10px 12px; }
  .label { font-size: 12px; opacity: .75; }
  .val { font-family: ui-monospace, Consolas, monospace; font-size: 14px; font-weight: 600; word-break: break-all; }
  pre { background: rgba(128,128,128,.12); padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 13px; }
</style>
</head>
<body>
  <h1>Surge for Linux Server · 离线应急恢复手册</h1>
  <p>此文件完全离线自包含，无需网络连接即可在手机或电脑浏览器中直接打开。</p>
  <div class="grid">
    <div class="card"><div class="label">Linux 旁路网关 IP</div><div class="val">${escapeHtml(params.lanIp)}</div></div>
    <div class="card"><div class="label">原主路由 IP（恢复目标）</div><div class="val">${escapeHtml(params.upstreamRouter)}</div></div>
    <div class="card"><div class="label">显式代理地址</div><div class="val">${escapeHtml(params.explicitProxy)}</div></div>
    <div class="card"><div class="label">备用 DNS</div><div class="val">${escapeHtml(params.fallbackDns)}</div></div>
  </div>
  <h2>完整离线恢复步骤与本机命令</h2>
  <pre>${escapeHtml(plain)}</pre>
</body>
</html>`;
}

export function LinuxGatewaySettings(props: LinuxSettingsViewProps) {
  const {
    active,
    section,
    onChangeSection,
    dashboardFocus = 0,
    status,
    gatewayStatus,
    sessionInfo,
    profile,
    runtimeBusy,
    writeDisabled,
    layout,
    onChangeLayout,
    theme,
    onThemeChange,
    appVersion,
    general,
    mitm,
    hosts,
    profileDraftDirty,
    profileSaving,
    profileChangedBase,
    profileDraftBaseRev,
    onEditGeneral,
    onEditMitm,
    onEditHosts,
    onSaveProfileDraft,
    onDiscardProfileDraft,
    onEditConfig,
    onOpenCa,
    onToggleMitm,
    onToggleCapture,
    onToggleTun,
    onRestartEngine,
    onGatewayUpdated,
    onConflictError,
    onOpenWelcome,
    onLogout,
    onLogoutAll,
    onPasswordChanged,
    onAfterRestore,
  } = props;

  const capabilities = useCapabilities();
  const showToast = useToast();
  const scrollRef = useRef<HTMLDivElement>(null);
  const dashboardRef = useRef<HTMLDivElement>(null);
  const lastDashboardFocus = useRef(0);

  // Remote data states
  const [overview, setOverview] = useState<GatewayOverviewResponse | null>(null);
  const [diagnostics, setDiagnostics] = useState<SystemDiagnostics | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [tlsInfo, setTlsInfo] = useState<TlsCertInfo | null>(null);
  const [loadingRemote, setLoadingRemote] = useState(false);

  // Gateway & explicit proxy editable drafts — each locks its own base revision while dirty!
  const [gwDraft, setGwDraft] = useState<GatewayConfig>(DEFAULT_GATEWAY_CONFIG);
  const [gwDirty, setGwDirty] = useState(false);
  const [gwBaseRev, setGwBaseRev] = useState<number>(status.networkRevision ?? 0);

  const [epDraft, setEpDraft] = useState<ExplicitProxyConfig>(DEFAULT_EXPLICIT_PROXY);
  const [epDirty, setEpDirty] = useState(false);
  const [epBaseRev, setEpBaseRev] = useState<number>(status.networkRevision ?? 0);
  const [httpPortInput, setHttpPortInput] = useState<string>(String(DEFAULT_EXPLICIT_PROXY.httpPort));
  const [httpPortError, setHttpPortError] = useState<string | null>(null);
  const [socksPortInput, setSocksPortInput] = useState<string>("");
  const [socksPortError, setSocksPortError] = useState<string | null>(null);

  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [gwSubmitting, setGwSubmitting] = useState(false);
  const [epSubmitting, setEpSubmitting] = useState(false);
  const [fallbackBusy, setFallbackBusy] = useState(false);
  const [ipv6Busy, setIpv6Busy] = useState(false);

  // Risk & safety modals ("submit" for fail_open_direct apply, "override" for emergency activate_direct)
  const [riskModalOpen, setRiskModalOpen] = useState(false);
  const [riskModalMode, setRiskModalMode] = useState<"submit" | "override">("submit");
  const [riskAcked, setRiskAcked] = useState(false);
  const [disableConfirmOpen, setDisableConfirmOpen] = useState(false);

  // Security & TLS form states
  const [curPwd, setCurPwd] = useState("");
  const [newPwd, setNewPwd] = useState("");
  const [confirmPwd, setConfirmPwd] = useState("");
  const [showCurPwd, setShowCurPwd] = useState(false);
  const [showNewPwd, setShowNewPwd] = useState(false);
  const [showConfirmPwd, setShowConfirmPwd] = useState(false);
  const [pwdError, setPwdError] = useState<string | null>(null);
  const [pwdRemainingAttempts, setPwdRemainingAttempts] = useState<number | null>(null);
  const [pwdBusy, setPwdBusy] = useState(false);
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false);
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [tlsBusy, setTlsBusy] = useState(false);

  // Management server preferences draft — independently dirty-protected & revision-locked
  const [serverPrefsSnapshot, setServerPrefsSnapshot] = useState<ServerPreferences | null>(null);
  const [prefsDraft, setPrefsDraft] = useState<ServerPreferences | null>(null);
  const [prefsDirty, setPrefsDirty] = useState(false);
  const [prefsBaseRev, setPrefsBaseRev] = useState<number>(0);
  const [sessionIdleInput, setSessionIdleInput] = useState<string>("30");
  const [sessionIdleError, setSessionIdleError] = useState<string | null>(null);
  const [prefsBusy, setPrefsBusy] = useState(false);

  // Latest dirty refs to prevent async loadAllServerData from racing and overwriting dirty drafts/revisions
  const gwDirtyRef = useRef(gwDirty);
  gwDirtyRef.current = gwDirty;
  const epDirtyRef = useRef(epDirty);
  epDirtyRef.current = epDirty;
  const prefsDirtyRef = useRef(prefsDirty);
  prefsDirtyRef.current = prefsDirty;
  const serverPrefsSnapshotRef = useRef(serverPrefsSnapshot);
  serverPrefsSnapshotRef.current = serverPrefsSnapshot;
  const prevPendingTrialRef = useRef(false);

  // Backup & Restore state
  const [backupBusy, setBackupBusy] = useState(false);
  const [restoreResult, setRestoreResult] = useState<SystemRestoreResult | null>(null);
  const restoreFileRef = useRef<HTMLInputElement>(null);
  const certFileRef = useRef<HTMLInputElement>(null);
  const keyFileRef = useRef<HTMLInputElement>(null);

  const syncExplicitProxyFromServer = useCallback((ep: ExplicitProxyConfig, rev: number) => {
    setEpDraft(ep);
    setEpBaseRev(rev);
    setHttpPortInput(String(ep.httpPort));
    setHttpPortError(null);
    setSocksPortInput(ep.socksPort != null ? String(ep.socksPort) : "");
    setSocksPortError(null);
  }, []);

  const syncServerPrefsFromServer = useCallback((prefs: ServerPreferences) => {
    setPrefsDraft(prefs);
    setPrefsBaseRev(prefs.serverPrefsRevision);
    setSessionIdleInput(String(prefs.sessionIdleMinutes));
    setSessionIdleError(null);
  }, []);

  const loadAllServerData = useCallback(async () => {
    setLoadingRemote(true);
    try {
      const [gwRes, diagRes, infoRes, tlsRes, prefsRes] = await Promise.all([
        surgeBridge.getGatewayOverview().catch(() => null),
        surgeBridge.getSystemDiagnostics().catch(() => null),
        surgeBridge.getSystemInfo().catch(() => null),
        surgeBridge.getServerTlsInfo().catch(() => null),
        surgeBridge.getServerPreferences().catch(() => null),
      ]);
      if (gwRes) {
        setOverview(gwRes);
        onGatewayUpdated(gwRes.status);
        if (!gwDirtyRef.current) {
          setGwDraft(gwRes.config);
          setGwBaseRev(gwRes.networkRevision);
        }
        if (!epDirtyRef.current) {
          syncExplicitProxyFromServer(gwRes.explicitProxy, gwRes.networkRevision);
        }
      }
      if (diagRes) setDiagnostics(diagRes);
      if (infoRes) setSystemInfo(infoRes);
      if (tlsRes) setTlsInfo(tlsRes);
      if (prefsRes) {
        setServerPrefsSnapshot(prefsRes);
        if (!prefsDirtyRef.current) {
          syncServerPrefsFromServer(prefsRes);
        }
      }
    } finally {
      setLoadingRemote(false);
    }
  }, [onGatewayUpdated, syncExplicitProxyFromServer, syncServerPrefsFromServer]);

  useEffect(() => {
    if (!active) return;
    void loadAllServerData();
  }, [active, section, loadAllServerData]);

  // P2-5: Reset scroll on section switch and honor Overview "自定义" focus jump
  useLayoutEffect(() => {
    if (!active) return;
    if (section === "system" && dashboardFocus !== lastDashboardFocus.current) {
      lastDashboardFocus.current = dashboardFocus;
      dashboardRef.current?.scrollIntoView({ block: "start" });
      dashboardRef.current?.focus({ preventScroll: true });
    } else if (scrollRef.current) {
      scrollRef.current.scrollTop = 0;
    }
  }, [active, dashboardFocus, section]);

  // Sync live SSE gatewayStatus updates without overwriting dirty drafts or locked base revisions
  useEffect(() => {
    if (!gatewayStatus) return;
    if (!gwDirty) {
      setGwDraft(gatewayStatus.config);
      setGwBaseRev(gatewayStatus.networkRevision);
    }
    if (!epDirty) {
      syncExplicitProxyFromServer(gatewayStatus.explicitProxy, gatewayStatus.networkRevision);
    }
    const wasPending = prevPendingTrialRef.current;
    const isPending = Boolean(gatewayStatus.pendingTrial);
    prevPendingTrialRef.current = isPending;
    const snapshot = serverPrefsSnapshotRef.current;
    const cidrsChanged =
      snapshot !== null &&
      JSON.stringify(gatewayStatus.config.webuiAllowedCidrs) !== JSON.stringify(snapshot.webuiAllowedCidrs);
    if (!isPending && (wasPending || cidrsChanged)) {
      let cancelled = false;
      void surgeBridge
        .getServerPreferences()
        .then((latest) => {
          if (cancelled) return;
          setServerPrefsSnapshot(latest);
          if (!prefsDirtyRef.current) {
            syncServerPrefsFromServer(latest);
          }
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
  }, [epDirty, gatewayStatus, gwDirty, syncExplicitProxyFromServer, syncServerPrefsFromServer]);

  // Track each draft independently in draftStore for 401 reauth preservation & logout draft guard
  useEffect(() => {
    if (gwDirty) {
      draftStore.set({
        key: "gateway",
        label: "旁路网关草稿",
        baseRevision: gwBaseRev,
      });
    } else {
      draftStore.clear("gateway");
    }
  }, [gwDirty, gwBaseRev]);

  useEffect(() => {
    if (epDirty) {
      draftStore.set({
        key: "explicitProxy",
        label: "显式代理草稿",
        baseRevision: epBaseRev,
      });
    } else {
      draftStore.clear("explicitProxy");
    }
  }, [epDirty, epBaseRev]);

  useEffect(() => {
    if (prefsDirty) {
      draftStore.set({
        key: "serverPrefs",
        label: "管理服务偏好草稿",
        baseRevision: prefsBaseRev,
      });
    } else {
      draftStore.clear("serverPrefs");
    }
  }, [prefsDirty, prefsBaseRev]);

  useEffect(
    () => () => {
      draftStore.clear("gateway");
      draftStore.clear("explicitProxy");
      draftStore.clear("serverPrefs");
    },
    []
  );

  const activeGwStatus = gatewayStatus ?? overview?.status ?? null;
  const interfaces = diagnostics?.interfaces ?? [];
  const selectedIfaceInfo = interfaces.find((i) => i.name === gwDraft.lanInterface);
  const effectiveLanIp =
    gwDraft.gatewayIp ||
    selectedIfaceInfo?.ipv4Addresses[0]?.split("/")[0] ||
    activeGwStatus?.config.gatewayIp ||
    "未检测到静态 IPv4";
  const effectiveUpstreamIp =
    gwDraft.upstreamRouterIp ||
    selectedIfaceInfo?.defaultGatewayIpv4 ||
    activeGwStatus?.config.upstreamRouterIp ||
    "请核对原主路由 IP";
  const explicitProxyAddr =
    epDraft.lanEnabled && (epDraft.listenIp || effectiveLanIp !== "未检测到静态 IPv4")
      ? `http://${epDraft.listenIp || effectiveLanIp}:${epDraft.httpPort}`
      : `http://${status.mixedListen || `127.0.0.1:${epDraft.httpPort}`}`;

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast({ tone: "success", message: `已复制${label}` });
    } catch {
      showToast({ tone: "error", message: `无法复制${label}` });
    }
  };

  const updateGwField = <K extends keyof GatewayConfig>(key: K, value: GatewayConfig[K]) => {
    setGwDraft((prev) => ({ ...prev, [key]: value }));
    setGwDirty(true);
    setPreflight(null);
  };

  const updateEpField = <K extends keyof ExplicitProxyConfig>(key: K, value: ExplicitProxyConfig[K]) => {
    setEpDraft((prev) => ({ ...prev, [key]: value }));
    setEpDirty(true);
  };

  const updatePrefsField = <K extends keyof ServerPreferences>(key: K, value: ServerPreferences[K]) => {
    setPrefsDraft((prev) => (prev ? { ...prev, [key]: value } : prev));
    setPrefsDirty(true);
  };

  const handleToggleGatewayEnabled = () => {
    if (gwDraft.enabled) {
      setDisableConfirmOpen(true);
    } else {
      updateGwField("enabled", true);
    }
  };

  // Selecting fail_open_direct updates draft directly with inline warning; single strong confirmation happens on submit.
  const handleSelectFailurePolicy = (policy: FailurePolicy) => {
    if (policy === gwDraft.failurePolicy) return;
    updateGwField("failurePolicy", policy);
  };

  const handlePreflight = async () => {
    if (preflightBusy || writeDisabled) return;
    setPreflightBusy(true);
    try {
      const report = await surgeBridge.preflightGateway(gwDraft);
      setPreflight(report);
      showToast({
        tone: report.ok ? "success" : "warning",
        message: report.ok ? "网络预检通过，可应用并进入 60 秒试用确认" : `预检发现 ${report.errors.length} 项阻断问题`,
      });
    } catch (error) {
      showToast({ tone: "error", message: `预检失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setPreflightBusy(false);
    }
  };

  const submitGatewayConfig = async (skipRiskCheck = false) => {
    if (gwSubmitting || writeDisabled) return;
    if (gwDraft.failurePolicy === "fail_open_direct") {
      if (!gwDraft.fallbackDns?.trim()) {
        showToast({ tone: "warning", message: "fail_open_direct 模式必须填写可达的故障备用 DNS（IPv4）" });
        return;
      }
      if (!skipRiskCheck) {
        setRiskModalMode("submit");
        setRiskAcked(false);
        setRiskModalOpen(true);
        return;
      }
    }
    setGwSubmitting(true);
    try {
      const res = await surgeBridge.updateGatewayConfig({
        candidate: gwDraft,
        trialSeconds: 60,
        expectedRevision: gwBaseRev,
      });
      setGwDirty(false);
      setGwBaseRev(res.status.networkRevision);
      if (!epDirtyRef.current) setEpBaseRev(res.status.networkRevision);
      onGatewayUpdated(res.status);
      showToast({
        tone: "warning",
        message: "已应用候选网络配置，进入 60 秒试用倒计时，请在顶部横幅点击「确认生效」",
      });
    } catch (error) {
      if (isRevisionConflictError(error)) {
        const latest = await surgeBridge.getGatewayOverview().catch(() => null);
        const diffs = latest ? buildGatewayDiffs(gwDraft, latest.config) : [];
        onConflictError(error, {
          title: "旁路网关配置版本冲突",
          fieldDiffs: diffs,
          onKeepLocalDraft: (nextRev) => {
            setGwBaseRev(nextRev);
            showToast({ tone: "info", message: `已保留网关草稿并同步版本 #${nextRev}，请复核后重新应用` });
          },
          onLoadServerLatest: () => {
            if (latest) {
              setGwDraft(latest.config);
              setGwBaseRev(latest.networkRevision);
              onGatewayUpdated(latest.status);
            }
            setGwDirty(false);
          },
        });
      } else {
        showToast({ tone: "error", message: `应用网关配置失败 · ${sanitizeRemoteText(String(error))}` });
      }
    } finally {
      setGwSubmitting(false);
    }
  };

  const validateExplicitProxyPorts = (): { httpPort: number; socksPort: number | null } | null => {
    const parsedHttp = parseIntInRange(httpPortInput, 1, 65535);
    if (parsedHttp === null) {
      setHttpPortError("端口须为 1–65535 之间的整数");
      showToast({ tone: "warning", message: "HTTP / Mixed 端口须为 1–65535 之间的整数" });
      return null;
    }
    setHttpPortError(null);

    const trimmedSocks = socksPortInput.trim();
    let parsedSocks: number | null = null;
    if (trimmedSocks) {
      parsedSocks = parseIntInRange(trimmedSocks, 1, 65535);
      if (parsedSocks === null) {
        setSocksPortError("独立 SOCKS5 端口须为 1–65535 之间的整数，或留空");
        showToast({ tone: "warning", message: "独立 SOCKS5 端口须为 1–65535 之间的整数" });
        return null;
      }
    }
    setSocksPortError(null);
    return { httpPort: parsedHttp, socksPort: parsedSocks };
  };

  const submitExplicitProxy = async () => {
    if (epSubmitting || writeDisabled) return;
    const ports = validateExplicitProxyPorts();
    if (!ports) return;
    const candidateEp: ExplicitProxyConfig = {
      ...epDraft,
      httpPort: ports.httpPort,
      socksPort: ports.socksPort,
    };
    setEpDraft(candidateEp);
    setEpSubmitting(true);
    try {
      const res = await surgeBridge.setExplicitProxy({
        lanEnabled: candidateEp.lanEnabled,
        listenInterface: candidateEp.listenInterface,
        listenIp: candidateEp.listenIp,
        httpPort: candidateEp.httpPort,
        socksPort: candidateEp.socksPort,
        allowedCidrs: candidateEp.allowedCidrs,
        expectedRevision: epBaseRev,
        trialSeconds: 60,
      });
      setEpDirty(false);
      let nextRev = epBaseRev;
      if ("status" in res && res.status) {
        nextRev = res.status.networkRevision;
        onGatewayUpdated(res.status);
      } else if ("networkRevision" in res && typeof res.networkRevision === "number") {
        nextRev = res.networkRevision;
      }
      setEpBaseRev(nextRev);
      if (!gwDirtyRef.current) setGwBaseRev(nextRev);
      if ("trial" in res && res.trial) {
        showToast({
          tone: "warning",
          message: "已应用候选显式代理配置，进入 60 秒试用倒计时，请在顶部横幅点击「确认生效」",
        });
      } else {
        showToast({ tone: "success", message: "显式代理配置已更新" });
      }
      void loadAllServerData();
    } catch (error) {
      if (isRevisionConflictError(error)) {
        const latest = await surgeBridge.getGatewayOverview().catch(() => null);
        const diffs = latest ? buildExplicitProxyDiffs(candidateEp, latest.explicitProxy) : [];
        onConflictError(error, {
          title: "显式代理配置版本冲突",
          fieldDiffs: diffs,
          onKeepLocalDraft: (nextRev) => {
            setEpBaseRev(nextRev);
            showToast({ tone: "info", message: `已保留显式代理草稿并同步版本 #${nextRev}，请复核后重试` });
          },
          onLoadServerLatest: () => {
            setEpDirty(false);
            if (latest) {
              syncExplicitProxyFromServer(latest.explicitProxy, latest.networkRevision);
              onGatewayUpdated(latest.status);
            } else {
              void loadAllServerData();
            }
          },
        });
      } else {
        showToast({ tone: "error", message: `保存显式代理失败 · ${sanitizeRemoteText(String(error))}` });
      }
    } finally {
      setEpSubmitting(false);
    }
  };

  const requestEmergencyDirectFallback = () => {
    if (fallbackBusy || writeDisabled) return;
    if (!gwDraft.fallbackDns?.trim()) {
      showToast({ tone: "warning", message: "请先在上方填写可达的故障备用 DNS（IPv4）" });
      return;
    }
    setRiskModalMode("override");
    setRiskAcked(false);
    setRiskModalOpen(true);
  };

  const handleFallbackOverride = async (action: "activate_direct" | "restore_fail_closed") => {
    if (fallbackBusy || writeDisabled) return;
    setFallbackBusy(true);
    try {
      const next = await surgeBridge.setGatewayFallback({
        action,
        fallbackDns: action === "activate_direct" ? gwDraft.fallbackDns || undefined : undefined,
      });
      onGatewayUpdated(next);
      showToast({
        tone: action === "activate_direct" ? "warning" : "success",
        message: action === "activate_direct" ? "已切换为原路由直连（告警态）" : "已恢复 fail_closed / 代理保护",
      });
    } catch (error) {
      showToast({ tone: "error", message: `切换故障策略失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setFallbackBusy(false);
    }
  };

  const handleIpv6Confirm = async (confirmed: boolean) => {
    if (ipv6Busy || writeDisabled) return;
    setIpv6Busy(true);
    try {
      const next = await surgeBridge.setIpv6Confirmation(confirmed);
      onGatewayUpdated(next);
      showToast({
        tone: "success",
        message: confirmed ? "已记录 IPv6 停用人工确认（仅 IPv4 已保护）" : "已撤销 IPv6 停用确认",
      });
    } catch (error) {
      showToast({ tone: "error", message: sanitizeRemoteText(String(error)) });
    } finally {
      setIpv6Busy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pwdBusy || writeDisabled) return;
    setPwdError(null);
    setPwdRemainingAttempts(null);
    if (newPwd.length < 12 || newPwd.length > 128) {
      setPwdError("新密码长度须为 12–128 个字符");
      return;
    }
    if (newPwd !== confirmPwd) {
      setPwdError("两次输入的新密码不一致");
      return;
    }
    setPwdBusy(true);
    try {
      const res = await webBridge.changePassword({ currentPassword: curPwd, newPassword: newPwd });
      setCurPwd("");
      setNewPwd("");
      setConfirmPwd("");
      if (res.requiresReauth !== false) {
        showToast({ tone: "success", message: "管理员密码已更新，包括当前浏览器在内的全部会话已注销，请使用新密码重新登录" });
        if (onPasswordChanged) {
          onPasswordChanged();
        } else {
          onLogout();
        }
      } else {
        showToast({ tone: "success", message: "管理员密码已更新" });
      }
    } catch (error) {
      if (isUnauthorizedError(error)) {
        setPwdRemainingAttempts(error.remainingAttempts);
        const msg = sanitizeRemoteText(error.message || "当前密码不正确，请核对后重试");
        setPwdError(msg);
      } else {
        const msg = sanitizeRemoteText(error instanceof Error ? error.message : String(error));
        setPwdError(msg);
        showToast({ tone: "error", message: msg });
      }
    } finally {
      setPwdBusy(false);
    }
  };

  const handleUploadTls = async (e: React.FormEvent) => {
    e.preventDefault();
    if (tlsBusy || writeDisabled || !certPem.trim() || !keyPem.trim()) return;
    setTlsBusy(true);
    try {
      const updated = await surgeBridge.uploadServerTls({ certPem: certPem.trim(), keyPem: keyPem.trim() });
      setTlsInfo(updated);
      setCertPem("");
      setKeyPem("");
      showToast({ tone: "success", message: "已热加载自定义管理 HTTPS 证书（浏览器可能短暂重连）" });
    } catch (error) {
      showToast({ tone: "error", message: `证书导入失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setTlsBusy(false);
    }
  };

  const handleSaveServerPrefs = async () => {
    if (!prefsDraft || prefsBusy || writeDisabled) return;
    const parsedIdle = parseIntInRange(sessionIdleInput, 5, 720);
    if (parsedIdle === null) {
      setSessionIdleError("会话空闲超时须为 5–720 之间的整数（分钟）");
      showToast({ tone: "warning", message: "会话空闲超时须为 5–720 之间的整数（分钟）" });
      return;
    }
    setSessionIdleError(null);
    const candidatePrefs: ServerPreferences = {
      ...prefsDraft,
      sessionIdleMinutes: parsedIdle,
    };
    setPrefsDraft(candidatePrefs);
    setPrefsBusy(true);
    try {
      const res = await surgeBridge.updateServerPreferences({
        sessionIdleMinutes: candidatePrefs.sessionIdleMinutes,
        allowedHosts: candidatePrefs.allowedHosts,
        webuiAllowedCidrs: candidatePrefs.webuiAllowedCidrs,
        telemetryEnabled: candidatePrefs.telemetryEnabled,
        expectedRevision: prefsBaseRev,
        trialSeconds: 60,
      });
      const { pendingTrial, ...prefsOnly } = res;
      setServerPrefsSnapshot(prefsOnly);
      syncServerPrefsFromServer(prefsOnly);
      setPrefsDirty(false);
      if (pendingTrial) {
        showToast({
          tone: "warning",
          message: "WebUI 访问来源已进入 60 秒试用倒计时，请在顶部横幅点击「确认生效」",
        });
        void loadAllServerData();
      } else {
        showToast({ tone: "success", message: "管理服务偏好已保存" });
      }
    } catch (error) {
      if (isRevisionConflictError(error)) {
        const latest = await surgeBridge.getServerPreferences().catch(() => serverPrefsSnapshot);
        if (latest) setServerPrefsSnapshot(latest);
        const diffs = latest ? buildServerPrefsDiffs(candidatePrefs, latest) : [];
        onConflictError(error, {
          title: "管理服务偏好版本冲突",
          fieldDiffs: diffs,
          onKeepLocalDraft: (nextRev) => {
            setPrefsBaseRev(nextRev);
            setPrefsDraft((p) => (p ? { ...p, serverPrefsRevision: nextRev } : p));
            showToast({ tone: "info", message: `已保留访问偏好草稿并同步版本 #${nextRev}，请复核后重试` });
          },
          onLoadServerLatest: () => {
            setPrefsDirty(false);
            if (latest) {
              syncServerPrefsFromServer(latest);
            } else {
              void loadAllServerData();
            }
          },
        });
      } else {
        showToast({ tone: "error", message: sanitizeRemoteText(String(error)) });
      }
    } finally {
      setPrefsBusy(false);
    }
  };

  const handleExportBackup = async () => {
    if (backupBusy) return;
    setBackupBusy(true);
    try {
      const filename = await surgeBridge.exportSystemBackup();
      showToast({ tone: "success", message: `已导出脱敏备份 ${filename}（不含私钥与会话）` });
    } catch (error) {
      showToast({ tone: "error", message: `导出备份失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setBackupBusy(false);
    }
  };

  const handleRestoreFile = async (file?: File) => {
    if (!file || backupBusy || writeDisabled) return;
    setBackupBusy(true);
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      const res = await surgeBridge.restoreSystemBackup(parsed);
      setRestoreResult(res);
      showToast({ tone: "success", message: `备份恢复完成：已导入 ${res.restoredProfiles.length} 份配置` });
      await onAfterRestore();
      await loadAllServerData();
    } catch (error) {
      showToast({ tone: "error", message: `恢复备份失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setBackupBusy(false);
    }
  };

  const recoveryParams = useMemo(
    () => ({
      hostname: systemInfo?.hostname || capabilities.hostname || window.location.host,
      lanIp: effectiveLanIp,
      upstreamRouter: effectiveUpstreamIp,
      explicitProxy: explicitProxyAddr,
      fallbackDns: gwDraft.fallbackDns || "223.5.5.5（请替换为实际可达 DNS）",
    }),
    [capabilities.hostname, effectiveLanIp, effectiveUpstreamIp, explicitProxyAddr, gwDraft.fallbackDns, systemInfo?.hostname]
  );

  const pwdStrength = useMemo(() => evaluatePasswordStrength(newPwd), [newPwd]);

  const terminalProxyCommands = [
    ["Bash / Zsh", `export http_proxy='${explicitProxyAddr}' https_proxy='${explicitProxyAddr}'`],
    ["PowerShell", `$env:HTTP_PROXY="${explicitProxyAddr}"; $env:HTTPS_PROXY="${explicitProxyAddr}"`],
    ["curl 测试", `curl -x '${explicitProxyAddr}' https://cp.cloudflare.com/generate_204 -i`],
  ];

  const cliCommands = [
    ["查看双守护服务状态", "sudo systemctl status surge-netd surge-webd"],
    ["查看最近 100 行日志", "sudo journalctl -u surge-netd -u surge-webd -n 100 --no-pager"],
    ["查看旁路网关状态", "sudo surge-server gateway status"],
    ["立即回滚试用变更", "sudo surge-server gateway rollback"],
    ["紧急恢复并停用网关", "sudo surge-server gateway recover --disable"],
    ["清理本机 TUN 残留", "sudo surge-server cleanup-tun"],
    ["校验 sing-box 内核", "sudo surge-server verify-kernel"],
    ["重置 WebUI 管理员密码", "sudo surge-server web reset-password"],
  ];

  return (
    <div className="flex h-full min-w-0 flex-col">
      <PageHeader
        title="设置"
        subtitle="管理 Linux Server 流量入口、旁路网关、安全与诊断"
        actions={
          <Button
            variant="plain"
            disabled={loadingRemote}
            onClick={() => void loadAllServerData()}
            icon={<RefreshCw className={cn("size-3.5", loadingRemote && "animate-spin motion-reduce:animate-none")} />}
          >
            刷新状态
          </Button>
        }
      />

      <div className="shrink-0 px-4 pb-2.5 md:px-5 lg:px-7">
        <SegmentedControl
          fill
          scrollable
          aria-label="Linux Server 设置分区"
          options={[...LINUX_SETTINGS_SECTIONS]}
          value={section}
          onChange={onChangeSection}
        />
      </div>

      {profileDraftDirty && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-y border-separator bg-surface-subtle px-4 py-2 md:px-5 lg:px-7">
          <Tag tone="orange">配置档未保存</Tag>
          <span className="min-w-0 flex-1 text-xs text-secondary" role="status">
            {profileChangedBase
              ? `服务端配置已在其他位置更新${profile?.profileRevision ? `至 #${profile.profileRevision}` : ""}${
                  profileDraftBaseRev !== undefined ? `（本地基准 #${profileDraftBaseRev}）` : ""
                }，点击「保存并热重载」可进入冲突对比，或放弃此草稿。`
              : `${profile?.name ?? "当前配置档"} · DNS / 测速 / MITM 参数已修改`}
          </span>
          <Button disabled={profileSaving} variant="plain" onClick={onDiscardProfileDraft}>
            放弃
          </Button>
          <Button
            data-settings-save
            variant="primary"
            disabled={profileSaving || runtimeBusy || writeDisabled}
            onClick={() => void onSaveProfileDraft()}
            icon={<Save className="size-3.5" />}
          >
            {profileSaving ? "保存中…" : "保存并热重载"}
          </Button>
        </div>
      )}

      <div ref={scrollRef} className="min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-2 pb-8 md:px-5 lg:px-7">
        {/* ======================== SECTION 1: GATEWAY & INGRESS ======================== */}
        {section === "gateway" && (
          <>
            <LayeredHealthCard
              status={status}
              gatewayStatus={activeGwStatus}
              busy={runtimeBusy}
              writeDisabled={writeDisabled}
              onRestartEngine={onRestartEngine}
            />

            {/* Explicit Proxy */}
            <Section
              title="显式代理入口（HTTP / SOCKS5）"
              action={
                epDirty && (
                  <>
                    <Tag tone="orange">未保存 · #{epBaseRev}</Tag>
                    <Button
                      variant="plain"
                      size="sm"
                      disabled={epSubmitting}
                      onClick={() => {
                        setEpDirty(false);
                        if (activeGwStatus) {
                          syncExplicitProxyFromServer(activeGwStatus.explicitProxy, activeGwStatus.networkRevision);
                        } else if (overview) {
                          syncExplicitProxyFromServer(overview.explicitProxy, overview.networkRevision);
                        }
                      }}
                    >
                      放弃
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={epSubmitting || writeDisabled}
                      onClick={() => void submitExplicitProxy()}
                    >
                      {epSubmitting ? "保存中…" : "应用显式代理"}
                    </Button>
                  </>
                )
              }
            >
              <GroupedList>
                <Row
                  label="允许局域网设备访问显式代理"
                  sub={epDraft.lanEnabled ? "按下方来源 CIDR 白名单限制，仅放行授权设备" : "仅监听 127.0.0.1（推荐默认）"}
                  trailing={
                    <Switch
                      label="允许局域网访问显式代理"
                      checked={epDraft.lanEnabled}
                      disabled={epSubmitting || writeDisabled}
                      onChange={() => updateEpField("lanEnabled", !epDraft.lanEnabled)}
                    />
                  }
                />
                <div className="grid grid-cols-1 gap-3 px-3.5 py-2.5 sm:grid-cols-3">
                  <Field label="监听网卡（可选）">
                    <Select
                      value={epDraft.listenInterface ?? ""}
                      disabled={!epDraft.lanEnabled || epSubmitting || writeDisabled}
                      onChange={(e) => updateEpField("listenInterface", e.target.value || null)}
                    >
                      <option value="">自动匹配 LAN 接口</option>
                      {interfaces.map((iface) => (
                        <option key={iface.name} value={iface.name}>
                          {iface.name} ({iface.ipv4Addresses[0] || "无 IPv4"})
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <div className="space-y-1">
                    <Field label="HTTP / Mixed 端口">
                      <TextField
                        mono
                        type="text"
                        inputMode="numeric"
                        placeholder="6152"
                        value={httpPortInput}
                        disabled={epSubmitting || writeDisabled}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setHttpPortInput(raw);
                          setEpDirty(true);
                          const parsed = parseIntInRange(raw, 1, 65535);
                          if (parsed !== null) {
                            setEpDraft((prev) => ({ ...prev, httpPort: parsed }));
                            setHttpPortError(null);
                          }
                        }}
                        onBlur={() => {
                          const parsed = parseIntInRange(httpPortInput, 1, 65535);
                          setHttpPortError(parsed === null ? "端口须为 1–65535 的整数" : null);
                        }}
                      />
                    </Field>
                    {httpPortError && <p role="alert" className="text-caption text-red-fg">{httpPortError}</p>}
                  </div>
                  <div className="space-y-1">
                    <Field label="独立 SOCKS5 端口（可选）">
                      <TextField
                        mono
                        type="text"
                        inputMode="numeric"
                        placeholder="留空复用 Mixed"
                        value={socksPortInput}
                        disabled={epSubmitting || writeDisabled}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setSocksPortInput(raw);
                          setEpDirty(true);
                          if (!raw.trim()) {
                            setEpDraft((prev) => ({ ...prev, socksPort: null }));
                            setSocksPortError(null);
                          } else {
                            const parsed = parseIntInRange(raw, 1, 65535);
                            if (parsed !== null) {
                              setEpDraft((prev) => ({ ...prev, socksPort: parsed }));
                              setSocksPortError(null);
                            }
                          }
                        }}
                        onBlur={() => {
                          if (!socksPortInput.trim()) {
                            setSocksPortError(null);
                          } else {
                            const parsed = parseIntInRange(socksPortInput, 1, 65535);
                            setSocksPortError(parsed === null ? "端口须为 1–65535 或留空" : null);
                          }
                        }}
                      />
                    </Field>
                    {socksPortError && <p role="alert" className="text-caption text-red-fg">{socksPortError}</p>}
                  </div>
                </div>
                {epDraft.lanEnabled && (
                  <Chips
                    label="允许访问的来源 CIDR 白名单（@explicit_proxy_allowed）"
                    placeholder="如 192.168.1.0/24 或 192.168.1.50/32"
                    entries={epDraft.allowedCidrs}
                    onChange={(entries) => updateEpField("allowedCidrs", entries)}
                  />
                )}
                <div className="space-y-1.5 px-3.5 py-2.5">
                  <div className="text-xs font-medium text-secondary">终端代理命令速查</div>
                  {terminalProxyCommands.map(([label, cmd]) => (
                    <div key={label} className="flex items-center justify-between gap-2 rounded-md border border-outline bg-field px-2.5 py-1.5">
                      <div className="min-w-0">
                        <span className="mr-2 text-caption font-medium text-secondary">{label}</span>
                        <code className="font-mono text-caption break-all select-text text-primary">{cmd}</code>
                      </div>
                      <Button
                        variant="plain"
                        square
                        aria-label={`复制 ${label} 命令`}
                        onClick={() => void copyText(cmd, `${label} 命令`)}
                        icon={<Copy className="size-3.5" />}
                      />
                    </div>
                  ))}
                </div>
              </GroupedList>
            </Section>

            {/* Local TUN */}
            <Section title="本机透明代理（surgetun0）">
              <GroupedList>
                <Row
                  label="启用本机 TUN（surgetun0）"
                  sub="仅覆盖 Linux 宿主机本机 IPv4 流量，不适用旁路故障阻断策略（独立于旁路网关）"
                  trailing={
                    <Switch
                      label="启用本机 TUN"
                      checked={status.tunEnabled}
                      disabled={runtimeBusy || writeDisabled || (!capabilities.localTunCapable && !status.tunEnabled)}
                      onChange={onToggleTun}
                    />
                  }
                />
                {!capabilities.localTunCapable && (
                  <div className="px-3.5 py-2.5">
                    <Banner tone="orange">
                      当前 <code className="font-mono">surge-netd</code> 未启用 <code className="font-mono">CAP_NET_ADMIN</code> /{" "}
                      <code className="font-mono">/dev/net/tun</code> Drop-in。请在宿主机安装{" "}
                      <code className="font-mono">tun.conf</code> 或 <code className="font-mono">surge-netd-gateway.conf</code> 后重启服务。
                    </Banner>
                  </div>
                )}
              </GroupedList>
            </Section>

            {/* Single-NIC LAN Bypass Gateway */}
            <Section
              title="单网卡旁路网关（IPv4 透明接管）"
              action={
                <Tag mono tone={activeGwStatus?.gatewayHostReady ? "green" : "orange"}>
                  {activeGwStatus?.gatewayHostReady ? "宿主已就绪" : "需本机 gateway setup"}
                </Tag>
              }
            >
              <GroupedList>
                <Row
                  icon={<Network className="size-4 text-accent-fg" />}
                  label="启用单网卡旁路网关"
                  sub="接管指定受管设备的 IPv4 与 DNS(:53) 流量，不修改未受管设备与宿主防火墙"
                  trailing={
                    <Switch
                      label="启用单网卡旁路网关"
                      checked={gwDraft.enabled}
                      disabled={gwSubmitting || writeDisabled}
                      onChange={handleToggleGatewayEnabled}
                    />
                  }
                />

                {disableConfirmOpen && (
                  <div className="p-3">
                    <Banner tone="red" icon={<AlertTriangle className="size-4" />}>
                      <div className="space-y-2">
                        <p className="font-semibold">
                          关闭旁路网关不会自动修改已配置客户端的网关与 DNS，请先将受管设备切回原路由器，否则设备会断网。
                        </p>
                        <div className="flex flex-wrap gap-2">
                          <Button onClick={() => setDisableConfirmOpen(false)}>保持开启</Button>
                          <Button
                            variant="destructive"
                            onClick={() => {
                              updateGwField("enabled", false);
                              setDisableConfirmOpen(false);
                            }}
                          >
                            确认关闭（待应用提交）
                          </Button>
                        </div>
                      </div>
                    </Banner>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 px-3.5 py-2.5 sm:grid-cols-3">
                  <Field label="LAN 物理接口">
                    <Select
                      value={gwDraft.lanInterface}
                      disabled={gwSubmitting || writeDisabled}
                      onChange={(e) => {
                        const name = e.target.value;
                        const info = interfaces.find((i) => i.name === name);
                        setGwDraft((prev) => ({
                          ...prev,
                          lanInterface: name,
                          gatewayIp: info?.ipv4Addresses[0]?.split("/")[0] ?? prev.gatewayIp,
                          upstreamRouterIp: info?.defaultGatewayIpv4 ?? prev.upstreamRouterIp,
                        }));
                        setGwDirty(true);
                      }}
                    >
                      {interfaces.length === 0 && <option value={gwDraft.lanInterface}>{gwDraft.lanInterface}</option>}
                      {interfaces.map((iface) => (
                        <option key={iface.name} value={iface.name}>
                          {iface.name} {iface.isAllowedGatewayIface ? "✓" : "(未授权)"} · {iface.ipv4Addresses[0] || "无 IPv4"}
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <Field label="本机静态 IPv4">
                    <TextField
                      mono
                      value={gwDraft.gatewayIp ?? ""}
                      placeholder={effectiveLanIp}
                      disabled={gwSubmitting || writeDisabled}
                      onChange={(e) => updateGwField("gatewayIp", e.target.value.trim() || null)}
                    />
                  </Field>
                  <Field label="原主路由网关 IPv4">
                    <TextField
                      mono
                      value={gwDraft.upstreamRouterIp ?? ""}
                      placeholder={effectiveUpstreamIp}
                      disabled={gwSubmitting || writeDisabled}
                      onChange={(e) => updateGwField("upstreamRouterIp", e.target.value.trim() || null)}
                    />
                  </Field>
                </div>

                <Chips
                  label="受管设备 CIDR / IP（请先添加一台测试设备如 192.168.1.50/32 验证，切勿直接对全网广播新网关）"
                  placeholder="192.168.1.50/32 或 192.168.1.0/24"
                  entries={gwDraft.managedClients}
                  onChange={(entries) => updateGwField("managedClients", entries)}
                />

                <Chips
                  label="旁路局域网目标 CIDR（不经代理直达内网服务）"
                  placeholder="192.168.1.0/24"
                  entries={gwDraft.bypassDestinations}
                  onChange={(entries) => updateGwField("bypassDestinations", entries)}
                />

                <Chips
                  label="DNS(:53) 允许查询来源 CIDR（留空默认同步受管设备）"
                  placeholder="192.168.1.50/32"
                  entries={gwDraft.dnsAllowedCidrs}
                  onChange={(entries) => updateGwField("dnsAllowedCidrs", entries)}
                />

                <div className="grid grid-cols-1 gap-3 px-3.5 py-2.5 sm:grid-cols-2">
                  <Field label={`故障直连备用 DNS${gwDraft.failurePolicy === "fail_open_direct" ? "（fail_open_direct 必填）" : "（可选）"}`}>
                    <TextField
                      mono
                      value={gwDraft.fallbackDns ?? ""}
                      placeholder="例如 223.5.5.5 或 119.29.29.29"
                      disabled={gwSubmitting || writeDisabled}
                      onChange={(e) => updateGwField("fallbackDns", e.target.value.trim() || null)}
                    />
                  </Field>
                  <Field label="DNS 53 端口状态">
                    <div className="flex min-h-10 items-center gap-2 rounded-md border border-outline bg-surface-subtle px-3 text-xs md:min-h-7">
                      {diagnostics?.port53Check ? (
                        <>
                          <Tag tone={diagnostics.port53Check.conflict ? "red" : "green"}>
                            {diagnostics.port53Check.conflict ? "53 端口冲突" : "53 端口正常"}
                          </Tag>
                          <span className="truncate text-caption text-secondary">{diagnostics.port53Check.detail}</span>
                        </>
                      ) : (
                        <span className="text-caption text-secondary">点击下方「预检网络环境」检测 53 端口</span>
                      )}
                    </div>
                  </Field>
                </div>

                {/* Failure Policy Radio Cards */}
                <div className="space-y-2 px-3.5 py-3">
                  <div className="text-xs font-medium text-primary">数据面异常故障策略</div>
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2" role="radiogroup" aria-label="故障策略">
                    <button
                      type="button"
                      role="radio"
                      aria-checked={gwDraft.failurePolicy === "fail_closed"}
                      disabled={gwSubmitting || writeDisabled}
                      onClick={() => handleSelectFailurePolicy("fail_closed")}
                      className={cn(
                        "flex min-h-[76px] flex-col items-start gap-1 rounded-xl border-[1.5px] p-3 text-left transition-colors",
                        gwDraft.failurePolicy === "fail_closed"
                          ? "border-accent bg-selected-soft"
                          : "border-outline bg-surface-subtle hover:bg-hover"
                      )}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-primary">fail_closed（故障阻断）</span>
                        <Tag tone="green">默认 · 推荐</Tag>
                      </div>
                      <p className="text-caption leading-relaxed text-secondary">
                        数据面异常时阻断受管设备外网转发，防止静默直连泄漏；始终保留 SSH、WebUI 管理通道与未受管设备。
                      </p>
                    </button>

                    <button
                      type="button"
                      role="radio"
                      aria-checked={gwDraft.failurePolicy === "fail_open_direct"}
                      disabled={gwSubmitting || writeDisabled}
                      onClick={() => handleSelectFailurePolicy("fail_open_direct")}
                      className={cn(
                        "flex min-h-[76px] flex-col items-start gap-1 rounded-xl border-[1.5px] p-3 text-left transition-colors",
                        gwDraft.failurePolicy === "fail_open_direct"
                          ? "border-orange bg-orange/12"
                          : "border-outline bg-surface-subtle hover:bg-hover"
                      )}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-primary">fail_open_direct（故障直连）</span>
                        <Tag tone="orange">高风险</Tag>
                      </div>
                      <p className="text-caption leading-relaxed text-secondary">
                        数据面异常且备用路径预检通过时，切换为原路由直连并使用备用 DNS；分流、重写与解密全部失效并持续告警。
                      </p>
                    </button>
                  </div>
                  {gwDraft.failurePolicy === "fail_open_direct" && (
                    <Banner tone="orange" icon={<AlertTriangle className="size-3.5" />}>
                      已选择高风险故障直连策略：提交前请确保上方已填写可达的「故障直连备用 DNS」，点击应用时将弹出三项风险确认。
                    </Banner>
                  )}
                </div>

                {/* Preflight Report */}
                {preflight && (
                  <div className="space-y-2 border-t border-separator bg-surface-subtle px-3.5 py-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">网络预检结果</span>
                      <Tag tone={preflight.ok ? "green" : "red"}>{preflight.ok ? "预检通过" : "存在阻断项"}</Tag>
                    </div>
                    <div className="space-y-1.5">
                      {preflight.checks.map((chk) => (
                        <div key={chk.id} className="flex items-start gap-2 rounded-lg border border-outline bg-surface px-2.5 py-2">
                          {chk.status === "pass" ? (
                            <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-green-fg" />
                          ) : chk.status === "warn" ? (
                            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-orange-fg" />
                          ) : (
                            <XCircle className="mt-0.5 size-4 shrink-0 text-red-fg" />
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="font-medium text-label">{chk.label}</div>
                            <div className="text-caption text-secondary">{chk.detail}</div>
                            {chk.remediation && <div className="mt-0.5 font-mono text-caption text-accent-fg">{chk.remediation}</div>}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </GroupedList>

              {/* Sticky Gateway Apply Action Bar — placed OUTSIDE GroupedList so overflow-hidden never breaks sticky! */}
              <div className="sticky bottom-0 z-10 mt-2 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-outline-strong bg-surface-raised/95 px-3.5 py-2.5 shadow-panel backdrop-blur-sm">
                <div className="flex flex-wrap items-center gap-2 text-caption text-secondary tabular-nums">
                  <span>网络基准版本 #{gwBaseRev}{gwDirty ? " · 有未应用修改" : ""}</span>
                  {gwDirty && (
                    <Button
                      variant="plain"
                      size="sm"
                      disabled={gwSubmitting}
                      onClick={() => {
                        setGwDirty(false);
                        setPreflight(null);
                        if (activeGwStatus) {
                          setGwDraft(activeGwStatus.config);
                          setGwBaseRev(activeGwStatus.networkRevision);
                        } else if (overview) {
                          setGwDraft(overview.config);
                          setGwBaseRev(overview.networkRevision);
                        }
                      }}
                    >
                      放弃草稿
                    </Button>
                  )}
                </div>
                <div className="flex max-w-full flex-wrap items-center gap-2">
                  <Button
                    size="md"
                    disabled={preflightBusy || writeDisabled}
                    onClick={() => void handlePreflight()}
                    icon={preflightBusy ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <ShieldCheck className="size-3.5" />}
                  >
                    预检网络环境
                  </Button>
                  <Button
                    size="md"
                    variant="primary"
                    disabled={gwSubmitting || writeDisabled}
                    className="max-md:h-auto max-md:py-2 max-md:whitespace-normal"
                    onClick={() => void submitGatewayConfig(false)}
                    icon={gwSubmitting ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Save className="size-3.5" />}
                  >
                    {gwSubmitting ? "正在应用…" : "应用并进入 60 秒试用确认"}
                  </Button>
                </div>
              </div>
            </Section>

            {/* Manual Direct Fallback & IPv6 Confirmation Controls */}
            {activeGwStatus && activeGwStatus.ipv4GatewayState !== "disabled" && (
              <Section title="运行时紧急控制与 IPv6 确认">
                <GroupedList>
                  <Row
                    stackOnMobile
                    label="手动故障直连切换"
                    sub={
                      activeGwStatus.ipv4GatewayState === "direct_fallback"
                        ? "当前处于原路由直连告警状态；切回保护态将立即断开并清理旧直连流"
                        : "紧急情况下可手动切入原路由直连（需预先配置可达备用 DNS 并二次确认风险）"
                    }
                    trailing={
                      activeGwStatus.ipv4GatewayState === "direct_fallback" ? (
                        <Button
                          variant="primary"
                          size="md"
                          disabled={fallbackBusy || writeDisabled}
                          onClick={() => void handleFallbackOverride("restore_fail_closed")}
                        >
                          恢复代理 / 阻断保护
                        </Button>
                      ) : (
                        <Button
                          variant="destructive"
                          size="md"
                          disabled={fallbackBusy || writeDisabled || !gwDraft.fallbackDns?.trim()}
                          onClick={requestEmergencyDirectFallback}
                        >
                          临时切至原路由直连
                        </Button>
                      )
                    }
                  />
                  <Row
                    label="人工确认受管设备已关闭 IPv6"
                    sub={
                      activeGwStatus.ipv6Coverage === "bypass_detected"
                        ? "当前仍检测到局域网 IPv6 路由或受管设备全局 IPv6 邻居，需先处理绕行"
                        : "确认后状态将标为「仅 IPv4 已保护（已确认）」，不会宣称双栈受保护"
                    }
                    trailing={
                      <Switch
                        label="确认受管设备已关闭 IPv6"
                        checked={activeGwStatus.ipv6Report.confirmedIpv4Only}
                        disabled={ipv6Busy || writeDisabled || activeGwStatus.ipv6Coverage === "bypass_detected"}
                        onChange={() => void handleIpv6Confirm(!activeGwStatus.ipv6Report.confirmedIpv4Only)}
                      />
                    }
                  />
                </GroupedList>
              </Section>
            )}

            {/* Collapsible Profile-linked Settings (DNS / Probe / MITM) */}
            {general && mitm && (
              <Section title="当前配置档网络参数（.conf 联动）">
                <GroupedList>
                  <details className="px-3.5 py-1.5">
                    <summary className="flex min-h-11 cursor-pointer items-center justify-between text-xs font-medium text-label md:min-h-9">
                      <span>DNS 与 [Host] 静态映射</span>
                      <span className="text-caption text-secondary">展开编辑</span>
                    </summary>
                    <div className="mt-2 space-y-4 border-t border-separator pt-3 pb-1.5">
                      <fieldset className="min-w-0 space-y-4" disabled={runtimeBusy || profileSaving || writeDisabled}>
                        <DnsSettings values={general} edit={onEditGeneral} hosts={hosts} onHosts={onEditHosts} onEditConfig={onEditConfig} />
                      </fieldset>
                    </div>
                  </details>
                  <details className="px-3.5 py-1.5">
                    <summary className="flex min-h-11 cursor-pointer items-center justify-between text-xs font-medium text-label md:min-h-9">
                      <span>连通性测速 URL 与超时</span>
                      <span className="text-caption text-secondary">展开编辑</span>
                    </summary>
                    <div className="mt-2 border-t border-separator pt-3 pb-1.5">
                      <fieldset className="min-w-0" disabled={runtimeBusy || profileSaving || writeDisabled}>
                        <ProbeSettings values={general} edit={onEditGeneral} />
                      </fieldset>
                    </div>
                  </details>
                  <details className="px-3.5 py-1.5">
                    <summary className="flex min-h-11 cursor-pointer items-center justify-between text-xs font-medium text-label md:min-h-9">
                      <span>抓包与 [MITM] 解密参数</span>
                      <span className="text-caption text-secondary">展开编辑</span>
                    </summary>
                    <div className="mt-2 space-y-4 border-t border-separator pt-3 pb-1.5">
                      <div className="divide-y divide-separator rounded-lg border border-outline bg-surface-subtle">
                        <Row
                          label="HTTPS 解密（MITM）"
                          trailing={<Switch label="HTTPS 解密" checked={status.mitm.enabled} disabled={runtimeBusy || writeDisabled} onChange={onToggleMitm} />}
                        />
                        <Row
                          label="HTTP Body 捕获"
                          sub="单侧最多 64 KiB · 16 MiB 环形内存缓存"
                          trailing={<Switch label="HTTP Body 捕获" checked={status.httpCaptureEnabled ?? false} disabled={runtimeBusy || writeDisabled} onChange={onToggleCapture} />}
                        />
                        <Row
                          wrapOnMobile
                          label="CA 根证书"
                          trailing={<Button onClick={onOpenCa}>前往 CA 公钥下载与指引</Button>}
                        />
                      </div>
                      <fieldset className="min-w-0" disabled={runtimeBusy || profileSaving || writeDisabled}>
                        <MitmProfileSettings values={mitm} edit={onEditMitm} />
                      </fieldset>
                    </div>
                  </details>
                </GroupedList>
              </Section>
            )}
          </>
        )}

        {/* ======================== SECTION 2: ONBOARDING & OFFLINE RECOVERY ======================== */}
        {section === "onboarding" && (
          <>
            <Section title="局域网拓扑参数（单设备试用核对）">
              <GroupedList>
                <Row
                  stackOnMobile
                  label="Linux 旁路网关静态 IP（客户端网关 & DNS）"
                  trailing={
                    <Button
                      variant="plain"
                      className="max-w-full max-md:h-auto max-md:py-1.5 max-md:whitespace-normal text-left"
                      onClick={() => void copyText(effectiveLanIp, "网关 IP")}
                      icon={<Copy className="size-3.5 shrink-0" />}
                    >
                      <span className="font-mono text-xs break-all">{effectiveLanIp}</span>
                    </Button>
                  }
                />
                <Row
                  stackOnMobile
                  label="原主路由器 IP（断网恢复目标）"
                  trailing={
                    <Button
                      variant="plain"
                      className="max-w-full max-md:h-auto max-md:py-1.5 max-md:whitespace-normal text-left"
                      onClick={() => void copyText(effectiveUpstreamIp, "原主路由 IP")}
                      icon={<Copy className="size-3.5 shrink-0" />}
                    >
                      <span className="font-mono text-xs break-all">{effectiveUpstreamIp}</span>
                    </Button>
                  }
                />
                <Row
                  stackOnMobile
                  label="显式代理地址（HTTP / SOCKS5）"
                  trailing={
                    <Button
                      variant="plain"
                      className="max-w-full max-md:h-auto max-md:py-1.5 max-md:whitespace-normal text-left"
                      onClick={() => void copyText(explicitProxyAddr, "显式代理地址")}
                      icon={<Copy className="size-3.5 shrink-0" />}
                    >
                      <span className="font-mono text-xs break-all">{explicitProxyAddr}</span>
                    </Button>
                  }
                />
              </GroupedList>
            </Section>

            {/* Offline-Savable Recovery Handbook Card */}
            <Section
              title="可离线保存的应急恢复手册（强烈建议提前保存）"
              footer="若 Linux 服务器断电、重启失败或管理页面不可达，您可离线打开此文件按步骤恢复手机与电脑上网。"
            >
              <Card className="space-y-3 border-accent/30 bg-surface p-4">
                <div className="flex items-start gap-2.5">
                  <ShieldAlert className="mt-0.5 size-5 shrink-0 text-accent-fg" aria-hidden="true" />
                  <div className="min-w-0 space-y-1 text-xs">
                    <div className="font-semibold text-primary">断网兜底灾备卡片</div>
                    <p className="leading-relaxed text-secondary">
                      手册已自动填入当前原主路由 IP（<code className="font-mono text-primary">{effectiveUpstreamIp}</code>）、Linux 网关 IP（
                      <code className="font-mono text-primary">{effectiveLanIp}</code>）、各平台恢复 DHCP 步骤及本机 CLI 命令（
                      <code className="font-mono">sudo surge-server gateway rollback</code> /{" "}
                      <code className="font-mono">gateway recover --disable</code>）。
                    </p>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <Button
                    size="lg"
                    variant="primary"
                    block
                    icon={<Download className="size-4" />}
                    onClick={() => {
                      downloadText("surge-offline-recovery.html", buildRecoveryHtml(recoveryParams), "text/html;charset=utf-8");
                      showToast({ tone: "success", message: "已下载自包含离线恢复页 (.html)" });
                    }}
                  >
                    下载离线恢复页 (.html)
                  </Button>
                  <Button
                    size="lg"
                    variant="secondary"
                    block
                    icon={<FileText className="size-4" />}
                    onClick={() => {
                      downloadText("surge-offline-recovery.txt", buildRecoveryText(recoveryParams), "text/plain;charset=utf-8");
                      showToast({ tone: "success", message: "已下载纯文本恢复手册 (.txt)" });
                    }}
                  >
                    下载纯文本手册 (.txt)
                  </Button>
                  <Button
                    size="lg"
                    variant="secondary"
                    block
                    icon={<Copy className="size-4" />}
                    onClick={() => void copyText(buildRecoveryText(recoveryParams), "离线恢复步骤")}
                  >
                    复制恢复步骤
                  </Button>
                </div>
              </Card>
            </Section>

            <Section title="分设备单台接入指引（先单台验证，再扩大范围）">
              <GroupedList>
                {[
                  {
                    title: "iOS / iPadOS 单台静态配置",
                    body: `设置 → 无线局域网 → 点击当前 Wi-Fi (i) → 配置 IP 选「手动」：IP 填同网段未占用地址（并加入受管 CIDR），子网掩码 255.255.255.0，路由器填 ${effectiveLanIp}；配置 DNS 选「手动」，仅保留 ${effectiveLanIp}。`,
                  },
                  {
                    title: "Android 单台静态配置",
                    body: `设置 → Wi-Fi → 当前网络 → 修改网络 → 高级选项 → IP 设置选「静态」：网关与 DNS 1 均填 ${effectiveLanIp}，清空 DNS 2 避免绕行。`,
                  },
                  {
                    title: "macOS / Windows 单台静态配置",
                    body: `在当前以太网/Wi-Fi 的 IPv4 手动设置中将默认网关与首选 DNS 指向 ${effectiveLanIp}（备用 DNS 留空）。如需规避 IPv6 绕行，将 IPv6 暂时设为「仅本地链路」或关闭。`,
                  },
                  {
                    title: "原路由器 DHCP 逐设备下发 & IPv6 处理",
                    body: `单台设备验证稳定且测试过断电恢复后，可在主路由器 DHCP 静态租约中为指定 MAC 下发网关/DNS = ${effectiveLanIp}。若局域网存在 IPv6 RA/DHCPv6，请在受管设备或主路由关闭对应网段 IPv6，避免部分接管绕行。`,
                  },
                ].map((item) => (
                  <details key={item.title} className="px-3.5 py-1.5 text-xs">
                    <summary className="flex min-h-11 cursor-pointer items-center justify-between font-medium text-label hover:text-accent-fg md:min-h-9">
                      <span>{item.title}</span>
                      <span className="text-caption text-secondary">查看步骤</span>
                    </summary>
                    <p className="mt-2 border-t border-separator pt-2 pb-1 leading-relaxed text-secondary select-text">{item.body}</p>
                  </details>
                ))}
              </GroupedList>
            </Section>
          </>
        )}

        {/* ======================== SECTION 3: SECURITY & ACCOUNT ======================== */}
        {section === "security" && (
          <>
            <Section
              title="修改管理员密码"
              footer="修改密码后将注销包括当前浏览器在内的全部登录会话，完成后需使用新密码重新登录。"
            >
              <Card className="p-4">
                <form className="space-y-3" onSubmit={(e) => void handleChangePassword(e)}>
                  {pwdError && (
                    <div aria-live="assertive">
                      <Banner tone="red" icon={<AlertTriangle className="size-4" />} onDismiss={() => setPwdError(null)}>
                        <span>
                          {pwdError}
                          {pwdRemainingAttempts !== null && (
                            <span className="ml-1 text-caption opacity-85">（剩余 {pwdRemainingAttempts} 次尝试）</span>
                          )}
                        </span>
                      </Banner>
                    </div>
                  )}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <Field label="当前密码">
                      <TextField
                        type={showCurPwd ? "text" : "password"}
                        autoComplete="current-password"
                        value={curPwd}
                        disabled={pwdBusy || writeDisabled}
                        onChange={(e) => {
                          setCurPwd(e.target.value);
                          if (pwdError) setPwdError(null);
                        }}
                        trailing={
                          <button
                            type="button"
                            aria-label={showCurPwd ? "隐藏当前密码" : "显示当前密码"}
                            onClick={() => setShowCurPwd((v) => !v)}
                            className="touch-target flex size-8 items-center justify-center rounded-md text-secondary hover:text-primary"
                          >
                            {showCurPwd ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                          </button>
                        }
                      />
                    </Field>
                    <div className="space-y-1">
                      <Field label="新密码（12–128 位）">
                        <TextField
                          type={showNewPwd ? "text" : "password"}
                          autoComplete="new-password"
                          value={newPwd}
                          disabled={pwdBusy || writeDisabled}
                          onChange={(e) => setNewPwd(e.target.value)}
                          trailing={
                            <button
                              type="button"
                              aria-label={showNewPwd ? "隐藏新密码" : "显示新密码"}
                              onClick={() => setShowNewPwd((v) => !v)}
                              className="touch-target flex size-8 items-center justify-center rounded-md text-secondary hover:text-primary"
                            >
                              {showNewPwd ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                            </button>
                          }
                        />
                      </Field>
                      {newPwd.length > 128 && (
                        <p role="alert" className="text-caption text-red-fg">新密码长度不能超过 128 个字符</p>
                      )}
                    </div>
                    <div className="space-y-1">
                      <Field label="确认新密码">
                        <TextField
                          type={showConfirmPwd ? "text" : "password"}
                          autoComplete="new-password"
                          value={confirmPwd}
                          disabled={pwdBusy || writeDisabled}
                          onChange={(e) => setConfirmPwd(e.target.value)}
                          trailing={
                            <button
                              type="button"
                              aria-label={showConfirmPwd ? "隐藏确认密码" : "显示确认密码"}
                              onClick={() => setShowConfirmPwd((v) => !v)}
                              className="touch-target flex size-8 items-center justify-center rounded-md text-secondary hover:text-primary"
                            >
                              {showConfirmPwd ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                            </button>
                          }
                        />
                      </Field>
                      {confirmPwd.length > 0 && confirmPwd !== newPwd && (
                        <p role="alert" className="text-caption text-red-fg">两次输入的新密码不一致</p>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-caption">
                      <div className="flex w-28 gap-1">
                        {[1, 2, 3, 4].map((seg) => (
                          <span
                            key={seg}
                            className={cn(
                              "h-1 flex-1 rounded-full",
                              pwdStrength.level >= seg
                                ? pwdStrength.level === 1
                                  ? "bg-red"
                                  : pwdStrength.level === 2
                                    ? "bg-orange"
                                    : pwdStrength.level === 3
                                      ? "bg-accent"
                                      : "bg-green"
                                : "bg-control"
                            )}
                          />
                        ))}
                      </div>
                      <span className={pwdStrength.tone}>{pwdStrength.label}</span>
                    </div>
                    <Button
                      type="submit"
                      variant="primary"
                      size="md"
                      disabled={
                        pwdBusy ||
                        writeDisabled ||
                        !curPwd ||
                        newPwd.length < 12 ||
                        newPwd.length > 128 ||
                        newPwd !== confirmPwd
                      }
                      icon={<KeyRound className="size-3.5" />}
                    >
                      {pwdBusy ? "正在更新…" : "更新管理员密码"}
                    </Button>
                  </div>
                </form>
              </Card>
            </Section>

            <Section title="当前会话与登录管理">
              <GroupedList>
                <Row
                  icon={<Lock className="size-4 text-accent-fg" />}
                  label="当前登录会话"
                  sub={
                    sessionInfo
                      ? `绝对有效期至 ${formatExactTime(sessionInfo.expiresAt)} · 空闲超时 ${formatExactTime(sessionInfo.idleExpiresAt)}`
                      : "已通过 HttpOnly SameSite=Strict 同源会话认证"
                  }
                  trailing={<Tag tone="green">活跃</Tag>}
                />
                <div className="flex flex-wrap items-center gap-2 px-3.5 py-2.5">
                  <Button variant="secondary" size="md" icon={<LogOut className="size-3.5" />} onClick={onLogout}>
                    退出当前登录
                  </Button>
                  {!confirmLogoutAll ? (
                    <Button
                      variant="destructive"
                      size="md"
                      disabled={writeDisabled}
                      onClick={() => setConfirmLogoutAll(true)}
                    >
                      注销全部设备会话
                    </Button>
                  ) : (
                    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-red/30 bg-red/10 px-3 py-2 text-xs">
                      <span className="text-red-fg">确认注销包括当前浏览器在内的全部设备活动会话？完成后需重新登录。</span>
                      <Button size="sm" onClick={() => setConfirmLogoutAll(false)}>
                        取消
                      </Button>
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => {
                          setConfirmLogoutAll(false);
                          onLogoutAll();
                        }}
                      >
                        确认全部注销
                      </Button>
                    </div>
                  )}
                </div>
              </GroupedList>
            </Section>

            <Section
              title="管理 HTTPS 证书"
              action={<Tag tone="teal">WebUI 管理证书 · 独立于 MITM CA</Tag>}
            >
              <GroupedList>
                <Row
                  wrapOnMobile
                  label="证书模式"
                  sub={tlsInfo ? `${tlsInfo.subject} · SAN: ${tlsInfo.sans.join(", ") || "—"}` : "正在读取证书元数据…"}
                  trailing={<Tag tone={tlsInfo?.selfSigned ? "gray" : "green"}>{tlsInfo?.selfSigned ? "自签证书" : "自定义证书"}</Tag>}
                />
                {tlsInfo && (
                  <>
                    <Row
                      label="有效期"
                      sub={`${formatExactTime(tlsInfo.notBefore)} 至 ${formatExactTime(tlsInfo.notAfter)}`}
                    />
                    <Row
                      stackOnMobile
                      label="SHA-256 指纹"
                      trailing={
                        <div className="flex w-full min-w-0 items-center gap-1.5 md:w-auto">
                          <span className="min-w-0 flex-1 font-mono text-caption break-all select-text md:max-w-52 md:truncate" title={tlsInfo.sha256Fingerprint}>
                            {tlsInfo.sha256Fingerprint}
                          </span>
                          <Button
                            variant="plain"
                            square
                            className="shrink-0"
                            aria-label="复制管理证书 SHA-256 指纹"
                            onClick={() => void copyText(tlsInfo.sha256Fingerprint, "管理证书指纹")}
                            icon={<Copy className="size-3.5" />}
                          />
                        </div>
                      }
                    />
                  </>
                )}
                <form className="space-y-3 px-3.5 py-3" onSubmit={(e) => void handleUploadTls(e)}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-primary">导入自定义 PEM 证书链与私钥（热加载，不回显私钥）</span>
                    <div className="flex gap-2">
                      <input
                        ref={certFileRef}
                        type="file"
                        accept=".pem,.crt,.cer"
                        hidden
                        onChange={async (e) => {
                          const f = e.target.files?.[0];
                          if (f) setCertPem(await f.text());
                          e.target.value = "";
                        }}
                      />
                      <input
                        ref={keyFileRef}
                        type="file"
                        accept=".pem,.key"
                        hidden
                        onChange={async (e) => {
                          const f = e.target.files?.[0];
                          if (f) setKeyPem(await f.text());
                          e.target.value = "";
                        }}
                      />
                      <Button size="sm" icon={<Upload className="size-3" />} onClick={() => certFileRef.current?.click()}>
                        选择证书 PEM
                      </Button>
                      <Button size="sm" icon={<Upload className="size-3" />} onClick={() => keyFileRef.current?.click()}>
                        选择私钥 PEM
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <TextArea
                      rows={4}
                      placeholder="-----BEGIN CERTIFICATE-----"
                      aria-label="自定义证书 PEM"
                      value={certPem}
                      disabled={tlsBusy || writeDisabled}
                      onChange={(e) => setCertPem(e.target.value)}
                    />
                    <TextArea
                      rows={4}
                      placeholder="-----BEGIN PRIVATE KEY-----"
                      aria-label="自定义私钥 PEM"
                      value={keyPem}
                      disabled={tlsBusy || writeDisabled}
                      onChange={(e) => setKeyPem(e.target.value)}
                    />
                  </div>
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      variant="primary"
                      size="md"
                      disabled={tlsBusy || writeDisabled || !certPem.trim() || !keyPem.trim()}
                    >
                      {tlsBusy ? "校验并热加载中…" : "验证并替换管理证书"}
                    </Button>
                  </div>
                </form>
              </GroupedList>
            </Section>

            {prefsDraft && (
              <Section
                title="管理口访问与服务偏好"
                action={
                  <>
                    {prefsDirty && <Tag tone="orange">未保存 · #{prefsBaseRev}</Tag>}
                    {prefsDirty && serverPrefsSnapshot && (
                      <Button
                        variant="plain"
                        size="sm"
                        disabled={prefsBusy}
                        onClick={() => {
                          setPrefsDirty(false);
                          syncServerPrefsFromServer(serverPrefsSnapshot);
                        }}
                      >
                        放弃
                      </Button>
                    )}
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={prefsBusy || writeDisabled}
                      onClick={() => void handleSaveServerPrefs()}
                    >
                      {prefsBusy ? "保存中…" : "保存服务偏好"}
                    </Button>
                  </>
                }
                footer="修改 WebUI 来源白名单将通过 60 秒试用事务生效，超时未确认自动回滚以防自锁。遥测开关默认关闭，仅在宿主机环境已启用上报配置时才会外发脱敏日志；环境未配置时开启不会报错，也不会发送数据。"
              >
                <GroupedList>
                  <Row
                    wrapOnMobile
                    label="会话空闲超时（分钟）"
                    sub={sessionIdleError ? <span className="text-red-fg">{sessionIdleError}</span> : "范围 5–720 分钟"}
                    trailing={
                      <TextField
                        mono
                        type="text"
                        inputMode="numeric"
                        className="w-24"
                        value={sessionIdleInput}
                        disabled={prefsBusy || writeDisabled}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setSessionIdleInput(raw);
                          setPrefsDirty(true);
                          const parsed = parseIntInRange(raw, 5, 720);
                          if (parsed !== null) {
                            setPrefsDraft((prev) => (prev ? { ...prev, sessionIdleMinutes: parsed } : prev));
                            setSessionIdleError(null);
                          }
                        }}
                        onBlur={() => {
                          const parsed = parseIntInRange(sessionIdleInput, 5, 720);
                          setSessionIdleError(parsed === null ? "请输入 5–720 之间的整数" : null);
                        }}
                      />
                    }
                  />
                  <Chips
                    label="允许访问的 Host 白名单（防 DNS Rebinding）"
                    placeholder="如 surge.lan:8443"
                    entries={prefsDraft.allowedHosts}
                    onChange={(entries) => updatePrefsField("allowedHosts", entries)}
                  />
                  <Chips
                    label="WebUI 管理口来源 CIDR 白名单（@webui_allowed）"
                    placeholder="如 192.168.1.0/24"
                    entries={prefsDraft.webuiAllowedCidrs}
                    onChange={(entries) => updatePrefsField("webuiAllowedCidrs", entries)}
                  />
                  <Row
                    wrapOnMobile
                    label="上报脱敏诊断日志"
                    sub="默认关闭 · 仅在宿主机环境启用上报配置时生效"
                    trailing={
                      <Switch
                        label="上报脱敏诊断日志"
                        checked={prefsDraft.telemetryEnabled ?? false}
                        disabled={prefsBusy || writeDisabled}
                        onChange={() => updatePrefsField("telemetryEnabled", !(prefsDraft.telemetryEnabled ?? false))}
                      />
                    }
                  />
                </GroupedList>
              </Section>
            )}
          </>
        )}

        {/* ======================== SECTION 4: SYSTEM DIAGNOSTICS, BACKUP & APPEARANCE ======================== */}
        {section === "system" && (
          <>
            <div ref={dashboardRef} tabIndex={-1} className="scroll-mt-2 rounded-md">
              <Section title="浏览器本地外观偏好" footer="外观主题与首页布局仅保存在当前浏览器本地存储，不会同步到其他终端。">
                <GroupedList>
                  <Row
                    stackOnMobile
                    icon={<Monitor className="size-4 text-secondary" />}
                    label="应用主题"
                    sub="仅保存在当前浏览器"
                    trailing={
                      <SegmentedControl
                        aria-label="应用主题"
                        options={THEME_OPTIONS.map(({ value, label }) => ({ value, label }))}
                        value={theme}
                        onChange={onThemeChange}
                      />
                    }
                  />
                  <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
                    {DASHBOARD_MODULES.map(([name, label]) => (
                      <Row
                        key={name}
                        label={label}
                        trailing={
                          <Switch
                            label={label}
                            checked={layout[name]}
                            onChange={() => onChangeLayout({ ...layout, [name]: !layout[name] })}
                          />
                        }
                      />
                    ))}
                  </div>
                  <Row
                    stackOnMobile
                    label="首页布局密度"
                    trailing={
                      <div className="flex flex-wrap items-center gap-2">
                        <SegmentedControl
                          aria-label="布局密度"
                          value={layout.density}
                          options={[
                            { value: "comfortable", label: "标准" },
                            { value: "compact", label: "紧凑" },
                          ]}
                          onChange={(density) => onChangeLayout({ ...layout, density })}
                        />
                        <Button variant="plain" onClick={() => onChangeLayout(DEFAULT_DASHBOARD_LAYOUT)}>
                          恢复默认
                        </Button>
                      </div>
                    }
                  />
                </GroupedList>
              </Section>
            </div>

            <Section title="服务、内核与宿主机诊断">
              <GroupedList>
                <Row
                  wrapOnMobile
                  icon={<Radio className="size-4 text-accent-fg" />}
                  label="Surge for Linux Server"
                  sub={`${systemInfo?.arch || "linux"} · 独立第三方开源项目（非正版 Surge）`}
                  trailing={<Tag mono>v{systemInfo?.appVersion || appVersion || capabilities.version || "—"}</Tag>}
                />
                <Row
                  wrapOnMobile
                  icon={<FileCode2 className="size-4 text-secondary" />}
                  label="sing-box 受信内核"
                  sub="由 surge-netd 固定路径与 SHA-256 校验启动（WebUI 不可替换内核）"
                  trailing={
                    <>
                      <span className="font-mono text-xs">{systemInfo?.kernelVersion || status.kernel.version || "—"}</span>
                      <Tag
                        tone={
                          systemInfo?.kernelVerified === true
                            ? "green"
                            : systemInfo?.kernelVerified === false
                              ? "red"
                              : "gray"
                        }
                      >
                        {systemInfo?.kernelVerified === true
                          ? "SHA-256 已校验"
                          : systemInfo?.kernelVerified === false
                            ? "校验失败"
                            : "检测中"}
                      </Tag>
                    </>
                  }
                />
                <Row
                  label="geoip-cn.srs"
                  trailing={
                    <Tag tone={(systemInfo?.geoipSrsInstalled ?? status.kernel.geoipSrsInstalled) ? "green" : "orange"}>
                      {(systemInfo?.geoipSrsInstalled ?? status.kernel.geoipSrsInstalled) ? "已就绪" : "缺失"}
                    </Tag>
                  }
                />
                {diagnostics && (
                  <>
                    <Row
                      label="53 端口占用检查"
                      sub={diagnostics.port53Check.detail}
                      trailing={
                        <Tag tone={diagnostics.port53Check.conflict ? "red" : "green"}>
                          {diagnostics.port53Check.conflict ? "存在冲突" : "无冲突"}
                        </Tag>
                      }
                    />
                    <Row
                      label="内核转发与 sysctl 状态"
                      sub={`ip_forward=${diagnostics.sysctlStatus.ipForward ?? "—"} · rp_filter=${diagnostics.sysctlStatus.lanRpFilter ?? "—"} · send_redirects=${diagnostics.sysctlStatus.lanSendRedirects ?? "—"}`}
                      trailing={
                        <Tag tone={diagnostics.sysctlStatus.ready ? "green" : "orange"}>
                          {diagnostics.sysctlStatus.ready ? "就绪" : "待配置"}
                        </Tag>
                      }
                    />
                  </>
                )}
                {diagnostics && diagnostics.firewallWarnings.length > 0 && (
                  <div className="p-3">
                    <Banner tone="orange" icon={<AlertTriangle className="size-4" />}>
                      <div className="space-y-1">
                        <div className="font-semibold">宿主防火墙兼容性提示</div>
                        {diagnostics.firewallWarnings.map((w, idx) => (
                          <p key={idx} className="text-caption">{w}</p>
                        ))}
                      </div>
                    </Banner>
                  </div>
                )}
                {systemInfo && systemInfo.upgradeGuide.length > 0 && (
                  <div className="space-y-1 px-3.5 py-2.5 text-caption text-secondary">
                    <div className="font-medium text-label">升级指引（WebUI 不执行远程自更新）</div>
                    {systemInfo.upgradeGuide.map((line, i) => (
                      <p key={i}>{line}</p>
                    ))}
                  </div>
                )}
              </GroupedList>
            </Section>

            <Section title="脱敏备份与恢复" footer="导出仅包含配置档、模块与网关拓扑；绝不包含 MITM CA 私钥、管理 TLS 私钥、会话或登录密码。">
              <GroupedList>
                <div className="flex flex-wrap items-center gap-2 px-3.5 py-3">
                  <Button
                    size="md"
                    variant="secondary"
                    disabled={backupBusy}
                    onClick={() => void handleExportBackup()}
                    icon={<Download className="size-3.5" />}
                  >
                    导出脱敏备份 (.json)
                  </Button>
                  <input
                    ref={restoreFileRef}
                    type="file"
                    accept=".json,application/json"
                    hidden
                    onChange={(e) => {
                      void handleRestoreFile(e.target.files?.[0]);
                      e.target.value = "";
                    }}
                  />
                  <Button
                    size="md"
                    variant="primary"
                    disabled={backupBusy || writeDisabled}
                    onClick={() => restoreFileRef.current?.click()}
                    icon={<Upload className="size-3.5" />}
                  >
                    导入恢复备份 (.json)
                  </Button>
                </div>
                {restoreResult && (
                  <div className="p-3">
                    <Banner tone="green" onDismiss={() => setRestoreResult(null)}>
                      <div className="space-y-1 text-xs">
                        <div className="font-semibold">
                          已恢复 {restoreResult.restoredProfiles.length} 份配置档与 {restoreResult.restoredModulesCount} 个模块
                        </div>
                        {restoreResult.manualReconfigureItems.length > 0 && (
                          <div>
                            <div className="text-caption font-medium">以下敏感项未随备份导出，请按需手动重配：</div>
                            <ul className="mt-1 list-disc pl-4 text-caption">
                              {restoreResult.manualReconfigureItems.map((item, idx) => (
                                <li key={idx}>{item}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    </Banner>
                  </div>
                )}
              </GroupedList>
            </Section>

            <Section title="systemd 与本机 CLI 恢复命令速查">
              <GroupedList>
                {cliCommands.map(([label, cmd]) => (
                  <div key={cmd} className="flex items-center justify-between gap-2 px-3.5 py-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-medium text-label">
                        <Terminal className="size-3.5 text-secondary" aria-hidden="true" />
                        <span>{label}</span>
                      </div>
                      <code className="mt-0.5 block font-mono text-caption break-all text-secondary select-text">{cmd}</code>
                    </div>
                    <Button
                      variant="plain"
                      square
                      aria-label={`复制 ${label}`}
                      onClick={() => void copyText(cmd, label)}
                      icon={<Copy className="size-3.5" />}
                    />
                  </div>
                ))}
              </GroupedList>
            </Section>

            <Section title="重要声明与开源致谢" footer="以上项目及商标均归各自权利人所有；本项目遵循 MIT 许可证发布">
              <div className="space-y-3">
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
                    <Tag tone="orange">{UNOFFICIAL_BADGE_SHORT}</Tag>
                    <Button icon={<BookOpen className="size-3" aria-hidden="true" />} onClick={onOpenWelcome} className="ml-auto">
                      重新查看免责声明
                    </Button>
                  </div>
                </div>
                <GroupedList>
                  <Row label="sing-box" sub="代理数据面内核" trailing={<Tag mono>GPL-3.0-or-later</Tag>} />
                  <Row label="Linux TUN / nftables / iproute2" sub="透明分流、单网卡旁路转发与策略路由隔离" trailing={<Tag mono>Linux Kernel</Tag>} />
                  <Row label="QuickJS (rquickjs)" sub="沙箱化执行 HTTP 请求/响应脚本" trailing={<Tag mono>MIT</Tag>} />
                  <Row label="React / Tailwind CSS" sub="同源响应式 WebUI 管理界面" trailing={<Tag mono>MIT</Tag>} />
                </GroupedList>
              </div>
            </Section>
          </>
        )}
      </div>

      {/* High-Risk fail_open_direct / Emergency Direct Fallback Confirmation Modal */}
      {riskModalOpen && (
        <FailPolicyRiskModal
          open={riskModalOpen}
          mode={riskModalMode}
          fallbackDns={gwDraft.fallbackDns}
          acknowledged={riskAcked}
          onChangeAck={setRiskAcked}
          onCancel={() => setRiskModalOpen(false)}
          onConfirm={() => {
            setRiskModalOpen(false);
            if (riskModalMode === "override") {
              void handleFallbackOverride("activate_direct");
            } else {
              void submitGatewayConfig(true);
            }
          }}
        />
      )}
    </div>
  );
}

function FailPolicyRiskModal({
  open,
  mode,
  fallbackDns,
  acknowledged,
  onChangeAck,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  mode: "submit" | "override";
  fallbackDns: string | null;
  acknowledged: boolean;
  onChangeAck: (v: boolean) => void;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const isOverride = mode === "override";

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (open && !modal.open) modal.showModal();
    return () => {
      if (modal.open) modal.close();
    };
  }, [open]);

  return (
    <dialog
      ref={dialogRef}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="fail-policy-risk-title"
      className="fixed inset-0 m-auto max-h-[calc(100dvh-2rem)] w-[min(32rem,calc(100%-2rem))] overflow-y-auto rounded-panel border border-orange/50 bg-panel-solid p-5 text-primary shadow-overlay"
      onCancel={(e) => {
        e.preventDefault();
        onCancel();
      }}
    >
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-orange/15 text-orange-fg">
            <Shield className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <h2 id="fail-policy-risk-title" className="text-body font-semibold text-orange-fg">
              {isOverride
                ? "高风险紧急操作：立即切至原路由直连"
                : "高风险确认：应用 fail_open_direct（故障直连）"}
            </h2>
            <p className="mt-0.5 text-xs text-secondary">
              {isOverride
                ? "受管设备将立即绕过代理并经原主路由直连外网。请逐条确认以下风险："
                : "当代理进程崩溃或 DNS 探测失败时，受管设备将自动切往原主路由直连。请逐条确认以下风险："}
            </p>
          </div>
        </div>

        <ol className="list-decimal space-y-2 rounded-xl border border-orange/30 bg-orange/10 p-3.5 pl-7 text-xs leading-relaxed text-primary">
          <li>
            <strong>真实宽带出口 IP 暴露：</strong>受管设备的外网请求将直接从本地运营商宽带发出，不再经代理节点转发。
          </li>
          <li>
            <strong>分流 / 重写 / MITM 解密全部失效：</strong>规则分流、广告拦截、URL/Header 重写与脚本在直连期间均不会生效。
          </li>
          <li>
            <strong>仅在预检通过时生效并全程审计：</strong>系统将记录直连起止时间；若原路由或备用 DNS（
            <code className="font-mono">{fallbackDns?.trim() || "尚未填写"}</code>）不可达，系统仍将保持{" "}
            <code className="font-mono">fail_closed</code> 阻断。
          </li>
        </ol>

        <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-lg border border-outline bg-surface p-3 text-xs font-medium">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(e) => onChangeAck(e.target.checked)}
            className="mt-0.5 size-4 shrink-0 accent-[var(--orange)]"
          />
          <span>我已知晓上述三项风险，并已核对备用 DNS 地址。</span>
        </label>

        <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2">
          <Button size="lg" variant="secondary" block onClick={onCancel}>
            取消
          </Button>
          <Button size="lg" variant="destructive" block disabled={!acknowledged} onClick={onConfirm}>
            {isOverride ? "确认风险并立即直连" : "确认风险并继续"}
          </Button>
        </div>
      </div>
    </dialog>
  );
}
