import { useId, useRef, type ReactNode } from "react";
import {
  Activity, ArrowDown, ArrowUp, Check, ChevronDown, ChevronRight, FileCode2, Gauge, GitFork, Layers,
  LogOut, Monitor, Moon, Play, Radio, RotateCw, Search, Settings, Shield, Square, Sun, X, type LucideIcon,
} from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { SIDEBAR_UNOFFICIAL_SUBTITLE } from "../lib/disclaimer";
import { formatBytes, formatSpeed } from "../lib/format";
import type { ThemePreference } from "../lib/theme";
import type { GatewayStatus } from "../types/server";
import type { NavTab, OutboundMode, RuntimeStatus, TelemetrySnapshot } from "../types/surge";
import { ResourceIssueDot } from "./ExternalResourceUi";
import { formatFailurePolicyLabel, useGatewayShortBadge } from "./GatewayPanel";
import { Button, cn, SegmentedControl, StatusDot, Switch, Tag } from "./ui";
import type { SegmentOption } from "./ui/SegmentedControl";

export interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  status: RuntimeStatus;
  gatewayStatus?: GatewayStatus | null;
  telemetry: TelemetrySnapshot;
  resourceIssue?: "red" | "orange";
  busyAction: string | null;
  mitmBusy: boolean;
  mitmHostCount: number;
  scriptErrorCount: number;
  appVersion: string | null;
  updateAvailable: boolean;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  profileList: string[];
  onSwitchProfile: (profile: string) => void;
  onOpenCommands: () => void;
  onCheckForUpdates: () => void;
  onOpenWelcome: () => void;
  onOpenGatewaySettings?: () => void;
  onOpenSystemDiagnostics?: () => void;
  onLogout?: () => void;
  onToggleEngine: () => void;
  onRestartEngine: () => void;
  onChangeMode: (mode: OutboundMode) => void;
  onToggleSystemProxy: () => void;
  onToggleTun: () => void;
  onToggleMitm: () => void;
  writeDisabled?: boolean;
  className?: string;
  onCloseDrawer?: () => void;
}

export const MODE_OPTIONS = [
  { value: "direct", label: "直连", dotColor: "var(--green)" },
  { value: "rule", label: "规则", dotColor: "var(--accent)" },
  { value: "global", label: "全局", dotColor: "var(--orange)" },
] satisfies SegmentOption<OutboundMode>[];

export const THEME_OPTIONS = [
  { value: "system", label: "跟随系统", keywords: "system xt gssx", icon: Monitor },
  { value: "light", label: "浅色", keywords: "light qs", icon: Sun },
  { value: "dark", label: "深色", keywords: "dark ss", icon: Moon },
] as const;

const THEME_ICON_OPTIONS = THEME_OPTIONS.map(({ value, label, icon: Icon }) => ({
  value, label: <Icon className="size-3" aria-hidden="true" />, title: label,
}));

interface NavItem {
  id: NavTab;
  label: string;
  icon: LucideIcon;
  tint: string;
  keywords: string;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "概览", icon: Gauge, tint: "text-sky", keywords: "overview dashboard gl gailan" },
  { id: "requests", label: "请求", icon: Activity, tint: "text-green-fg", keywords: "requests traffic qq qingqiu" },
  { id: "policies", label: "策略组", icon: Layers, tint: "text-purple-fg", keywords: "policies proxy clz celuezu" },
  { id: "rules", label: "规则", icon: GitFork, tint: "text-orange-fg", keywords: "rule rules gz guize" },
  { id: "mitm", label: "解密与脚本", icon: Shield, tint: "text-teal-fg", keywords: "mitm script ca jmyjb jiemi" },
  { id: "profiles", label: "配置与模块", icon: FileCode2, tint: "text-accent-fg", keywords: "profiles config module conf pzymk peizhi" },
  { id: "settings", label: "设置", icon: Settings, tint: "text-secondary", keywords: "settings preferences sz shezhi" },
];

export function Sidebar({
  activeTab, onSelectTab, status, gatewayStatus, telemetry, resourceIssue, busyAction, mitmBusy, mitmHostCount,
  scriptErrorCount, appVersion, updateAvailable, theme, onThemeChange, profileList, onSwitchProfile,
  onOpenCommands, onCheckForUpdates, onOpenWelcome, onOpenGatewaySettings, onOpenSystemDiagnostics,
  onLogout, onToggleEngine, onRestartEngine, onChangeMode, onToggleSystemProxy, onToggleTun, onToggleMitm,
  writeDisabled = false, className, onCloseDrawer,
}: SidebarProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const profileMenuId = useId();
  const profileMenu = useRef<HTMLDivElement>(null);
  const busy = busyAction !== null || writeDisabled;
  const port = status.mixedListen.match(/:(\d+)$/)?.[1];
  const engineState = status.engineRunning ? "sing-box 运行中" : status.demoMode ? "演示模式" : "引擎已停止";
  const caStatus = status.mitm.ca.trustStatus;
  const caExpired = caStatus === "expired";
  const needsTrust = isLinux
    ? status.mitm.enabled && (caStatus === "missing" || caExpired)
    : status.mitm.enabled && caStatus !== "trusted";
  const gatewayBadge = useGatewayShortBadge(status, gatewayStatus);
  const explicitLan = gatewayStatus?.explicitProxy.lanEnabled ?? false;

  const handleSelectNav = (id: NavTab) => {
    onSelectTab(id);
    onCloseDrawer?.();
  };

  return (
    <aside className={cn("flex w-[236px] shrink-0 flex-col text-sidebar-title", className)}>
      <div className="shrink-0 px-3.5 pt-3.5 pb-2">
        <div className="flex items-center gap-2">
          <span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-selected-soft text-accent-fg">
            <Radio className="size-4" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="truncate font-display text-body leading-[15px] font-semibold" title={capabilities.hostname || undefined}>
              {isLinux ? "Surge Server" : "Surge"}
            </div>
            <div className="mt-0.5 flex min-w-0 items-center gap-1 leading-[13px]">
              <button
                type="button"
                onClick={onOpenWelcome}
                title="非官方独立开源项目，与正版 Surge 无任何关系（点击查看声明）"
                className="shrink-0 rounded-sm text-left text-caption font-medium text-orange-fg hover:underline focus-visible:outline-2 focus-visible:outline-accent"
              >
                {SIDEBAR_UNOFFICIAL_SUBTITLE}
              </button>
              {isLinux && capabilities.hostname && (
                <span className="min-w-0 truncate font-mono text-caption text-secondary" title={capabilities.hostname}>
                  · {capabilities.hostname}
                </span>
              )}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            {status.engineRunning && (
              <Button variant="plain" square title="重启内核" aria-label="重启内核" disabled={busy} onClick={onRestartEngine}>
                <RotateCw className="size-3.5" aria-hidden="true" />
              </Button>
            )}
            <Button
              variant={status.engineRunning ? "secondary" : "primary"}
              disabled={busy}
              onClick={onToggleEngine}
              icon={status.engineRunning ? <Square className="size-2.5" /> : <Play className="size-2.5 fill-current" />}
            >
              {status.engineRunning ? "停止" : "启动"}
            </Button>
            {onCloseDrawer && (
              <Button variant="plain" square aria-label="收起侧栏" onClick={onCloseDrawer} className="ml-0.5">
                <X className="size-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        </div>

        <div className="mt-1.5 flex items-center gap-1.5 text-xs text-sidebar-header">
          <span role="img" aria-label={engineState} title={engineState} className="flex shrink-0 pl-0.5">
            {status.engineRunning
              ? <span className="running-dot size-1.5 rounded-full bg-green" />
              : <StatusDot tone={status.demoMode ? "teal" : status.dataPlaneState === "error" ? "red" : "gray"} />}
          </span>
          <button
            type="button"
            title={status.activeProfileName}
            aria-label={`切换配置档，当前 ${status.activeProfileName}`}
            popoverTarget={profileMenuId}
            disabled={busy}
            onClick={(event) => {
              const bounds = event.currentTarget.getBoundingClientRect();
              profileMenu.current?.style.setProperty("top", `${bounds.bottom + 4}px`);
            }}
            className="flex min-w-0 items-center gap-1 rounded-md px-1 py-1 font-mono hover:bg-hover hover:text-primary"
          >
            <span className="truncate">{status.activeProfileName}</span>
            <ChevronDown className="size-3 shrink-0" aria-hidden="true" />
          </button>
          {capabilities.features.demoMode && status.demoMode && !status.engineRunning && (
            <span className="shrink-0 text-caption text-teal-fg">演示</span>
          )}
          {port && <span className="ml-auto shrink-0 font-mono tabular-nums">:{port}</span>}
          <div
            ref={profileMenu}
            id={profileMenuId}
            popover="auto"
            aria-label="配置档"
            className="fixed inset-auto left-3.5 m-0 max-h-52 w-52 overflow-auto rounded-lg border border-outline-strong bg-surface-raised p-1 text-primary shadow-overlay"
          >
            {profileList.map((name) => {
              const selected = name === status.activeProfileName;
              return (
                <button
                  key={name}
                  type="button"
                  aria-current={selected ? "true" : undefined}
                  onClick={() => {
                    profileMenu.current?.hidePopover();
                    if (!selected) {
                      onSwitchProfile(name);
                      onCloseDrawer?.();
                    }
                  }}
                  className={cn("flex min-h-7 w-full items-center gap-1.5 rounded-md px-2 text-left text-xs hover:bg-hover", selected && "bg-selected-soft text-accent-fg")}
                >
                  <span className="min-w-0 flex-1 truncate font-mono">{name}</span>
                  {selected && <Check aria-hidden="true" className="size-3.5 shrink-0" />}
                </button>
              );
            })}
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            onCloseDrawer?.();
            onOpenCommands();
          }}
          className="mt-2 flex h-7 w-full items-center gap-2 rounded-md border border-outline bg-surface-subtle px-2 text-left text-xs text-secondary hover:border-outline-strong hover:bg-hover"
        >
          <Search className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="flex-1">搜索或命令</span>
          <kbd className="hidden rounded-sm border border-outline-strong bg-surface px-1 font-mono text-caption md:inline">Ctrl+K</kbd>
        </button>
      </div>

      <div className="shrink-0 border-b border-separator px-3.5 pb-2.5">
        <div className="mb-1 text-caption font-semibold text-sidebar-header">出站模式</div>
        <SegmentedControl fill aria-label="出站模式" options={MODE_OPTIONS} value={status.outboundMode} onChange={onChangeMode} disabled={busy} />
        <div className="mt-1.5">
          {capabilities.features.systemProxy && (
            <SwitchRow
              label="系统代理"
              description={status.systemProxy.enabled ? status.systemProxy.server : "WinInet 未接管"}
              checked={status.systemProxy.enabled}
              disabled={busy}
              onChange={onToggleSystemProxy}
            />
          )}

          {capabilities.features.lanExplicitProxy && (
            <button
              type="button"
              onClick={() => {
                onOpenGatewaySettings?.();
                onCloseDrawer?.();
              }}
              className="-mx-1 flex min-h-9 w-[calc(100%+0.5rem)] items-center gap-2 rounded-md px-1 text-left transition-colors hover:bg-hover"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 text-xs font-medium">
                  <span>显式代理</span>
                  <Tag tone={explicitLan ? "teal" : "gray"}>{explicitLan ? "LAN 允许" : "仅本机"}</Tag>
                </div>
                <div className="truncate font-mono text-caption leading-tight text-sidebar-header">
                  {status.mixedListen || "127.0.0.1:6152"}
                </div>
              </div>
              <ChevronRight className="size-3.5 shrink-0 text-tertiary" aria-hidden="true" />
            </button>
          )}

          {capabilities.features.localTun && (
            <SwitchRow
              label={isLinux ? "本机 TUN" : "增强模式"}
              description={
                isLinux ? (
                  capabilities.localTunCapable || status.tunEnabled ? (
                    "surgetun0 · 仅本机 IPv4"
                  ) : (
                    <button
                      type="button"
                      className="rounded-sm text-accent-fg hover:underline"
                      onClick={() => {
                        onOpenGatewaySettings?.();
                        onCloseDrawer?.();
                      }}
                    >
                      需配置 systemd tun.conf
                    </button>
                  )
                ) : status.isElevated ? (
                  "WinTun 透明分流"
                ) : (
                  <button type="button" className="rounded-sm text-accent-fg hover:underline" onClick={() => handleSelectNav("settings")}>
                    需要管理员权限
                  </button>
                )
              }
              checked={status.tunEnabled}
              disabled={
                busy ||
                (isLinux
                  ? !capabilities.localTunCapable && !status.tunEnabled
                  : !status.isElevated && !status.tunEnabled)
              }
              onChange={onToggleTun}
            />
          )}

          {capabilities.features.lanGateway && (
            <button
              type="button"
              onClick={() => {
                onOpenGatewaySettings?.();
                onCloseDrawer?.();
              }}
              className="-mx-1 flex min-h-9 w-[calc(100%+0.5rem)] items-center gap-2 rounded-md px-1 text-left transition-colors hover:bg-hover"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 text-xs font-medium">
                  <span>旁路网关</span>
                  <Tag tone={gatewayBadge.tone}>{gatewayBadge.label}</Tag>
                  {gatewayBadge.ipv6Warn && (
                    <span title="IPv6 部分接管" aria-label="IPv6 部分接管">
                      <StatusDot tone="orange" />
                    </span>
                  )}
                </div>
                <div className="truncate text-caption leading-tight text-sidebar-header">
                  {gatewayStatus?.config.lanInterface
                    ? `${gatewayStatus.config.lanInterface} · ${formatFailurePolicyLabel(gatewayStatus.config.failurePolicy)}`
                    : "配置单网卡透明接管"}
                </div>
              </div>
              <ChevronRight className="size-3.5 shrink-0 text-tertiary" aria-hidden="true" />
            </button>
          )}

          <SwitchRow
            label="HTTPS 解密"
            description={mitmHostCount ? `${mitmHostCount} 个匹配主机名` : "未配置解密主机名"}
            checked={status.mitm.enabled}
            disabled={mitmBusy || writeDisabled}
            badge={
              needsTrust ? (
                <Tag tone={caExpired ? "red" : "orange"}>
                  {caExpired ? "CA 已过期" : isLinux ? "CA 未生成" : "CA 待信任"}
                </Tag>
              ) : isLinux && status.mitm.enabled ? (
                <Tag tone="gray">终端手动信任</Tag>
              ) : undefined
            }
            onChange={onToggleMitm}
          />
        </div>
      </div>

      <nav aria-label="主导航" className="min-h-0 flex-1 space-y-px overflow-y-auto px-2 py-2">
        {NAV_ITEMS.map(({ id, label, icon: Icon, tint }, index) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              aria-current={active ? "page" : undefined}
              aria-keyshortcuts={`Control+${index + 1}`}
              onClick={() => handleSelectNav(id)}
              className={cn("relative flex h-8 w-full items-center gap-2.5 rounded-md pr-2 pl-3 text-left text-body transition-colors hover:bg-hover", active && "bg-selected-soft font-medium")}
            >
              {active && <span aria-hidden="true" className="absolute left-0.5 h-4 w-[3px] rounded-full bg-accent" />}
              <Icon className={cn("size-4 shrink-0", tint)} strokeWidth={1.8} aria-hidden="true" />
              <span className="flex-1 truncate">{label}</span>
              {id === "requests" && telemetry.activeConnections > 0 && (
                <span aria-label={`${telemetry.activeConnections} 条活跃连接`} className="rounded-full bg-control px-1.5 font-mono text-caption text-secondary tabular-nums">
                  {telemetry.activeConnections}
                </span>
              )}
              {id === "mitm" && scriptErrorCount > 0 && (
                <span className="inline-flex" role="img" aria-label={`${scriptErrorCount} 条脚本错误`} title={`${scriptErrorCount} 条脚本错误`}>
                  <StatusDot tone="red" />
                </span>
              )}
              {id === "profiles" && <ResourceIssueDot tone={resourceIssue} />}
              {id === "settings" && isLinux && gatewayBadge.fault && (
                <span className="inline-flex" role="img" aria-label="旁路网关告警" title="旁路网关告警">
                  <StatusDot tone={gatewayBadge.tone === "red" ? "red" : "orange"} />
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <footer className="shrink-0 border-t border-separator px-3.5 pt-2 pb-2.5">
        <div className="mb-2 grid grid-cols-2 gap-2">
          <TrafficRate label="下载" icon={ArrowDown} tint="text-accent-fg" rate={telemetry.downloadBps} total={telemetry.totalDownloadBytes} />
          <TrafficRate label="上传" icon={ArrowUp} tint="text-teal-fg" rate={telemetry.uploadBps} total={telemetry.totalUploadBytes} />
        </div>
        <div className="flex items-center justify-between gap-1">
          {capabilities.features.appSelfUpdate ? (
            <button
              type="button"
              onClick={onCheckForUpdates}
              className="flex min-w-0 items-center gap-1.5 rounded-md px-1 py-1 text-caption text-secondary hover:bg-hover hover:text-primary"
              title={updateAvailable ? "发现新版本" : "检查更新"}
            >
              {appVersion && <span className="truncate font-mono tabular-nums">v{appVersion} ·</span>}
              <span className="shrink-0">更新</span>
              {updateAvailable && <span role="img" aria-label="发现新版本" className="size-1.5 shrink-0 rounded-full bg-accent" />}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                onOpenSystemDiagnostics?.();
                onCloseDrawer?.();
              }}
              className="flex min-w-0 items-center gap-1 rounded-md px-1 py-1 text-caption text-secondary hover:bg-hover hover:text-primary"
              title="查看服务诊断与升级指引"
            >
              <span className="truncate font-mono tabular-nums">
                {appVersion ? `v${appVersion}` : capabilities.version ? `v${capabilities.version}` : "Linux Server"}
              </span>
            </button>
          )}
          <div className="flex shrink-0 items-center gap-1">
            <SegmentedControl size="sm" aria-label="主题" options={THEME_ICON_OPTIONS} value={theme} onChange={onThemeChange} />
            {isLinux && onLogout && (
              <Button
                variant="plain"
                square
                title="退出登录"
                aria-label="退出登录"
                onClick={onLogout}
              >
                <LogOut className="size-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        </div>
      </footer>
    </aside>
  );
}

function SwitchRow({ label, description, checked, disabled, onChange, badge }: {
  label: string;
  description: ReactNode;
  checked: boolean;
  disabled: boolean;
  onChange: () => void;
  badge?: ReactNode;
}) {
  return (
    <div className="flex min-h-9 items-center gap-2">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5 text-xs font-medium">{label}{badge}</div>
        <div className="truncate text-caption leading-tight text-sidebar-header">{description}</div>
      </div>
      <Switch label={label} checked={checked} disabled={disabled} onChange={onChange} />
    </div>
  );
}

function TrafficRate({ icon: Icon, tint, label, rate, total }: {
  icon: LucideIcon;
  tint: string;
  label: string;
  rate: number;
  total: number;
}) {
  return (
    <div className="flex min-w-0 items-start gap-1.5" aria-label={label}>
      <Icon className={cn("mt-0.5 size-3.5 shrink-0", tint)} aria-hidden="true" />
      <div className="min-w-0 font-mono tabular-nums">
        <div className="truncate text-xs font-semibold text-primary" title={formatSpeed(rate)}>{formatSpeed(rate)}</div>
        <div className="truncate text-caption text-secondary" title={`累计 ${formatBytes(total)}`}>{formatBytes(total)}</div>
      </div>
    </div>
  );
}
