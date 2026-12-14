import { useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  BookOpen,
  Check,
  ChevronRight,
  FileCode2,
  Gauge,
  GitFork,
  Layers,
  LayoutGrid,
  LogOut,
  Monitor,
  Moon,
  PanelLeftOpen,
  Play,
  Radio,
  RotateCw,
  Settings,
  Shield,
  Square,
  Sun,
} from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { formatBytes, formatSpeed } from "../lib/format";
import type { ThemePreference } from "../lib/theme";
import type { GatewayStatus } from "../types/server";
import type { NavTab, OutboundMode, RuntimeStatus, TelemetrySnapshot } from "../types/surge";
import { ResourceIssueDot } from "./ExternalResourceUi";
import { useGatewayShortBadge } from "./GatewayPanel";
import { MODE_OPTIONS, NAV_ITEMS, Sidebar, THEME_OPTIONS, type SidebarProps } from "./Sidebar";
import { BottomSheet, Button, cn, GroupedList, Row, SegmentedControl, Select, StatusDot, Switch, Tag } from "./ui";

const PRIMARY_MOBILE_TABS: Array<{ id: NavTab; label: string; icon: typeof Gauge }> = [
  { id: "overview", label: "概览", icon: Gauge },
  { id: "requests", label: "请求", icon: Activity },
  { id: "policies", label: "策略", icon: Layers },
  { id: "profiles", label: "配置", icon: FileCode2 },
];

const MORE_MOBILE_TABS: Array<{ id: NavTab; label: string; desc: string; icon: typeof GitFork; tint: string }> = [
  { id: "rules", label: "规则", desc: "规则测试器与当前生效规则", icon: GitFork, tint: "text-orange-fg" },
  { id: "mitm", label: "解密与脚本", desc: "MITM 证书、重写规则与脚本日志", icon: Shield, tint: "text-teal-fg" },
  { id: "settings", label: "设置", desc: "网关入口、接入恢复、安全与诊断", icon: Settings, tint: "text-secondary" },
];

const TAB_TITLES: Record<NavTab, string> = {
  overview: "概览",
  requests: "请求",
  policies: "策略组",
  rules: "规则",
  mitm: "解密与脚本",
  profiles: "配置与模块",
  settings: "设置",
};

const MODE_SHORT_LABEL: Record<OutboundMode, string> = {
  rule: "规则",
  global: "全局",
  direct: "直连",
};

const NEXT_THEME: Record<ThemePreference, ThemePreference> = {
  system: "light",
  light: "dark",
  dark: "system",
};

export function TabletRail(props: SidebarProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);
  const gatewayBadge = useGatewayShortBadge(props.status, props.gatewayStatus);

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (drawerOpen && !modal.open) modal.showModal();
    else if (!drawerOpen && modal.open) modal.close();
  }, [drawerOpen]);

  const ThemeIcon = props.theme === "light" ? Sun : props.theme === "dark" ? Moon : Monitor;

  return (
    <>
      <aside className="hidden w-[calc(64px+var(--safe-left))] shrink-0 flex-col items-center pt-[max(0.625rem,var(--safe-top))] pb-[max(0.625rem,var(--safe-bottom))] pl-[var(--safe-left)] text-sidebar-title md:flex lg:hidden">
        <div className="flex flex-col items-center gap-1.5 pb-2">
          <div className="relative flex size-9 items-center justify-center rounded-lg bg-selected-soft text-accent-fg">
            <Radio className="size-4" aria-hidden="true" />
            <span
              className={cn(
                "absolute -right-0.5 -bottom-0.5 size-2 rounded-full ring-2 ring-backdrop",
                props.status.engineRunning
                  ? "bg-green"
                  : props.status.dataPlaneState === "error"
                    ? "bg-red"
                    : "bg-tertiary"
              )}
              aria-hidden="true"
            />
          </div>
          <button
            type="button"
            aria-label="展开侧边栏"
            title="展开侧边栏"
            onClick={() => setDrawerOpen(true)}
            className="flex size-11 items-center justify-center rounded-lg text-secondary transition-colors hover:bg-hover hover:text-primary"
          >
            <PanelLeftOpen className="size-4" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="主导航（平板图标栏）" className="flex min-h-0 flex-1 flex-col items-center gap-1 overflow-y-auto py-1">
          {NAV_ITEMS.map(({ id, label, icon: Icon, tint }) => {
            const active = props.activeTab === id;
            return (
              <button
                key={id}
                type="button"
                aria-label={label}
                title={label}
                aria-current={active ? "page" : undefined}
                onClick={() => props.onSelectTab(id)}
                className={cn(
                  "relative flex size-11 shrink-0 items-center justify-center rounded-lg transition-colors hover:bg-hover",
                  active && "bg-selected-soft"
                )}
              >
                {active && (
                  <span aria-hidden="true" className="absolute left-0.5 h-5 w-[3px] rounded-full bg-accent" />
                )}
                <Icon className={cn("size-4.5", tint)} strokeWidth={1.8} aria-hidden="true" />
                {id === "requests" && props.telemetry.activeConnections > 0 && (
                  <span className="absolute top-1 right-1 min-w-4 rounded-full bg-accent px-1 text-center font-mono text-[10px] leading-3.5 text-white tabular-nums">
                    {props.telemetry.activeConnections > 99 ? "99+" : props.telemetry.activeConnections}
                  </span>
                )}
                {id === "mitm" && props.scriptErrorCount > 0 && (
                  <span className="absolute top-2 right-2">
                    <StatusDot tone="red" />
                  </span>
                )}
                {id === "profiles" && props.resourceIssue && (
                  <span className="absolute top-2 right-2">
                    <ResourceIssueDot tone={props.resourceIssue} />
                  </span>
                )}
                {id === "settings" && isLinux && gatewayBadge.fault && (
                  <span className="absolute top-2 right-2">
                    <StatusDot tone={gatewayBadge.tone === "red" ? "red" : "orange"} />
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="flex flex-col items-center gap-1 border-t border-separator pt-2">
          <button
            type="button"
            title={`切换外观主题（当前：${THEME_OPTIONS.find((t) => t.value === props.theme)?.label ?? props.theme}）`}
            aria-label="切换外观主题"
            onClick={() => props.onThemeChange(NEXT_THEME[props.theme])}
            className="flex size-11 items-center justify-center rounded-lg text-secondary hover:bg-hover hover:text-primary"
          >
            <ThemeIcon className="size-4" aria-hidden="true" />
          </button>
          {isLinux && props.onLogout && (
            <button
              type="button"
              title="退出登录"
              aria-label="退出登录"
              onClick={props.onLogout}
              className="flex size-11 items-center justify-center rounded-lg text-secondary hover:bg-hover hover:text-primary"
            >
              <LogOut className="size-4" aria-hidden="true" />
            </button>
          )}
        </div>
      </aside>

      {drawerOpen && (
        <dialog
          ref={dialogRef}
          aria-label="导航侧边栏"
          className="drawer-enter fixed inset-y-0 left-0 right-auto m-0 h-[100dvh] max-h-none w-[calc(248px+var(--safe-left))] overflow-hidden border-r border-outline-strong bg-panel-solid p-0 pl-[var(--safe-left)] text-primary shadow-overlay open:flex"
          onCancel={(event) => {
            event.preventDefault();
            setDrawerOpen(false);
          }}
          onPointerDown={(event) => {
            const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
            pressedBackdrop.current =
              event.target === event.currentTarget &&
              (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom);
          }}
          onClick={(event) => {
            if (pressedBackdrop.current && event.target === event.currentTarget) setDrawerOpen(false);
            pressedBackdrop.current = false;
          }}
        >
          <Sidebar {...props} className="w-full" onCloseDrawer={() => setDrawerOpen(false)} />
        </dialog>
      )}
    </>
  );
}

interface MobileTopBarProps {
  activeTab: NavTab;
  status: RuntimeStatus;
  gatewayStatus: GatewayStatus | null;
  onOpenQuickControl: () => void;
  onOpenMore: () => void;
}

export function MobileTopBar({
  activeTab,
  status,
  gatewayStatus,
  onOpenQuickControl,
  onOpenMore,
}: MobileTopBarProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const isSecondary = activeTab === "rules" || activeTab === "mitm" || activeTab === "settings";
  const gatewayBadge = useGatewayShortBadge(status, gatewayStatus);

  return (
    <header className="flex shrink-0 items-center justify-between gap-2 border-b border-separator bg-panel-solid/95 pt-[var(--safe-top)] pr-[max(12px,var(--safe-right))] pl-[max(12px,var(--safe-left))] backdrop-blur-md md:hidden">
      <div className="flex min-h-[var(--mobile-topbar-h)] min-w-0 flex-1 items-center gap-2">
        <span className="grid size-7 shrink-0 place-items-center rounded-lg bg-selected-soft text-accent-fg">
          <Radio className="size-3.5" aria-hidden="true" />
        </span>
        <div className="min-w-0">
          <h1 className="truncate font-display text-[16px] leading-tight font-semibold text-primary">
            {TAB_TITLES[activeTab]}
          </h1>
          {isSecondary && (
            <button
              type="button"
              onClick={onOpenMore}
              className="touch-target inline-flex max-w-full items-center truncate text-caption leading-tight text-accent-fg hover:underline"
            >
              更多菜单 ▾
            </button>
          )}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          onClick={onOpenQuickControl}
          aria-label="打开快捷控制面板"
          className="touch-target inline-flex min-h-9 items-center gap-1.5 rounded-full border border-outline bg-surface px-2.5 py-1 text-xs font-medium text-primary shadow-card active:bg-pressed"
        >
          {status.engineRunning ? (
            <span className="running-dot size-2 rounded-full bg-green" />
          ) : (
            <StatusDot tone={status.dataPlaneState === "error" ? "red" : "gray"} />
          )}
          <span>{MODE_SHORT_LABEL[status.outboundMode]}</span>
          {isLinux && (gatewayBadge.fault || gatewayBadge.ipv6Warn) && (
            <span
              className={cn(
                "size-2 rounded-full",
                gatewayBadge.tone === "red" ? "bg-red" : "bg-orange"
              )}
              aria-hidden="true"
            />
          )}
        </button>
      </div>
    </header>
  );
}

interface MobileTabBarProps {
  activeTab: NavTab;
  activeConnections: number;
  resourceIssue?: "red" | "orange";
  scriptErrorCount: number;
  gatewayFault: boolean;
  hidden?: boolean;
  onSelectTab: (tab: NavTab) => void;
  onOpenMore: () => void;
}

export function MobileTabBar({
  activeTab,
  activeConnections,
  resourceIssue,
  scriptErrorCount,
  gatewayFault,
  hidden,
  onSelectTab,
  onOpenMore,
}: MobileTabBarProps) {
  if (hidden) return null;

  const moreActive = activeTab === "rules" || activeTab === "mitm" || activeTab === "settings";
  const moreHasIssue = scriptErrorCount > 0 || gatewayFault;

  return (
    <nav
      aria-label="底部导航"
      className="grid shrink-0 grid-cols-5 border-t border-separator bg-panel-solid/95 pr-[var(--safe-right)] pb-[var(--safe-bottom)] pl-[var(--safe-left)] backdrop-blur-md md:hidden"
    >
      {PRIMARY_MOBILE_TABS.map(({ id, label, icon: Icon }) => {
        const active = activeTab === id;
        return (
          <button
            key={id}
            type="button"
            aria-current={active ? "page" : undefined}
            onClick={() => onSelectTab(id)}
            className={cn(
              "mobile-tabbar-btn relative flex min-h-[var(--mobile-tabbar-h)] flex-col items-center justify-center gap-0.5 px-1 text-caption font-medium transition-colors",
              active ? "text-accent-fg" : "text-secondary active:bg-pressed"
            )}
          >
            {active && (
              <span aria-hidden="true" className="absolute top-0 left-1/2 h-[2px] w-8 -translate-x-1/2 rounded-full bg-accent" />
            )}
            <span className="relative shrink-0">
              <Icon className="mobile-tabbar-icon size-5" strokeWidth={active ? 2.1 : 1.7} aria-hidden="true" />
              {id === "requests" && activeConnections > 0 && (
                <span className="absolute -top-1.5 -right-3 min-w-4 rounded-full bg-accent px-1 text-center font-mono text-[10px] leading-3.5 text-white tabular-nums">
                  {activeConnections > 99 ? "99+" : activeConnections}
                </span>
              )}
              {id === "profiles" && resourceIssue && (
                <span className="absolute -top-0.5 -right-1.5">
                  <ResourceIssueDot tone={resourceIssue} />
                </span>
              )}
            </span>
            <span className="truncate leading-tight">{label}</span>
          </button>
        );
      })}

      <button
        type="button"
        aria-current={moreActive ? "page" : undefined}
        aria-haspopup="dialog"
        onClick={onOpenMore}
        className={cn(
          "mobile-tabbar-btn relative flex min-h-[var(--mobile-tabbar-h)] flex-col items-center justify-center gap-0.5 px-1 text-caption font-medium transition-colors",
          moreActive ? "text-accent-fg" : "text-secondary active:bg-pressed"
        )}
      >
        {moreActive && (
          <span aria-hidden="true" className="absolute top-0 left-1/2 h-[2px] w-8 -translate-x-1/2 rounded-full bg-accent" />
        )}
        <span className="relative shrink-0">
          <LayoutGrid className="mobile-tabbar-icon size-5" strokeWidth={moreActive ? 2.1 : 1.7} aria-hidden="true" />
          {moreHasIssue && (
            <span className="absolute -top-0.5 -right-1.5">
              <StatusDot tone="red" />
            </span>
          )}
        </span>
        <span className="truncate leading-tight">{moreActive ? TAB_TITLES[activeTab] : "更多"}</span>
      </button>
    </nav>
  );
}

interface MobileMoreSheetProps {
  open: boolean;
  activeTab: NavTab;
  scriptErrorCount: number;
  gatewayFault: boolean;
  theme: ThemePreference;
  onThemeChange: (t: ThemePreference) => void;
  onSelectTab: (tab: NavTab) => void;
  onOpenWelcome: () => void;
  onLogout?: () => void;
  onClose: () => void;
}

export function MobileMoreSheet({
  open,
  activeTab,
  scriptErrorCount,
  gatewayFault,
  theme,
  onThemeChange,
  onSelectTab,
  onOpenWelcome,
  onLogout,
  onClose,
}: MobileMoreSheetProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);

  return (
    <BottomSheet open={open} title="更多功能" onClose={onClose}>
      <div className="space-y-4">
        <div className="space-y-1.5">
          {MORE_MOBILE_TABS.map(({ id, label, desc, icon: Icon, tint }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  onSelectTab(id);
                  onClose();
                }}
                className={cn(
                  "flex min-h-[52px] w-full items-center gap-3 rounded-xl border px-3.5 py-2.5 text-left transition-colors",
                  active
                    ? "border-accent/30 bg-selected-soft text-accent-fg"
                    : "border-outline bg-surface text-primary hover:bg-hover"
                )}
              >
                <Icon className={cn("size-5 shrink-0", active ? "text-accent-fg" : tint)} aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-body font-medium">
                    <span>{label}</span>
                    {id === "mitm" && scriptErrorCount > 0 && <Tag tone="red">{scriptErrorCount} 异常</Tag>}
                    {id === "settings" && isLinux && gatewayFault && <Tag tone="red">网关告警</Tag>}
                  </div>
                  <div className="truncate text-caption text-secondary">{desc}</div>
                </div>
                {active ? (
                  <Check className="size-4 shrink-0 text-accent-fg" aria-hidden="true" />
                ) : (
                  <ChevronRight className="size-4 shrink-0 text-tertiary" aria-hidden="true" />
                )}
              </button>
            );
          })}
        </div>

        <GroupedList>
          <div className="space-y-2 px-3.5 py-3">
            <div className="text-xs font-medium text-secondary">外观主题</div>
            <SegmentedControl
              fill
              aria-label="外观主题"
              value={theme}
              onChange={onThemeChange}
              options={THEME_OPTIONS.map(({ value, label }) => ({ value, label }))}
            />
          </div>
          <button
            type="button"
            onClick={() => {
              onClose();
              onOpenWelcome();
            }}
            className="flex min-h-12 w-full items-center gap-3 px-3.5 py-2 text-left text-body text-label hover:bg-hover"
          >
            <BookOpen className="size-4 text-secondary" aria-hidden="true" />
            <span className="flex-1">免责声明与开源信息</span>
            <ChevronRight className="size-4 text-tertiary" aria-hidden="true" />
          </button>
          {isLinux && onLogout && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onLogout();
              }}
              className="flex min-h-12 w-full items-center gap-3 px-3.5 py-2 text-left text-body text-red-fg hover:bg-red/10"
            >
              <LogOut className="size-4" aria-hidden="true" />
              <span className="flex-1 font-medium">退出登录</span>
            </button>
          )}
        </GroupedList>
      </div>
    </BottomSheet>
  );
}

interface QuickControlSheetProps {
  open: boolean;
  status: RuntimeStatus;
  gatewayStatus: GatewayStatus | null;
  telemetry: TelemetrySnapshot;
  profileList: string[];
  busyAction: string | null;
  mitmBusy: boolean;
  writeDisabled?: boolean;
  onToggleEngine: () => void;
  onRestartEngine: () => void;
  onChangeMode: (mode: OutboundMode) => void;
  onSwitchProfile: (name: string) => void;
  onToggleSystemProxy: () => void;
  onToggleTun: () => void;
  onToggleMitm: () => void;
  onOpenGatewaySettings?: () => void;
  onLogout?: () => void;
  onClose: () => void;
}

export function QuickControlSheet({
  open,
  status,
  gatewayStatus,
  telemetry,
  profileList,
  busyAction,
  mitmBusy,
  writeDisabled = false,
  onToggleEngine,
  onRestartEngine,
  onChangeMode,
  onSwitchProfile,
  onToggleSystemProxy,
  onToggleTun,
  onToggleMitm,
  onOpenGatewaySettings,
  onLogout,
  onClose,
}: QuickControlSheetProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const busy = busyAction !== null || writeDisabled;
  const gatewayBadge = useGatewayShortBadge(status, gatewayStatus);

  return (
    <BottomSheet
      open={open}
      title="快捷控制"
      subtitle={status.engineRunning ? `sing-box 运行中 · ${status.mixedListen}` : "代理引擎未启动"}
      onClose={onClose}
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-2">
          <Button
            size="lg"
            variant={status.engineRunning ? "secondary" : "primary"}
            disabled={busy}
            onClick={onToggleEngine}
            icon={status.engineRunning ? <Square className="size-3.5" /> : <Play className="size-3.5 fill-current" />}
          >
            {status.engineRunning ? "停止引擎" : "启动引擎"}
          </Button>
          <Button
            size="lg"
            variant="secondary"
            disabled={busy || !status.engineRunning}
            onClick={onRestartEngine}
            icon={<RotateCw className="size-3.5" />}
          >
            重启内核
          </Button>
        </div>

        <div className="space-y-1.5">
          <div className="text-xs font-medium text-secondary">出站模式</div>
          <SegmentedControl
            fill
            aria-label="出站模式"
            options={MODE_OPTIONS}
            value={status.outboundMode}
            onChange={onChangeMode}
            disabled={busy}
          />
        </div>

        <div className="space-y-1.5">
          <label className="block text-xs font-medium text-secondary" htmlFor="quick-profile-select">
            当前配置档
          </label>
          <Select
            id="quick-profile-select"
            value={status.activeProfileName}
            disabled={busy}
            onChange={(e) => {
              onSwitchProfile(e.target.value);
              onClose();
            }}
          >
            {profileList.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </Select>
        </div>

        <GroupedList>
          {capabilities.features.systemProxy && (
            <Row
              label="系统代理"
              sub={status.systemProxy.enabled ? status.systemProxy.server : "未启用"}
              trailing={<Switch label="系统代理" checked={status.systemProxy.enabled} disabled={busy} onChange={onToggleSystemProxy} />}
            />
          )}
          {capabilities.features.localTun && (
            <Row
              label={isLinux ? "本机 TUN (surgetun0)" : "增强模式"}
              sub={
                isLinux ? (
                  capabilities.localTunCapable || status.tunEnabled ? (
                    "仅本机 IPv4"
                  ) : (
                    <button
                      type="button"
                      className="text-accent-fg hover:underline"
                      onClick={() => {
                        onClose();
                        onOpenGatewaySettings?.();
                      }}
                    >
                      需配置 systemd tun.conf
                    </button>
                  )
                ) : status.isElevated ? (
                  "WinTun"
                ) : (
                  "需管理员权限"
                )
              }
              trailing={
                <Switch
                  label={isLinux ? "本机 TUN" : "增强模式"}
                  checked={status.tunEnabled}
                  disabled={busy || (isLinux ? !capabilities.localTunCapable && !status.tunEnabled : !status.isElevated && !status.tunEnabled)}
                  onChange={onToggleTun}
                />
              }
            />
          )}
          {capabilities.features.lanGateway && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenGatewaySettings?.();
              }}
              className="flex min-h-12 w-full items-center justify-between gap-2 px-3.5 py-2 text-left hover:bg-hover"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-body text-label">
                  <span>旁路网关</span>
                  <Tag tone={gatewayBadge.tone}>{gatewayBadge.label}</Tag>
                  {gatewayBadge.ipv6Warn && (
                    <span title="IPv6 部分接管" aria-label="IPv6 部分接管">
                      <StatusDot tone="orange" />
                    </span>
                  )}
                </div>
                <div className="text-caption text-secondary">点击管理接口、受管设备与故障策略</div>
              </div>
              <ChevronRight className="size-4 shrink-0 text-tertiary" />
            </button>
          )}
          <Row
            label="HTTPS 解密 (MITM)"
            sub={status.mitm.enabled ? "已开启" : "未开启"}
            trailing={<Switch label="HTTPS 解密" checked={status.mitm.enabled} disabled={mitmBusy || writeDisabled} onChange={onToggleMitm} />}
          />
        </GroupedList>

        <div className="grid grid-cols-2 gap-2 rounded-xl border border-outline bg-surface p-3 font-mono text-xs tabular-nums">
          <div className="flex items-center gap-2">
            <ArrowDown className="size-4 text-accent-fg" aria-hidden="true" />
            <div>
              <div className="font-semibold text-primary">{formatSpeed(telemetry.downloadBps)}</div>
              <div className="text-caption text-secondary">{formatBytes(telemetry.totalDownloadBytes)}</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <ArrowUp className="size-4 text-teal-fg" aria-hidden="true" />
            <div>
              <div className="font-semibold text-primary">{formatSpeed(telemetry.uploadBps)}</div>
              <div className="text-caption text-secondary">{formatBytes(telemetry.totalUploadBytes)}</div>
            </div>
          </div>
        </div>

        {isLinux && onLogout && (
          <Button
            variant="destructive"
            size="lg"
            block
            icon={<LogOut className="size-4" />}
            onClick={() => {
              onClose();
              onLogout();
            }}
          >
            退出当前登录
          </Button>
        )}
      </div>
    </BottomSheet>
  );
}
