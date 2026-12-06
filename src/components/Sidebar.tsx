import {
  Activity,
  ArrowDown,
  ArrowUp,
  FileCode2,
  Gauge,
  GitFork,
  Layers,
  Monitor,
  Moon,
  Play,
  Radio,
  Shield,
  Sparkles,
  Square,
  Sun,
  type LucideIcon,
} from "lucide-react";
import { useTheme, type ThemePreference } from "../lib/theme";
import { splitBytes, splitSpeed } from "../lib/units";
import type { NavTab, OutboundMode, RuntimeStatus, TelemetrySnapshot } from "../types/surge";
import { ResourceIssueDot } from "./ExternalResourceUi";
import { Button, cn, Metric, SegmentedControl, StatusDot, Switch, Tag } from "./ui";
import type { Tone } from "./ui/Tag";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  status: RuntimeStatus;
  telemetry: TelemetrySnapshot;
  resourceIssue?: "red" | "orange";
  busyAction: string | null;
  mitmBusy: boolean;
  mitmHostCount: number;
  scriptErrorCount: number;
  onToggleEngine: () => void;
  onChangeMode: (mode: OutboundMode) => void;
  onToggleSystemProxy: () => void;
  onToggleTun: () => void;
  onToggleDemo: () => void;
  onToggleMitm: () => void;
}

const MODE_OPTIONS: Array<{ value: OutboundMode; label: string }> = [
  { value: "direct", label: "直连" },
  { value: "rule", label: "规则" },
  { value: "global", label: "全局" },
];

const THEME_OPTIONS: Array<{ value: ThemePreference; label: React.ReactNode; title: string }> = [
  { value: "system", label: <Monitor className="size-3" strokeWidth={2} />, title: "跟随系统" },
  { value: "light", label: <Sun className="size-3" strokeWidth={2} />, title: "浅色" },
  { value: "dark", label: <Moon className="size-3" strokeWidth={2} />, title: "深色" },
];

interface NavItem {
  id: NavTab;
  label: string;
  icon: LucideIcon;
  tint: string;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "活动",
    items: [
      { id: "overview", label: "概览", icon: Gauge, tint: "text-sky" },
      { id: "requests", label: "请求", icon: Activity, tint: "text-green" },
    ],
  },
  {
    title: "代理",
    items: [
      { id: "policies", label: "策略组", icon: Layers, tint: "text-purple" },
      { id: "rules", label: "规则", icon: GitFork, tint: "text-orange" },
      { id: "mitm", label: "解密与脚本", icon: Shield, tint: "text-teal" },
      { id: "profiles", label: "配置与模块", icon: FileCode2, tint: "text-teal" },
    ],
  },
];

/**
 * Source list sitting directly on the window backdrop (no fill, no hairline against the panel).
 * Section headers use SidebarHeader (50%), row labels SidebarTitle.
 */
export function Sidebar({
  activeTab,
  onSelectTab,
  status,
  telemetry,
  resourceIssue,
  busyAction,
  mitmBusy,
  mitmHostCount,
  scriptErrorCount,
  onToggleEngine,
  onChangeMode,
  onToggleSystemProxy,
  onToggleTun,
  onToggleDemo,
  onToggleMitm,
}: SidebarProps) {
  const [theme, setTheme] = useTheme();
  const isRunning = status.engineRunning;
  const statusText = isRunning ? "sing-box 运行中" : status.demoMode ? "演示流量追踪中" : "引擎已就绪";
  const port = status.mixedListen.split(":")[1];
  const needsTrust = status.mitm.enabled && status.mitm.ca.trustStatus !== "trusted";
  const caExpired = status.mitm.ca.trustStatus === "expired";

  return (
    <aside className="flex w-56 shrink-0 flex-col text-sidebar-title tabular-nums">
      {/* Header: app, profile, engine control */}
      <div className="px-3.5 pt-4 pb-3">
        <div className="flex items-center gap-2.5">
          <Radio className="size-5 shrink-0 text-sky" strokeWidth={1.75} />
          <div className="min-w-0 flex-1">
            <div className="text-body leading-tight font-semibold">Surge</div>
            <div className="truncate text-xs leading-tight text-sidebar-header">
              {status.activeProfileName}
            </div>
          </div>
          <Button
            variant={isRunning ? "secondary" : "primary"}
            onClick={onToggleEngine}
            disabled={busyAction === "engine"}
            icon={
              isRunning ? (
                <Square className="size-2.5 fill-current" />
              ) : (
                <Play className="size-2.5 fill-current" />
              )
            }
          >
            {isRunning ? "停止" : "启动"}
          </Button>
        </div>

        <div className="mt-2.5 flex items-center gap-1.5 text-caption text-sidebar-header">
          <StatusDot tone={isRunning ? "green" : status.demoMode ? "teal" : "gray"} />
          <span className="truncate">{statusText}</span>
          {port && <span className="ml-auto font-mono">:{port}</span>}
        </div>
      </div>

      <div className="shrink-0 space-y-2.5 px-3.5 pb-2.5">
        {/* Outbound mode */}
        <div>
          <div className="mb-1 text-caption font-semibold text-sidebar-header">出站模式</div>
          <SegmentedControl
            fill
            aria-label="出站模式"
            options={MODE_OPTIONS}
            value={status.outboundMode}
            onChange={onChangeMode}
          />
        </div>

        {/* Takeover switches */}
        <div className="space-y-1.5">
          <SwitchRow
            label="系统代理"
            sub={status.systemProxy.enabled ? status.systemProxy.server : "WinInet 未接管"}
            checked={status.systemProxy.enabled}
            disabled={busyAction === "sysproxy"}
            onChange={onToggleSystemProxy}
          />
          <SwitchRow
            label="增强模式"
            sub={status.isElevated ? "WinTun 透明分流" : "需管理员权限"}
            checked={status.tunEnabled}
            disabled={busyAction === "tun"}
            badge={status.isElevated ? "管理员" : undefined}
            onChange={onToggleTun}
          />
          <SwitchRow
            label="HTTPS 解密"
            sub={mitmHostCount ? `${mitmHostCount} 个匹配主机名` : "未配置解密主机名"}
            checked={status.mitm.enabled}
            disabled={mitmBusy}
            badge={needsTrust ? caExpired ? "已过期" : "待信任" : undefined}
            badgeTone={caExpired ? "red" : "orange"}
            onChange={onToggleMitm}
          />
          {!isRunning && (
            <SwitchRow
              label="演示模式"
              sub="免启动内核预览规则命中"
              checked={status.demoMode}
              disabled={busyAction === "demo"}
              icon={<Sparkles className="size-3 text-teal" />}
              onChange={onToggleDemo}
            />
          )}
        </div>
      </div>

      {/* Source list */}
      <nav className="min-h-0 flex-1 space-y-3 overflow-y-auto border-t border-separator px-2 py-3">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="mb-0.5 px-2 text-caption font-semibold text-sidebar-header">
              {group.title}
            </div>
            <div className="space-y-px">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                const badge =
                  item.id === "requests" && telemetry.activeConnections > 0
                    ? telemetry.activeConnections
                    : undefined;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => onSelectTab(item.id)}
                    className={cn(
                      "flex h-7 w-full items-center gap-2 rounded-md px-2 text-left text-body transition-colors duration-120",
                      // macOS unemphasised source-list selection: a neutral fill, icon keeps its tint.
                      // Hover is half-strength so it stays distinct from the 10% selected fill.
                      active ? "bg-hover" : "hover:bg-hover/50 active:bg-pressed"
                    )}
                  >
                    <Icon className={cn("size-4 shrink-0", item.tint)} strokeWidth={1.75} />
                    <span className={cn("flex-1 truncate", active && "font-medium")}>{item.label}</span>
                    {item.id === "profiles" && <ResourceIssueDot tone={resourceIssue} />}
                    {item.id === "mitm" && (needsTrust || scriptErrorCount > 0) && (
                      <span
                        className="inline-flex"
                        role="img"
                        aria-label={scriptErrorCount > 0 ? "存在脚本异常" : caExpired ? "CA 已过期" : "CA 待信任"}
                      >
                        <StatusDot tone={scriptErrorCount > 0 || caExpired ? "red" : "orange"} />
                      </span>
                    )}
                    {badge !== undefined && (
                      <span className="rounded-full bg-control px-1.5 text-caption leading-4 text-sidebar-header tabular-nums">
                        {badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Traffic readout + appearance */}
      <div className="space-y-1 border-t border-separator px-3.5 py-3 text-xs tabular-nums">
        <TrafficLine
          icon={<ArrowDown className="size-3 text-download" strokeWidth={2.25} />}
          speed={telemetry.downloadBps}
          total={telemetry.totalDownloadBytes}
        />
        <TrafficLine
          icon={<ArrowUp className="size-3 text-cyan" strokeWidth={2.25} />}
          speed={telemetry.uploadBps}
          total={telemetry.totalUploadBytes}
        />
        <div className="flex items-center justify-between gap-2 pt-1.5">
          <span
            className="text-caption text-sidebar-header"
            title="Android VpnService 接口已预留"
          >
            版本 0.1.0
          </span>
          <SegmentedControl
            aria-label="外观"
            options={THEME_OPTIONS}
            value={theme}
            onChange={setTheme}
          />
        </div>
      </div>
    </aside>
  );
}

function TrafficLine({
  icon,
  speed,
  total,
}: {
  icon: React.ReactNode;
  speed: number;
  total: number;
}) {
  const s = splitSpeed(speed);
  const t = splitBytes(total);
  return (
    <div className="flex items-center gap-1.5">
      {icon}
      <Metric size="sm" value={s.value} unit={s.unit} />
      <span className="ml-auto text-caption text-sidebar-header">
        {t.value} {t.unit}
      </span>
    </div>
  );
}

function SwitchRow({
  label,
  sub,
  checked,
  disabled,
  badge,
  badgeTone = "green",
  icon,
  onChange,
}: {
  label: string;
  sub: string;
  checked: boolean;
  disabled?: boolean;
  badge?: string;
  badgeTone?: Tone;
  icon?: React.ReactNode;
  onChange: () => void;
}) {
  return (
    <div className="flex items-center gap-2">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5 text-body leading-tight">
          {icon}
          <span className="truncate">{label}</span>
          {badge && <Tag tone={badgeTone}>{badge}</Tag>}
        </div>
        <div className="truncate text-caption text-sidebar-header">{sub}</div>
      </div>
      <Switch label={label} checked={checked} disabled={disabled} onChange={onChange} />
    </div>
  );
}
