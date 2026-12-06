import { useMemo, useState } from "react";
import { ChevronRight, Download, HardDriveDownload, Loader2, Sparkles } from "lucide-react";
import { formatBytes, formatExactTime, formatRelativeTime, formatSpeed } from "../lib/format";
import { isReject } from "../lib/policy";
import { splitBytes, splitSpeed } from "../lib/units";
import type {
  ExternalResourcesSnapshot,
  OutboundMode,
  ProfileSummary,
  RuntimeStatus,
  TelemetrySnapshot,
  TrackedRequest,
} from "../types/surge";
import { ResourceHealthTag, ResourceRefreshButton, type ExternalResourceActions } from "./ExternalResourceUi";
import {
  Button,
  Card,
  cn,
  GroupedList,
  Metric,
  PageHeader,
  Row,
  Section,
  Sparkline,
  Tag,
} from "./ui";

interface OverviewViewProps {
  status: RuntimeStatus;
  telemetry: TelemetrySnapshot;
  profile: ProfileSummary | null;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  onOpenExternalResources: () => void;
  installingKernel: boolean;
  onInstallKernel: () => void;
  onEnableDemo: () => void;
  onOpenRequests: () => void;
  onOpenMitm: () => void;
}

const MODE_LABEL: Record<OutboundMode, string> = {
  direct: "直连",
  rule: "规则",
  global: "全局",
};

/** Hosts shown under an expanded process before collapsing the rest into a summary row. */
const MAX_HOSTS = 8;
const MAX_PROCESSES = 10;

interface Traffic {
  count: number;
  up: number;
  down: number;
}

interface ProcessRow extends Traffic {
  name: string;
  hosts: Array<Traffic & { host: string }>;
}

/** Aggregates recent requests into process → host rows, heaviest first. */
function aggregateTraffic(requests: TrackedRequest[]): ProcessRow[] {
  const procs = new Map<string, { row: ProcessRow; hosts: Map<string, Traffic & { host: string }> }>();
  for (const req of requests) {
    let entry = procs.get(req.processName);
    if (!entry) {
      entry = { row: { name: req.processName, count: 0, up: 0, down: 0, hosts: [] }, hosts: new Map() };
      procs.set(req.processName, entry);
    }
    entry.row.count += 1;
    entry.row.up += req.uploadBytes;
    entry.row.down += req.downloadBytes;

    const host = entry.hosts.get(req.targetHost) ?? { host: req.targetHost, count: 0, up: 0, down: 0 };
    host.count += 1;
    host.up += req.uploadBytes;
    host.down += req.downloadBytes;
    entry.hosts.set(req.targetHost, host);
  }

  const total = (t: Traffic) => t.up + t.down;
  return Array.from(procs.values())
    .map(({ row, hosts }) => ({ ...row, hosts: Array.from(hosts.values()).sort((a, b) => total(b) - total(a)) }))
    .sort((a, b) => total(b) - total(a));
}

export function OverviewView({
  status,
  telemetry,
  profile,
  externalResources,
  resourceActions,
  onOpenExternalResources,
  installingKernel,
  onInstallKernel,
  onEnableDemo,
  onOpenRequests,
  onOpenMitm,
}: OverviewViewProps) {
  const history = telemetry.history;
  const maxRate = Math.max(
    1024 * 64,
    ...history.map((h) => Math.max(h.downloadBps, h.uploadBps))
  );

  const processes = useMemo(() => aggregateTraffic(telemetry.requests), [telemetry.requests]);

  const policyMap = new Map<string, number>();
  for (const req of telemetry.requests) {
    policyMap.set(req.finalNode, (policyMap.get(req.finalNode) ?? 0) + 1);
  }
  const topPolicies = Array.from(policyMap.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  const engineLabel = status.engineRunning
    ? "引擎运行中"
    : status.demoMode
      ? "演示流量中"
      : "引擎未启动";

  const down = splitSpeed(telemetry.downloadBps);
  const up = splitSpeed(telemetry.uploadBps);
  const resourcesSummary = externalResources.summary;
  const config = profile?.parsed;
  const mitmHosts = config?.mitm.hostnames.filter((hostname) => !hostname.startsWith("-")).length ?? 0;
  const rewriteCount = (config?.urlRewrites.length ?? 0) + (config?.headerRewrites.length ?? 0) +
    (config?.mapLocals.length ?? 0);
  const scriptCount = config?.scripts.length ?? 0;
  const needsTrust = status.mitm.enabled && status.mitm.ca.trustStatus !== "trusted";
  const caExpired = status.mitm.ca.trustStatus === "expired";
  const resourceCounts = [
    `${resourcesSummary.policyPathCount} 个订阅`,
    `${resourcesSummary.rulesetCount} 个规则集`,
    resourcesSummary.scriptCount > 0 ? `${resourcesSummary.scriptCount} 个远程脚本` : "",
  ].filter(Boolean).join(" · ");
  const mostRecentSync = resourcesSummary.lastSyncAt
    ? `最近同步 ${formatRelativeTime(resourcesSummary.lastSyncAt, resourceActions.nowMs)}`
    : "尚未同步";

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="概览"
        subtitle="实时连接与进程流量"
        actions={
          !status.engineRunning &&
          !status.demoMode && (
            <Button
              onClick={onEnableDemo}
              icon={<Sparkles className="size-3.5 text-teal" />}
            >
              开启演示流量
            </Button>
          )
        }
      />

      <div className="flex-1 space-y-5 overflow-y-auto px-7 pb-7">
        {!status.kernel.installed && (
          <Card className="flex items-center gap-4 px-4 py-3">
            <HardDriveDownload className="size-6 shrink-0 text-sky" strokeWidth={1.5} />
            <div className="min-w-0 flex-1">
              <div className="text-body font-medium">尚未检测到本地 sing-box 核心</div>
              <p className="mt-0.5 text-xs text-secondary">
                底层传输由开源 <code className="font-mono text-primary">sing-box</code> 驱动。
                点击右侧按钮从 GitHub Releases 下载最新稳定版 Windows 内核与{" "}
                <code className="font-mono text-primary">geoip-cn.srs</code> 规则库。
              </p>
            </div>
            <Button
              variant="primary"
              size="md"
              onClick={onInstallKernel}
              disabled={installingKernel}
              icon={
                installingKernel ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <Download className="size-3.5" />
                )
              }
            >
              {installingKernel ? "正在下载内核…" : "下载 sing-box"}
            </Button>
          </Card>
        )}

        {/* Activity cards (SGMActivityViewController) */}
        <div className="grid grid-cols-4 gap-3">
          <ActivityCard
            label="下行"
            value={down.value}
            unit={down.unit}
            sub={`累计 ${formatBytes(telemetry.totalDownloadBytes)}`}
            spark={{ values: history.map((h) => h.downloadBps), color: "var(--download)" }}
          />
          <ActivityCard
            label="上行"
            value={up.value}
            unit={up.unit}
            sub={`累计 ${formatBytes(telemetry.totalUploadBytes)}`}
            spark={{ values: history.map((h) => h.uploadBps), color: "var(--cyan)" }}
          />
          <ActivityCard
            label="活跃连接"
            value={String(telemetry.activeConnections)}
            sub={`最近缓存 ${telemetry.requests.length} 条请求`}
          />
          <ActivityCard label="出站模式" value={MODE_LABEL[status.outboundMode]} sub={engineLabel} />
        </div>

        {/* Traffic chart */}
        <Section
          title="实时吞吐量 · 60 秒"
          action={
            <span className="text-caption text-secondary tabular-nums">
              峰值刻度 {formatSpeed(maxRate)}
            </span>
          }
        >
          <Card className="p-4">
            <div className="mb-3 flex items-center gap-5 text-xs tabular-nums">
              <Legend color="bg-download" label="下行" value={formatSpeed(telemetry.downloadBps)} />
              <Legend color="bg-cyan" label="上行" value={formatSpeed(telemetry.uploadBps)} />
            </div>
            <TrafficChart history={history} maxRate={maxRate} />
          </Card>
        </Section>

        {/* Traffic statistics outline (SGDTrafficStatisticsViewController) */}
        <Section
          title="本地进程流量"
          action={
            <Button variant="plain" onClick={onOpenRequests}>
              查看全部请求
            </Button>
          }
        >
          <TrafficOutline processes={processes} />
        </Section>

        <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-2">
          <Section title="状态">
            <GroupedList>
              <Row
                label="内核"
                sub={status.kernel.installed ? status.kernel.binaryPath : undefined}
                trailing={
                  status.kernel.installed ? (
                    <>
                      <span className="font-mono text-xs">{status.kernel.version ?? "sing-box"}</span>
                      <Tag tone="green">已就绪</Tag>
                    </>
                  ) : (
                    <Tag tone="orange">未安装</Tag>
                  )
                }
              />
              <Row
                label="系统代理"
                sub={status.systemProxy.enabled ? status.systemProxy.server : undefined}
                trailing={status.systemProxy.enabled ? "已开启" : "未启用"}
              />
              <Row
                label="增强模式"
                sub={status.isElevated ? "已具备管理员权限" : "普通用户权限"}
                trailing={status.tunEnabled ? "WinTun" : "标准代理"}
              />
              <Row
                label="HTTPS 解密"
                sub={(status.mitm.enabled || mitmHosts > 0 || rewriteCount > 0 || scriptCount > 0) && (
                  <span className="tabular-nums">{mitmHosts} 个主机名 · {rewriteCount} 条重写与映射 · {scriptCount} 个脚本</span>
                )}
                trailing={
                  <>
                    {needsTrust ? (
                      <Tag tone={caExpired ? "red" : "orange"}>{caExpired ? "CA 已过期" : "CA 未信任"}</Tag>
                    ) : status.mitm.enabled ? <Tag tone="green">已启用</Tag> : <span>未启用</span>}
                    <Button variant="plain" onClick={onOpenMitm}>{caExpired ? "更新证书" : needsTrust ? "信任证书" : "管理"}</Button>
                  </>
                }
              />
              <Row
                label="配置"
                sub={<span className="tabular-nums">{profile?.parsed.rules.length ?? 0} 条规则 · {profile?.parsed.proxies.length ?? 0} 个节点 · {profile?.parsed.proxyGroups.length ?? 0} 个策略组</span>}
                trailing={status.activeProfileName}
              />
              {resourcesSummary.total > 0 && (
                <Row
                  label="外部资源"
                  sub={
                    <span
                      className="tabular-nums"
                      title={`${resourceCounts} · ${resourcesSummary.lastSyncAt ? formatExactTime(resourcesSummary.lastSyncAt) : mostRecentSync}`}
                    >
                      {resourceCounts} · {mostRecentSync}
                    </span>
                  }
                  trailing={
                    <>
                      <ResourceHealthTag health={resourcesSummary} />
                      <ResourceRefreshButton
                        square
                        variant="plain"
                        aria-label="刷新全部外部资源"
                        title="刷新全部外部资源"
                        syncing={resourceActions.isAnySyncing}
                        onClick={resourceActions.refreshAll}
                      />
                      <Button variant="plain" onClick={onOpenExternalResources}>查看</Button>
                    </>
                  }
                />
              )}
              <Row
                label="本地混合代理"
                trailing={<span className="font-mono text-xs">{status.mixedListen}</span>}
              />
            </GroupedList>
          </Section>

          <Section title="出站策略分布" action={<span className="text-caption text-secondary">基于最近请求</span>}>
            {topPolicies.length === 0 ? (
              <GroupedList>
                <div className="px-4 py-8 text-center text-xs text-secondary">等待连接命中规则…</div>
              </GroupedList>
            ) : (
              <GroupedList>
                {topPolicies.map(([node, count]) => {
                  const total = Math.max(1, telemetry.requests.length);
                  const pct = Math.round((count / total) * 100);
                  const upper = node.toUpperCase();
                  const bar = isReject(node) ? "bg-red" : upper === "DIRECT" ? "bg-tertiary" : "bg-sky";
                  return (
                    <div key={node} className="px-3.5 py-2">
                      <div className="flex items-center justify-between gap-3 text-body text-label">
                        <span className="truncate">{node}</span>
                        <span className="text-xs text-secondary tabular-nums">
                          {count} 次 · {pct}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-control">
                        <div
                          className={cn("h-full rounded-full", bar)}
                          style={{ width: `${Math.max(4, pct)}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </GroupedList>
            )}
          </Section>
        </div>
      </div>
    </div>
  );
}

/** Activity card: caption, big split value + unit, a quiet sub-caption and an optional sparkline. */
function ActivityCard({
  label,
  value,
  unit,
  sub,
  spark,
}: {
  label: string;
  value: string;
  unit?: string;
  sub: string;
  spark?: { values: number[]; color: string };
}) {
  return (
    <Card className="flex min-w-0 flex-col px-4 pt-3 pb-3">
      <div className="text-xs text-secondary">{label}</div>
      <Metric className="mt-1" value={value} unit={unit} />
      <div className="mt-0.5 truncate text-caption text-secondary tabular-nums">{sub}</div>
      {spark && <Sparkline className="mt-2 h-7 w-full" values={spark.values} color={spark.color} />}
    </Card>
  );
}

function Legend({ color, label, value }: { color: string; label: string; value: string }) {
  return (
    <div className="flex items-center gap-1.5">
      <span className={`size-1.5 rounded-full ${color}`} />
      <span className="text-secondary">{label}</span>
      <span className="font-medium text-label">{value}</span>
    </div>
  );
}

/* ---- traffic statistics outline table ---- */

const TRAFFIC_COLUMNS =
  "grid grid-cols-[minmax(140px,1fr)_48px_84px_84px_84px] items-center gap-x-3 px-3.5";

function TrafficOutline({ processes }: { processes: ProcessRow[] }) {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const toggle = (name: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  const visible = processes.slice(0, MAX_PROCESSES);

  return (
    <Card className="overflow-hidden" >
      <div
        className={cn(
          TRAFFIC_COLUMNS,
          "thead h-6 border-b border-separator text-caption font-medium text-secondary"
        )}
      >
        <div>进程</div>
        <div className="text-end">连接</div>
        <div className="text-end">上行</div>
        <div className="text-end">下行</div>
        <div className="text-end">合计</div>
      </div>

      {visible.length === 0 ? (
        <div className="px-4 py-8 text-center text-xs text-secondary">
          暂无流量记录。启动引擎或开启演示模式即可观察本地进程的网络活动
        </div>
      ) : (
        <div className="divide-y divide-separator tabular-nums">
          {visible.map((proc) => {
            const open = expanded.has(proc.name);
            const hosts = proc.hosts.slice(0, MAX_HOSTS);
            const hidden = proc.hosts.length - hosts.length;
            return (
              <div key={proc.name}>
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => toggle(proc.name)}
                  className={cn(
                    TRAFFIC_COLUMNS,
                    "h-7 w-full text-left text-xs transition-colors duration-120 hover:bg-hover active:bg-pressed"
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5 text-body text-label">
                    <ChevronRight
                      className={cn(
                        "size-3 shrink-0 text-secondary transition-transform duration-120",
                        open && "rotate-90"
                      )}
                      strokeWidth={2.5}
                    />
                    <span className="truncate" title={proc.name}>
                      {proc.name}
                    </span>
                    <span className="shrink-0 text-caption text-secondary tabular-nums">{proc.hosts.length} 主机</span>
                  </span>
                  <NumCells t={proc} strong />
                </button>

                {open && (
                  <div className="divide-y divide-separator/60 border-t border-separator/60">
                    {hosts.map((h) => (
                      <div key={h.host} className={cn(TRAFFIC_COLUMNS, "h-6 text-xs text-secondary")}>
                        <span className="truncate pl-[18px] font-mono" title={h.host}>
                          {h.host}
                        </span>
                        <NumCells t={h} />
                      </div>
                    ))}
                    {hidden > 0 && (
                      <div className="flex h-6 items-center pl-8.5 text-caption text-secondary">
                        另有 {hidden} 个主机
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

function NumCells({ t, strong }: { t: Traffic; strong?: boolean }) {
  const up = splitBytes(t.up);
  const down = splitBytes(t.down);
  const total = splitBytes(t.up + t.down);
  return (
    <>
      <span className="text-end">{t.count}</span>
      <span className="text-end">{up.value} {up.unit}</span>
      <span className="text-end">{down.value} {down.unit}</span>
      <span className={cn("text-end", strong && "font-medium text-label")}>
        {total.value} {total.unit}
      </span>
    </>
  );
}

/* ---- chart ---- */

/** Chart geometry shared by the grid, the lines and the Y-axis labels. */
const CHART_W = 760;
const CHART_H = 180;
const CHART_TOP = 10; // y of the peak value
const CHART_BASE = 178; // y of zero
const yOf = (ratio: number) => CHART_BASE - ratio * (CHART_BASE - CHART_TOP);
const GRID_RATIOS = [0, 0.25, 0.5, 0.75, 1];
const LABEL_RATIOS = [1, 0.75, 0.5, 0.25];

function TrafficChart({
  history,
  maxRate,
}: {
  history: Array<{ uploadBps: number; downloadBps: number }>;
  maxRate: number;
}) {
  const pointsCount = Math.max(2, history.length);
  const idle = history.every((p) => p.downloadBps <= 0 && p.uploadBps <= 0);

  const buildPath = (selector: (p: { uploadBps: number; downloadBps: number }) => number) => {
    const coords = history.map((pt, idx) => {
      const x = (idx / (pointsCount - 1)) * CHART_W;
      const y = yOf(Math.min(1, selector(pt) / maxRate));
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    if (coords.length === 0) return { line: "", area: "" };
    const line = `M ${coords.join(" L ")}`;
    const area = `${line} L ${CHART_W},${CHART_H} L 0,${CHART_H} Z`;
    return { line, area };
  };

  const dl = buildPath((p) => p.downloadBps);
  const ul = buildPath((p) => p.uploadBps);

  return (
    <div className="flex h-44 items-stretch gap-2">
      <div className="relative min-w-0 flex-1">
        <svg
          viewBox={`0 0 ${CHART_W} ${CHART_H}`}
          className="h-full w-full overflow-visible"
          preserveAspectRatio="none"
        >
          <defs>
            <linearGradient id="dlFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" style={{ stopColor: "var(--download)", stopOpacity: 0.26 }} />
              <stop offset="100%" style={{ stopColor: "var(--download)", stopOpacity: 0 }} />
            </linearGradient>
            <linearGradient id="ulFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" style={{ stopColor: "var(--cyan)", stopOpacity: 0.2 }} />
              <stop offset="100%" style={{ stopColor: "var(--cyan)", stopOpacity: 0 }} />
            </linearGradient>
          </defs>

          {GRID_RATIOS.map((ratio) => (
            <line
              key={ratio}
              x1={0}
              x2={CHART_W}
              y1={yOf(ratio)}
              y2={yOf(ratio)}
              style={{ stroke: "var(--chart-grid)" }}
              strokeWidth={1}
              vectorEffect="non-scaling-stroke"
            />
          ))}

          {!idle && dl.area && <path d={dl.area} fill="url(#dlFill)" />}
          {!idle && ul.area && <path d={ul.area} fill="url(#ulFill)" />}
          {!idle && dl.line && (
            <path
              d={dl.line}
              fill="none"
              style={{ stroke: "var(--download)" }}
              strokeWidth={1.5}
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
            />
          )}
          {!idle && ul.line && (
            <path
              d={ul.line}
              fill="none"
              style={{ stroke: "var(--cyan)" }}
              strokeWidth={1.5}
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
            />
          )}
        </svg>

        {idle && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-secondary">
            暂无流量
          </div>
        )}
      </div>

      {/* Y-axis scale, aligned to the grid lines */}
      <div className="relative w-[68px] shrink-0 text-caption text-secondary tabular-nums">
        {LABEL_RATIOS.map((ratio) => (
          <span
            key={ratio}
            className="absolute left-0 -translate-y-1/2 leading-none whitespace-nowrap"
            style={{ top: `${(yOf(ratio) / CHART_H) * 100}%` }}
          >
            {formatSpeed(maxRate * ratio)}
          </span>
        ))}
      </div>
    </div>
  );
}
