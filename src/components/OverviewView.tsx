import { useId, useMemo, useState, type ReactNode } from "react";
import { ChevronRight, Copy, Download, HardDriveDownload, Loader2, SlidersHorizontal, Sparkles } from "lucide-react";
import type { DashboardLayoutPrefs } from "../lib/dashboardLayout";
import { formatBytes, formatExactTime, formatRelativeTime, formatSpeed } from "../lib/format";
import { isDirectPolicy, isReject } from "../lib/policy";
import { splitBytes, splitSpeed } from "../lib/units";
import type {
  ExternalResourcesSnapshot,
  OutboundMode,
  ProfileSummary,
  RuntimeStatus,
  TelemetrySnapshot,
  TrafficPoint,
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
  Tag, SegmentedControl, Select, useToast,
} from "./ui";

import { latencyColor } from "./PoliciesView";
import { monotonePath } from "./ui/Sparkline";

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
  onOpenRequests: (query?: string) => void;
  onOpenPolicyGroup: (group: string) => void;
  onSelectPolicy: (group: string, policy: string) => Promise<void>;
  onOpenMitm: () => void;
  layout: DashboardLayoutPrefs;
  onCustomize: () => void;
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
  onOpenRequests, onOpenPolicyGroup, onSelectPolicy,
  onOpenMitm, layout, onCustomize,
}: OverviewViewProps) {
  const showToast = useToast();
  const [distribution, setDistribution] = useState<"count" | "traffic">("count");
  const [selecting, setSelecting] = useState(false);
  const history = useMemo(() => {
    const points = [...new Map(telemetry.history.map((point) => [point.timestampMs, point])).values()]
      .sort((a, b) => a.timestampMs - b.timestampMs);
    const start = (points.at(-1)?.timestampMs ?? 0) - 60_000;
    return points.filter((point) => point.timestampMs >= start);
  }, [telemetry.history]);
  const { maxRate, divisions } = niceScale(Math.max(1024, ...history.map((point) => Math.max(point.downloadBps, point.uploadBps))));
  const processes = useMemo(() => aggregateTraffic(telemetry.requests), [telemetry.requests]);
  const counts = { active: telemetry.activeConnections, completed: 0, rejected: 0 };
  const policyMap = new Map<string, number>();
  let policyTotal = 0;
  for (const req of telemetry.requests) {
    if (req.status !== "active") counts[req.status]++;
    const amount = distribution === "count" ? 1 : req.uploadBytes + req.downloadBytes;
    if (amount <= 0) continue;
    policyMap.set(req.finalNode, (policyMap.get(req.finalNode) ?? 0) + amount);
    policyTotal += amount;
  }
  const topPolicies = [...policyMap].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const groups = profile?.parsed.proxyGroups.filter((group) => !group.hidden) ?? [];
  const mainGroup = groups.find(({ name }) => name.toLowerCase() === "proxy") ?? groups[0];
  const choice = (group: (typeof groups)[number]) => status.selectedPolicies[group.name] ?? group.proxies[0] ?? "DIRECT";
  const delayLabel = (policy: string) => {
    const delay = telemetry.nodeDelaysMs[policy];
    return delay === undefined ? null : <span className={cn("shrink-0 font-mono tabular-nums", latencyColor(delay))}>{delay === null ? "超时" : `${delay} ms`}</span>;
  };
  const selectPolicy = async (group: string, member: string) => {
    setSelecting(true);
    try {
      await onSelectPolicy(group, member);
    } finally {
      setSelecting(false);
    }
  };
  const copyAddress = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      showToast({ tone: "success", message: `已复制 ${value}` });
    } catch {
      showToast({ tone: "error", message: "无法复制地址" });
    }
  };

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
  const caTrust = status.mitm.ca.trustStatus;
  const needsTrust = caTrust !== "trusted" && caTrust !== "missing";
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
      <PageHeader title="概览" subtitle="实时连接与进程流量"
        actions={<Button variant="plain" icon={<SlidersHorizontal className="size-3.5" />} onClick={onCustomize}>自定义</Button>} />

      <div className={cn("@container flex-1 overflow-y-auto", layout.density === "compact" ? "space-y-2.5 px-5 pb-5" : "space-y-4 px-7 pb-7")}>
        {!status.kernel.installed && (
          <Card className="flex flex-wrap items-center gap-3 px-4 py-3">
            <HardDriveDownload className="size-6 shrink-0 text-sky" strokeWidth={1.5} />
            <div className="min-w-44 flex-1">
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
                  <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" />
                ) : (
                  <Download className="size-3.5" />
                )
              }
            >
              {installingKernel ? "正在下载内核…" : "下载 sing-box"}
            </Button>
            {!status.engineRunning && !status.demoMode && <Button onClick={onEnableDemo} icon={<Sparkles className="size-3.5 text-teal-fg" />}>试用演示流量</Button>}
          </Card>
        )}

        {/* Activity cards (SGMActivityViewController) */}
        {layout.showKpi && <div className={cn("grid auto-rows-fr grid-cols-2 @[680px]:grid-cols-4", layout.density === "compact" ? "gap-2" : "gap-3")}>
          <ActivityCard
            label="下行速率"
            value={down.value}
            unit={down.unit}
            sub={`累计 ${formatBytes(telemetry.totalDownloadBytes)}`}
            spark={{ values: history.map((h) => h.downloadBps), color: "var(--download)" }}
          />
          <ActivityCard
            label="上行速率"
            value={up.value}
            unit={up.unit}
            sub={`累计 ${formatBytes(telemetry.totalUploadBytes)}`}
            spark={{ values: history.map((h) => h.uploadBps), color: "var(--cyan)" }}
          />
          <ActivityCard
            label="活跃连接"
            value={String(telemetry.activeConnections)}
            sub={`最近缓存 ${telemetry.requests.length} 条请求`}
          >
            <button type="button" className="mt-auto w-full rounded-sm pt-2 text-left hover:text-label" onClick={() => onOpenRequests()}>
              <div className="flex h-1.5 overflow-hidden rounded-full bg-control" aria-hidden="true">
                <span className="bg-green" style={{ flexGrow: counts.active }} />
                <span className="bg-sky" style={{ flexGrow: counts.completed }} />
                <span className="bg-red" style={{ flexGrow: counts.rejected }} />
              </div>
              <div className="mt-1 flex flex-wrap justify-between gap-x-1 text-caption text-secondary tabular-nums">
                <span>活跃 {counts.active}</span><span>完成 {counts.completed}</span><span>拦截 {counts.rejected}</span>
              </div>
            </button>
          </ActivityCard>
          <ActivityCard label="出站模式" value={MODE_LABEL[status.outboundMode]} sub={engineLabel}>
            {mainGroup && <button type="button" title={`${mainGroup.name} → ${choice(mainGroup)}`} onClick={() => onOpenPolicyGroup(mainGroup.name)}
              className="mt-auto flex min-h-7 min-w-0 items-center gap-1 pt-2 text-left text-caption text-accent-fg hover:underline">
              <span className="truncate">{mainGroup.name} → {choice(mainGroup)}</span>{delayLabel(choice(mainGroup))}
            </button>}
          </ActivityCard>
        </div>}

        {/* Traffic chart */}
        {layout.showThroughputChart && <Section
          title="实时吞吐量 · 60 秒"
          action={
            <span className="text-caption text-secondary tabular-nums">
              峰值刻度 {formatSpeed(maxRate)}
            </span>
          }
        >
          <Card className={layout.density === "compact" ? "p-2.5" : "p-4"}>
            <div className="mb-3 flex items-center gap-5 text-xs tabular-nums">
              <Legend color="bg-download" label="下行" value={formatSpeed(telemetry.downloadBps)} />
              <Legend color="bg-cyan" label="上行" value={formatSpeed(telemetry.uploadBps)} />
            </div>
            <TrafficChart history={history} maxRate={maxRate} divisions={divisions} />
          </Card>
        </Section>}

        {layout.showPolicyStrip && groups.length > 0 && (
          <Section title="当前策略组速览">
            <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
              {groups.slice(0, 8).map((group) => (
                <Card key={group.name} className="min-w-0 space-y-1.5 px-3 py-2">
                  <div className="flex items-center justify-between gap-1">
                    <button type="button" className="truncate text-xs font-medium text-accent-fg hover:underline" title={group.name} onClick={() => onOpenPolicyGroup(group.name)}>{group.name}</button>
                    <Tag mono>{group.kind}</Tag>
                  </div>
                  <div className="flex min-h-7 min-w-0 items-center justify-between gap-2 text-xs">
                    {group.kind === "select" && group.proxies.length > 1 ? (
                      <Select className="min-w-0 flex-1" aria-label={`切换 ${group.name} 策略`} value={choice(group)}
                        disabled={selecting} onChange={(e) => void selectPolicy(group.name, e.target.value)}>
                        {!group.proxies.includes(choice(group)) && <option>{choice(group)}</option>}
                        {group.proxies.map((member) => <option key={member}>{member}</option>)}
                      </Select>
                    ) : <span title={choice(group)} className="truncate">{choice(group)}</span>}
                    {delayLabel(choice(group))}
                  </div>
                </Card>
              ))}
            </div>
          </Section>
        )}

        {layout.showProcessTable && <Section
          title="本地进程流量"
          action={
            <Button variant="plain" onClick={() => onOpenRequests()}>
              查看全部请求
            </Button>
          }
        >
          <TrafficOutline processes={processes} onOpenRequests={onOpenRequests} />
        </Section>}

        {(layout.showDiagnostics || layout.showPolicyBreakdown) && <div className={cn(
          "grid grid-cols-1 items-start", layout.showDiagnostics && layout.showPolicyBreakdown && "lg:grid-cols-2",
          layout.density === "compact" ? "gap-2.5" : "gap-4",
        )}>
          {layout.showDiagnostics && <Section title="诊断状态">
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
              <Row label="geoip-cn.srs" trailing={<Tag tone={status.kernel.geoipSrsInstalled ? "green" : "orange"}>{status.kernel.geoipSrsInstalled ? "已安装" : "缺失"}</Tag>} />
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
                label={status.mitm.enabled ? "HTTPS 解密已启用" : "HTTPS 解密未启用"}
                sub={(status.mitm.enabled || mitmHosts > 0 || rewriteCount > 0 || scriptCount > 0) && (
                  <span className="tabular-nums">{mitmHosts} 个主机名 · {rewriteCount} 条重写与映射 · {scriptCount} 个脚本</span>
                )}
                trailing={
                  <>
                    {needsTrust ? (
                      <Tag tone={caExpired ? "red" : "orange"}>{caExpired ? "CA 已过期" : "CA 未信任"}</Tag>
                    ) : <Tag tone={caTrust === "trusted" ? "green" : "gray"}>{caTrust === "trusted" ? "CA 已信任" : "CA 未生成"}</Tag>}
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
              {([["本地混合代理", status.mixedListen], ["控制器", status.controllerAddr]] as const).map(([label, address]) => (
                <Row key={label} label={label} trailing={address ? (
                  <Button variant="plain" title={`复制 ${address}`} onClick={() => void copyAddress(address)} icon={<Copy className="size-3" />}>
                    <span className="font-mono text-xs">{address}</span>
                  </Button>
                ) : "—"} />
              ))}
            </GroupedList>
          </Section>}

          {layout.showPolicyBreakdown && <Section title="出站策略分布" action={<SegmentedControl aria-label="策略分布统计方式" value={distribution} onChange={setDistribution}
            options={[{ value: "count", label: "次数" }, { value: "traffic", label: "流量" }]} />}>
            {topPolicies.length === 0 ? (
              <GroupedList>
                <div className="px-4 py-8 text-center text-xs text-secondary">等待连接命中规则…</div>
              </GroupedList>
            ) : (
              <GroupedList>
                {topPolicies.map(([node, amount]) => {
                  const pct = amount / policyTotal * 100;
                  const bar = isReject(node) ? "bg-red" : isDirectPolicy(node) ? "bg-green" : "bg-sky";
                  return (
                    <div key={node} className="px-3.5 py-2">
                      <div className="flex items-center justify-between gap-3 text-body text-label">
                        <span className="truncate">{node}</span>
                        <span className="text-xs text-secondary tabular-nums">
                          {distribution === "count" ? `${amount} 次` : formatBytes(amount)} · {Math.round(pct)}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-control">
                        <div
                          className={cn("h-full rounded-full", bar)}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </GroupedList>
            )}
          </Section>}
        </div>}
        {!Object.entries(layout).some(([key, value]) => key !== "density" && value === true) && (
          <p className="py-6 text-center text-xs text-secondary">首页模块均已关闭</p>
        )}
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
  children,
}: {
  label: string;
  value: string;
  unit?: string;
  sub: string;
  spark?: { values: number[]; color: string };
  children?: ReactNode;
}) {
  return (
    <Card className="flex min-w-0 flex-col px-4 pt-3 pb-3">
      <div className="text-xs text-secondary">{label}</div>
      <Metric className="mt-1 tabular-nums" value={value} unit={unit} />
      <div className="mt-0.5 truncate text-caption text-secondary tabular-nums">{sub}</div>
      {spark && <Sparkline className="mt-auto h-8 w-full pt-1" values={spark.values} color={spark.color} />}
      {children}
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

function TrafficOutline({ processes, onOpenRequests }: { processes: ProcessRow[]; onOpenRequests: (query: string) => void }) {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const toggle = (name: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  const visible = processes.slice(0, MAX_PROCESSES);
  const total = processes.reduce((sum, process) => sum + process.up + process.down, 0);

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
                <div className={cn(TRAFFIC_COLUMNS, "min-h-8 text-xs hover:bg-hover")}>
                  <div className="flex min-w-0 items-center gap-1.5 text-body text-label">
                    <Button variant="plain" square aria-label={`${open ? "收起" : "展开"} ${proc.name} 主机`} aria-expanded={open}
                      onClick={() => toggle(proc.name)} icon={<ChevronRight className={cn("size-3 transition-transform motion-reduce:transition-none", open && "rotate-90")} />} />
                    <button type="button" className="truncate hover:text-accent-fg hover:underline" title={proc.name} onClick={() => onOpenRequests(proc.name)}>{proc.name}</button>
                    <span className="shrink-0 text-caption text-secondary">{proc.hosts.length} 主机</span>
                  </div>
                  <NumCells t={proc} sum={total} strong />
                </div>

                {open && (
                  <div className="divide-y divide-separator/60 border-t border-separator/60 bg-surface-subtle">
                    {hosts.map((h) => (
                      <div key={h.host} className={cn(TRAFFIC_COLUMNS, "h-6 text-xs text-secondary")}>
                        <button type="button" className="ml-4 truncate border-l border-separator pl-2 text-left font-mono hover:text-accent-fg hover:underline"
                          title={h.host} onClick={() => onOpenRequests(h.host)}>{h.host}</button>
                        <NumCells t={h} sum={total} />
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

function NumCells({ t, sum, strong }: { t: Traffic; sum: number; strong?: boolean }) {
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
        {sum > 0 && <span aria-hidden="true" className="mt-0.5 ml-auto block h-0.5 rounded-full bg-download/65" style={{ width: `${(t.up + t.down) / sum * 100}%` }} />}
      </span>
    </>
  );
}

const CHART_W = 760;
const CHART_H = 148;
const CHART_TOP = 10;
const CHART_BASE = 144;
const yOf = (ratio: number) => CHART_BASE - Math.max(0, Math.min(1, ratio)) * (CHART_BASE - CHART_TOP);

function niceScale(peak: number) {
  const unit = 1024 ** Math.floor(Math.log(peak) / Math.log(1024));
  const magnitude = 10 ** Math.floor(Math.log10(peak / unit));
  const multiple = [1, 2, 4, 5, 8, 10].find((value) => value * magnitude * unit >= peak) ?? 10;
  const maxRate = Math.min(unit * 1024, multiple * magnitude * unit);
  return { maxRate, divisions: maxRate === unit * 1024 || (multiple !== 5 && multiple !== 10) ? 4 : 5 };
}

function TrafficChart({ history, maxRate, divisions }: { history: TrafficPoint[]; maxRate: number; divisions: number }) {
  const id = useId();
  const [hover, setHover] = useState<number | null>(null);
  const latest = history.at(-1);
  const start = (latest?.timestampMs ?? 0) - 60_000;
  const ticks = Array.from({ length: divisions + 1 }, (_, index) => index / divisions);
  const xFor = (point: TrafficPoint) => (point.timestampMs - start) / 60_000 * CHART_W;
  const hoverPoint = hover === null ? null : history.reduce<TrafficPoint | null>((nearest, point) =>
    nearest === null || Math.abs(xFor(point) - hover) < Math.abs(xFor(nearest) - hover) ? point : nearest, null);
  const hoverX = hoverPoint ? xFor(hoverPoint) : 0;
  const age = Math.round(((latest?.timestampMs ?? 0) - (hoverPoint?.timestampMs ?? 0)) / 1000);
  const streams = [
    { key: "downloadBps", color: "var(--download)" },
    { key: "uploadBps", color: "var(--cyan)" },
  ] as const;

  return (
    <div className="flex gap-2">
      <div className="min-w-0 flex-1">
        <div className="relative h-36" onPointerMove={(e) => {
          const bounds = e.currentTarget.getBoundingClientRect();
          setHover((e.clientX - bounds.left) / bounds.width * CHART_W);
        }} onPointerLeave={() => setHover(null)}>
          <svg role="img" aria-label="最近 60 秒的上下行速率" viewBox={`0 0 ${CHART_W} ${CHART_H}`} className="h-full w-full overflow-visible" preserveAspectRatio="none">
            <defs>
              {streams.map(({ key, color }) => (
                <linearGradient key={key} id={id + key} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity=".25" />
                  <stop offset="100%" stopColor={color} stopOpacity="0" />
                </linearGradient>
              ))}
            </defs>
            {ticks.map((ratio) => (
              <line key={ratio} x1={0} x2={CHART_W} y1={yOf(ratio)} y2={yOf(ratio)} stroke="var(--chart-grid)"
                strokeDasharray={ratio === 0 ? undefined : "2 3"} vectorEffect="non-scaling-stroke" />
            ))}
            {streams.map(({ key, color }) => {
              if (!latest) return null;
              const coords = history.map((point) => ({ x: xFor(point), y: yOf(point[key] / maxRate) }));
              const line = monotonePath(coords);
              return (
                <g key={key}>
                  <path d={`${line} L ${CHART_W},${CHART_BASE} L ${coords[0].x},${CHART_BASE} Z`} fill={`url(#${id + key})`} />
                  <path d={line} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
                </g>
              );
            })}
            {hoverPoint && <line x1={hoverX} x2={hoverX} y1={CHART_TOP} y2={CHART_BASE} stroke="var(--label-3)" strokeDasharray="2 3" vectorEffect="non-scaling-stroke" />}
          </svg>
          {latest && streams.map(({ key, color }) => (
            <span key={key} aria-hidden="true" className="pointer-events-none absolute right-0 size-1.5 translate-x-1/2 -translate-y-1/2 rounded-full"
              style={{ backgroundColor: color, top: `${yOf(latest[key] / maxRate) / CHART_H * 100}%` }}>
              <span className="absolute -inset-1 rounded-full opacity-25 motion-safe:animate-pulse" style={{ backgroundColor: color }} />
            </span>
          ))}
          {hoverPoint && streams.map(({ key, color }, index) => (
            <span key={key} className={cn("pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 rounded-full border border-window", index === 0 ? "size-3" : "size-2")}
              style={{ backgroundColor: color, left: `${hoverX / CHART_W * 100}%`, top: `${yOf(hoverPoint[key] / maxRate) / CHART_H * 100}%` }} />
          ))}
          {hoverPoint && (
            <div className="pointer-events-none absolute top-2 z-10 w-44 max-w-full rounded-md border border-outline bg-surface-raised px-2.5 py-1.5 text-xs whitespace-nowrap shadow-overlay tabular-nums"
              style={{ left: `clamp(0px, ${hoverX / CHART_W * 100}% - 5.5rem, 100% - 11rem)` }}>
              <div className="mb-1 text-caption text-secondary">{age > 0 ? `${age} 秒前` : "现在"}</div>
              <Legend label="下行" color="bg-download" value={formatSpeed(hoverPoint.downloadBps)} />
              <Legend label="上行" color="bg-cyan" value={formatSpeed(hoverPoint.uploadBps)} />
            </div>
          )}
          {!latest && <div className="pointer-events-none absolute inset-0 grid place-items-center text-xs text-secondary">暂无流量</div>}
        </div>
        <div className="mt-1 flex justify-between text-caption text-secondary tabular-nums"><span>-60s</span><span>-30s</span><span>现在</span></div>
      </div>
      <div className="relative h-36 w-[74px] shrink-0 text-caption text-secondary tabular-nums">
        {ticks.map((ratio) => (
          <span key={ratio} className="absolute -translate-y-1/2 leading-none whitespace-nowrap" style={{ top: `${yOf(ratio) / CHART_H * 100}%` }}>
            {formatSpeed(maxRate * ratio).replace(/(\.\d*?[1-9])0+(?= )|\.0+(?= )/g, "$1")}
          </span>
        ))}
      </div>
    </div>
  );
}
