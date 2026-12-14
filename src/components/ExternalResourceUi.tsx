import type { ComponentProps } from "react";
import { RefreshCw } from "lucide-react";
import { formatExactTime, formatInterval, formatRelativeTime, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import type { ExternalResourceItem, ExternalResourceKind, ExternalResourceSyncStatus, ExternalResourcesSummary } from "../types/surge";
import { Button, Card, cn, StatusDot, Tag } from "./ui";
import type { Tone } from "./ui/Tag";

export interface ExternalResourceActions {
  nowMs: number;
  isAnySyncing: boolean;
  writeDisabled?: boolean;
  isResourceSyncing: (id: string) => boolean;
  refreshAll: () => void;
  refreshByKind: (kinds: ExternalResourceKind[]) => void;
  refreshResource: (id: string) => void;
}

export const RULESET_KINDS: ExternalResourceKind[] = ["rule-set", "domain-set"];

const RESOURCE_STATUS: Record<ExternalResourceSyncStatus, { tone: Tone; label: string }> = {
  "not-modified": { tone: "gray", label: "304 未变更" },
  updated: { tone: "green", label: "已更新" },
  cached: { tone: "gray", label: "已缓存" },
  syncing: { tone: "accent", label: "同步中" },
  "stale-fallback": { tone: "orange", label: "缓存回退" },
  uncached: { tone: "orange", label: "未缓存" },
  error: { tone: "red", label: "更新失败" },
};

const RESOURCE_KIND: Record<ExternalResourceKind, { tone: Tone; label: string }> = {
  "policy-path": { tone: "purple", label: "policy-path" },
  "rule-set": { tone: "gray", label: "RULE-SET" },
  "domain-set": { tone: "teal", label: "DOMAIN-SET" },
  script: { tone: "purple", label: "Script" },
};

type IssueTone = "red" | "orange";
type ResourceHealth = Pick<ExternalResourcesSummary, "errorCount" | "fallbackCount" | "uncachedCount" | "syncingCount">;

export function resourceIssueTone(health: Omit<ResourceHealth, "syncingCount">): IssueTone | undefined {
  if (health.errorCount) return "red";
  if (health.fallbackCount || health.uncachedCount) return "orange";
  return undefined;
}

export function ResourceIssueDot({ status, tone }: { status?: ExternalResourceSyncStatus; tone?: IssueTone }) {
  const info = status ? RESOURCE_STATUS[status] : undefined;
  const dot = info?.tone === "red" || info?.tone === "orange" ? info.tone : tone;
  if (!dot) return null;
  const label = info?.label ?? (dot === "red" ? "外部资源更新失败" : "外部资源需要检查");
  return <span className="inline-flex" role="img" aria-label={label} title={label}><StatusDot tone={dot} /></span>;
}

export function ResourceHealthTag({ health }: { health: ResourceHealth }) {
  const tone = resourceIssueTone(health);
  if (tone === "red") return <Tag tone={tone}>{health.errorCount} 项失败</Tag>;
  if (tone === "orange") return <Tag tone={tone}>{health.fallbackCount + health.uncachedCount} 项待检查</Tag>;
  if (health.syncingCount) return <ResourceStatusTag status="syncing" />;
  return <Tag>正常</Tag>;
}

export function ResourceStatusTag({ status }: { status: ExternalResourceSyncStatus }) {
  const { tone, label } = RESOURCE_STATUS[status];
  return (
    <Tag tone={tone}>
      <span className="inline-flex items-center gap-1 align-top tabular-nums">
        {status === "syncing" && <RefreshCw className="size-3 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
        {label}
      </span>
    </Tag>
  );
}

export function ResourceRefreshButton({ syncing, className, ...props }: Omit<ComponentProps<typeof Button>, "icon"> & { syncing?: boolean }) {
  return (
    <Button
      {...props}
      disabled={props.disabled || syncing}
      className={cn("disabled:cursor-default disabled:opacity-60", className)}
      icon={<RefreshCw className={cn("size-3.5", syncing && "animate-spin motion-reduce:animate-none")} aria-hidden="true" />}
    />
  );
}

function resourceTimes(item: ExternalResourceItem): string {
  return [
    `检查 ${formatExactTime(item.lastCheckedAt)}`,
    `更新 ${formatExactTime(item.lastUpdatedAt)}`,
    item.etagHint && `ETag ${item.etagHint}`,
  ].filter(Boolean).join("\n");
}

export function ResourceCheckTime({ item, nowMs, showUpdate }: { item: ExternalResourceItem; nowMs: number; showUpdate?: boolean }) {
  return (
    <span title={resourceTimes(item)} className="min-w-0 text-xs text-secondary tabular-nums">
      <span className="block truncate">{item.lastCheckedAt ? `${formatRelativeTime(item.lastCheckedAt, nowMs)}检查` : "尚未检查"}</span>
      {showUpdate && (
        <span className="block truncate text-caption text-tertiary">
          {item.lastUpdatedAt ? `${formatRelativeTime(item.lastUpdatedAt, nowMs)}更新` : "无缓存记录"}
        </span>
      )}
    </span>
  );
}

const COLUMNS = "grid grid-cols-[80px_minmax(130px,1fr)_52px_40px_96px_78px_24px] items-center gap-x-2 px-3.5";
const NUM = "text-end tabular-nums";

export function ExternalResourceStats({ summary }: { summary: ExternalResourcesSummary }) {
  const pending = summary.fallbackCount + summary.uncachedCount + summary.syncingCount;
  return <div className="flex flex-wrap gap-2" aria-label="外部资源统计">
    <Tag>总计 {summary.total}</Tag>
    <Tag tone="green">正常 {Math.max(0, summary.total - pending - summary.errorCount)}</Tag>
    <Tag tone="orange">待检查/回退 {pending}</Tag>
    <Tag tone="red">失败 {summary.errorCount}</Tag>
  </div>;
}

export function ExternalResourceTable({ items, actions, label }: {
  items: ExternalResourceItem[];
  actions: ExternalResourceActions;
  label: string;
}) {
  return (
    <>
      <Card className="hidden overflow-x-auto md:block">
        <div role="table" aria-label={label} className="min-w-[576px] divide-y divide-separator">
          <div role="row" className={cn(COLUMNS, "thead h-6 text-caption font-medium text-secondary")}>
            <span role="columnheader">类型</span>
            <span role="columnheader">来源</span>
            <span role="columnheader" className={NUM}>条目</span>
            <span role="columnheader" className={NUM}>周期</span>
            <span role="columnheader">最近检查</span>
            <span role="columnheader">状态</span>
            <span role="columnheader" aria-label="刷新" />
          </div>
          {items.map((item) => <ExternalResourceRow key={item.id} item={item} actions={actions} />)}
        </div>
      </Card>
      <div className="space-y-2 md:hidden" aria-label={label}>
        {items.map((item) => <ExternalResourceMobileCard key={item.id} item={item} actions={actions} />)}
      </div>
    </>
  );
}

function ExternalResourceMobileCard({ item, actions }: { item: ExternalResourceItem; actions: ExternalResourceActions }) {
  const label = sanitizeRemoteUrl(item.displayLabel);
  const kind = RESOURCE_KIND[item.kind];
  const references = (item.kind === "policy-path" ? item.associatedGroups : item.associatedPolicies)
    .map(sanitizeRemoteText)
    .join("、");
  const syncing = actions.isResourceSyncing(item.id);
  const failed = item.status === "error" || item.status === "stale-fallback";
  const error = item.lastError ? sanitizeRemoteText(item.lastError) : RESOURCE_STATUS[item.status].label;

  return (
    <Card className={cn("space-y-2 p-3 text-xs", item.status === "stale-fallback" && "border-orange/35", item.status === "error" && "border-red/35")}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Tag tone={kind.tone} mono>{kind.label}</Tag>
            <ResourceStatusTag status={syncing ? "syncing" : item.status} />
          </div>
          <div className="font-mono text-xs break-all text-label">{label}</div>
        </div>
        <ResourceRefreshButton
          variant="plain"
          square
          aria-label={`${syncing ? "正在刷新" : "刷新"} ${label}`}
          disabled={actions.isAnySyncing || actions.writeDisabled}
          syncing={syncing}
          onClick={() => actions.refreshResource(item.id)}
          className="min-h-11 min-w-11 shrink-0"
        />
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-secondary tabular-nums">
        <span>{item.referenceCount} 处引用{references ? ` · ${references}` : ""}</span>
        <span>条目 {item.entryCount ?? "—"}</span>
        <span>周期 {formatInterval(item.updateIntervalSecs)}</span>
        <ResourceCheckTime item={item} nowMs={actions.nowMs} />
      </div>
      {failed && (
        <div className={cn("text-caption break-words", item.status === "error" ? "text-red-fg" : "text-orange-fg")}>
          {error}{item.status === "stale-fallback" && " · 正在使用本地缓存"}
        </div>
      )}
    </Card>
  );
}

function ExternalResourceRow({ item, actions }: { item: ExternalResourceItem; actions: ExternalResourceActions }) {
  const label = sanitizeRemoteUrl(item.displayLabel);
  const kind = RESOURCE_KIND[item.kind];
  const references = (item.kind === "policy-path" ? item.associatedGroups : item.associatedPolicies)
    .map(sanitizeRemoteText).join("、");
  const syncing = actions.isResourceSyncing(item.id);
  const failed = item.status === "error" || item.status === "stale-fallback";
  const error = item.lastError ? sanitizeRemoteText(item.lastError) : RESOURCE_STATUS[item.status].label;
  return (
    <div role="rowgroup" className={cn(item.status === "stale-fallback" && "bg-orange/[0.04]", item.status === "error" && "bg-red/[0.04]")}>
      <div role="row" className={cn(COLUMNS, "min-h-10 py-1 text-xs hover:bg-hover")}>
        <span role="cell"><Tag tone={kind.tone} mono>{kind.label}</Tag></span>
        <div role="cell" className="min-w-0">
          <div className="truncate font-mono text-label" title={label}>{label}</div>
          <div className="truncate text-caption text-secondary tabular-nums" title={references || undefined}>
            {item.referenceCount} 处引用{references && ` · ${references}`}
          </div>
        </div>
        <span role="cell" className={cn(NUM, "text-label")}>{item.entryCount ?? "—"}</span>
        <span role="cell" className={cn(NUM, "text-secondary")}>{formatInterval(item.updateIntervalSecs)}</span>
        <span role="cell"><ResourceCheckTime item={item} nowMs={actions.nowMs} showUpdate /></span>
        <span role="cell"><ResourceStatusTag status={syncing ? "syncing" : item.status} /></span>
        <span role="cell" className="justify-self-end">
          <ResourceRefreshButton
            variant="plain"
            square
            aria-label={`${syncing ? "正在刷新" : "刷新"} ${label}`}
            title={syncing ? "正在刷新" : "刷新此资源"}
            disabled={actions.isAnySyncing || actions.writeDisabled}
            syncing={syncing}
            onClick={() => actions.refreshResource(item.id)}
          />
        </span>
      </div>
      {failed && (
        <div role="row">
          <div role="cell" aria-colspan={7} className={cn("pr-3.5 pb-1.5 pl-[102px] text-caption", item.status === "error" ? "text-red-fg" : "text-orange-fg")}>
            {error}{item.status === "stale-fallback" && " · 正在使用本地缓存"}
          </div>
        </div>
      )}
    </div>
  );
}
