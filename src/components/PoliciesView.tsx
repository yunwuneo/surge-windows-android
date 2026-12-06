import { useState } from "react";
import { ArrowRight, Ban, Check, Layers, Link2, Loader2, RefreshCw, Zap } from "lucide-react";
import { formatInterval, formatProtocolLabel, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { isReject } from "../lib/policy";
import type { ExternalResourceItem, ExternalResourcesSnapshot, ProfileSummary, ProxyGroup, RuntimeStatus } from "../types/surge";
import { ResourceCheckTime, ResourceRefreshButton, ResourceStatusTag, type ExternalResourceActions } from "./ExternalResourceUi";
import { Banner, Button, cn, EmptyState, GroupedList, PageHeader, Section, Tag } from "./ui";

interface PoliciesViewProps {
  profile: ProfileSummary | null;
  status: RuntimeStatus;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  nodeDelaysMs: Record<string, number | null>;
  onSelectPolicy: (groupName: string, policyName: string) => Promise<void>;
  onTestGroup: (groupName: string) => Promise<void>;
}

export function PoliciesView({
  profile,
  status,
  externalResources,
  resourceActions,
  nodeDelaysMs,
  onSelectPolicy,
  onTestGroup,
}: PoliciesViewProps) {
  const [testingGroup, setTestingGroup] = useState<string | null>(null);

  if (!profile) {
    return (
      <div className="flex h-full flex-col">
        <PageHeader title="策略组" />
        <EmptyState title="正在加载策略配置…" />
      </div>
    );
  }

  const groupNames = new Set(profile.parsed.proxyGroups.map((g) => g.name));
  const nodeProtoLookup = new Map<string, string>();
  const nodeSources = new Map<string, string>();
  for (const n of profile.parsed.proxies) {
    nodeProtoLookup.set(n.name, formatProtocolLabel(n.protocol));
    nodeSources.set(n.name, n.source);
  }
  for (const g of profile.parsed.proxyGroups) {
    nodeProtoLookup.set(g.name, `策略组 · ${g.kind.toUpperCase()}`);
  }
  nodeProtoLookup.set("DIRECT", "直连出站");
  nodeProtoLookup.set("REJECT", "拒绝连接");

  const subscriptions = externalResources.items.filter((item) => item.kind === "policy-path");
  const subscriptionsByGroup = new Map<string, ExternalResourceItem>();
  const redactedGroupsByLine = new Map<number, ExternalResourceItem | null>();
  const cachedSources = new Map<string, number>();
  for (const item of subscriptions) {
    for (const group of item.associatedGroups) subscriptionsByGroup.set(group, item);
    if (item.associatedGroups.includes("•••")) {
      for (const line of item.referenceLines) {
        redactedGroupsByLine.set(line, redactedGroupsByLine.has(line) ? null : item);
      }
    }
    if (item.hasValidCache) cachedSources.set(item.displayLabel, (cachedSources.get(item.displayLabel) ?? 0) + 1);
  }

  const handleTest = async (groupName: string) => {
    setTestingGroup(groupName);
    try {
      await onTestGroup(groupName);
    } finally {
      setTestingGroup(null);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="策略组"
        subtitle="点击策略即可热切换出站落点"
        actions={subscriptions.length > 0 && (
          <ResourceRefreshButton
            syncing={subscriptions.some((item) => resourceActions.isResourceSyncing(item.id))}
            disabled={resourceActions.isAnySyncing}
            onClick={() => resourceActions.refreshByKind(["policy-path"])}
          >
            更新全部订阅
          </ResourceRefreshButton>
        )}
      />

      <div className="flex-1 space-y-6 overflow-y-auto px-7 pb-7">
        {profile.parsed.proxyGroups.map((group) => {
          const currentChoice = status.selectedPolicies[group.name] ?? group.proxies[0] ?? "DIRECT";
          const isTesting = testingGroup === group.name;
          const subscription = group.policyPath
            ? subscriptionsByGroup.get(group.name) ?? redactedGroupsByLine.get(group.lineNumber)
            : undefined;
          const syncing = subscription ? resourceActions.isResourceSyncing(subscription.id) : false;
          const waitingForNodes = subscription &&
            (subscription.status === "uncached" || (syncing && !subscription.hasValidCache)) &&
            (group.proxies.length === 0 || (group.proxies.length === 1 && group.proxies[0] === "DIRECT"));
          // The engine exports the sanitized source label on imported nodes. Two URLs can share it.
          const matchedNodes = subscription && (cachedSources.get(subscription.displayLabel) ?? 0) <= 1
            ? group.proxies.filter((member) => nodeSources.get(member) === subscription.displayLabel).length
            : null;

          return (
            <section key={group.name}>
              {/* SGMPanelView-style header row */}
              <div className="mb-2.5 flex min-h-8 items-center justify-between gap-3 border-b border-separator pb-1.5">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate text-body font-semibold text-primary">{group.name}</span>
                  <Tag mono>{group.kind}</Tag>
                  <span className="min-w-0 truncate text-xs text-secondary">
                    当前 <span className="font-mono text-primary">{currentChoice}</span>
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {subscription && (
                    <ResourceRefreshButton
                      variant="plain"
                      size="sm"
                      syncing={syncing}
                      disabled={resourceActions.isAnySyncing}
                      onClick={() => resourceActions.refreshResource(subscription.id)}
                    >
                      {syncing ? "同步中" : "刷新订阅"}
                    </ResourceRefreshButton>
                  )}
                  <Button
                    variant="plain"
                    onClick={() => handleTest(group.name)}
                    disabled={isTesting}
                    icon={
                      isTesting ? (
                        <Loader2 className="size-3.5 animate-spin" />
                      ) : (
                        <Zap className="size-3.5" />
                      )
                    }
                  >
                    测试延迟
                  </Button>
                </div>
              </div>

              {subscription && (
                <SubscriptionDetails group={group} item={subscription} syncing={syncing} matchedNodes={matchedNodes} nowMs={resourceActions.nowMs} />
              )}
              {waitingForNodes ? (
                <div className="flex min-h-8 items-center gap-2 text-xs text-secondary" role="status">
                  {syncing ? (
                    <><RefreshCw className="size-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" /> 正在拉取订阅节点…</>
                  ) : (
                    <>
                      <span>尚无订阅节点，当前使用 DIRECT</span>
                      <ResourceRefreshButton variant="plain" disabled={resourceActions.isAnySyncing} onClick={() => resourceActions.refreshResource(subscription.id)}>
                        立即拉取
                      </ResourceRefreshButton>
                    </>
                  )}
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-2 lg:grid-cols-3 xl:grid-cols-4">
                  {group.proxies.map((member) => {
                    const selected = currentChoice === member;
                    return (
                      <button
                        key={member}
                        type="button"
                        aria-pressed={selected}
                        onClick={() => onSelectPolicy(group.name, member)}
                        className={cn(
                          // SGMProxyTile: ActivityCardBackground + ActivityButtonBorder, hover/pressed overlays,
                          // selected = 1.5px system-accent ring + checkmark.
                          "flex items-center gap-2.5 rounded-xl border bg-surface px-3 py-2 text-left shadow-card transition-colors duration-120 hover:bg-hover active:bg-pressed",
                          selected ? "border-transparent ring-[1.5px] ring-accent" : "border-outline"
                        )}
                      >
                        <PolicyGlyph name={member} isGroup={groupNames.has(member)} />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-body leading-tight font-medium text-label">{member}</div>
                          <div className="mt-0.5 truncate text-caption leading-tight text-secondary">
                            {nodeProtoLookup.get(member) ?? "策略"}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5 text-caption">
                          {selected && (
                            <Check className="size-3.5 shrink-0 text-accent" strokeWidth={2.75} aria-label="已选中" />
                          )}
                          <Latency delay={nodeDelaysMs[member]} />
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          );
        })}

        <Section title={`节点清单 · ${profile.parsed.proxies.length}`}>
          <GroupedList>
            <div className="thead grid h-6 grid-cols-[88px_minmax(0,1fr)_minmax(0,auto)_40px] items-center gap-x-3 px-3.5 text-caption font-medium text-secondary">
              <span>协议</span>
              <span>名称</span>
              <span className="text-end">服务器</span>
              <span className="text-end">行</span>
            </div>
            {profile.parsed.proxies.map((node) => (
              <div
                key={node.name}
                className="grid min-h-8 grid-cols-[88px_minmax(0,1fr)_minmax(0,auto)_40px] items-center gap-x-3 px-3.5 py-1"
              >
                <span>
                  <Tag>{formatProtocolLabel(node.protocol)}</Tag>
                </span>
                <span className="truncate text-body text-label">{node.name}</span>
                <span className="truncate text-end font-mono text-xs text-secondary tabular-nums">
                  {node.server}:{node.port}
                </span>
                <span className="text-end font-mono text-xs text-tertiary tabular-nums">L{node.lineNumber}</span>
              </div>
            ))}
          </GroupedList>
        </Section>
      </div>
    </div>
  );
}

function SubscriptionDetails({ group, item, syncing, matchedNodes, nowMs }: {
  group: ProxyGroup;
  item: ExternalResourceItem;
  syncing: boolean;
  matchedNodes: number | null;
  nowMs: number;
}) {
  const label = sanitizeRemoteUrl(item.displayLabel);
  const regexFilter = group.policyRegexFilter ? sanitizeRemoteText(group.policyRegexFilter) : null;
  const failed = item.status === "stale-fallback" || item.status === "error";
  const failureReason = item.lastError ? sanitizeRemoteText(item.lastError) : "订阅同步失败";
  return (
    <div className="mb-2.5 space-y-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-secondary">
        <span className="flex min-w-[160px] flex-1 items-center gap-1.5 font-mono" title={label}>
          <Link2 className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
        {regexFilter && <div className="max-w-44"><Tag mono title={regexFilter}>{regexFilter}</Tag></div>}
        <span className="tabular-nums">匹配 {matchedNodes ?? "—"} / 缓存 {item.entryCount ?? "—"} 个节点 · {formatInterval(group.updateIntervalSecs ?? item.updateIntervalSecs)}</span>
        <ResourceCheckTime item={item} nowMs={nowMs} />
        <ResourceStatusTag status={syncing ? "syncing" : item.status} />
      </div>
      {failed && (
        <Banner tone={item.status === "stale-fallback" ? "orange" : "red"}>
          {failureReason} · {item.hasValidCache ? "继续使用旧缓存" : "暂无可用缓存"}
        </Banner>
      )}
    </div>
  );
}

/** 2-letter initials of a node name ("HK-01" → "HK"). */
function initials(name: string): string {
  const chars = Array.from(name.replace(/[^\p{L}\p{N}]/gu, ""));
  return chars.slice(0, 2).join("").toUpperCase() || "··";
}

/** Leading 20px rounded-square image slot of a proxy tile: glyph by kind, initials for nodes. */
function PolicyGlyph({ name, isGroup }: { name: string; isGroup: boolean }) {
  const upper = name.toUpperCase();
  let content: React.ReactNode;
  let tone = "bg-control text-secondary";

  if (upper === "DIRECT") {
    content = <ArrowRight className="size-3" strokeWidth={2.5} />;
    tone = "bg-green/15 text-green";
  } else if (isReject(name)) {
    content = <Ban className="size-3" strokeWidth={2.5} />;
    tone = "bg-red/15 text-red";
  } else if (isGroup) {
    content = <Layers className="size-3" strokeWidth={2.25} />;
    tone = "bg-purple/15 text-purple";
  } else {
    content = <span className="text-[9px] leading-none font-semibold tracking-tight">{initials(name)}</span>;
  }

  return (
    <span
      aria-hidden="true"
      className={cn("flex size-5 shrink-0 items-center justify-center rounded-[5px]", tone)}
    >
      {content}
    </span>
  );
}

function Latency({ delay }: { delay: number | null | undefined }) {
  if (delay === undefined) return <span className="text-tertiary">—</span>;
  if (delay === null) return <span className="font-medium text-red">超时</span>;
  const color = delay < 120 ? "text-green" : delay < 260 ? "text-orange" : "text-red";
  return <span className={cn("font-medium tabular-nums", color)}>{delay} ms</span>;
}
