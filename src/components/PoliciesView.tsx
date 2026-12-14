import { useLayoutEffect, useRef, useState } from "react";
import { ArrowRight, Ban, Check, ChevronRight, Copy, Layers, Link2, Loader2, RefreshCw, Zap } from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { formatInterval, formatProtocolLabel, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { isDirectPolicy, isReject } from "../lib/policy";
import type {
  ExternalResourceItem,
  ExternalResourcesSnapshot,
  ProfileSummary,
  ProxyGroup,
  ProxyNode,
  RuntimeStatus,
} from "../types/surge";
import { ResourceCheckTime, ResourceRefreshButton, ResourceStatusTag, type ExternalResourceActions } from "./ExternalResourceUi";
import { Banner, Button, Card, cn, EmptyState, PageHeader, SearchField, SegmentedControl, Select, Tag, useToast } from "./ui";

interface PoliciesViewProps {
  profile: ProfileSummary | null;
  status: RuntimeStatus;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  nodeDelaysMs: Record<string, number | null>;
  focusedGroup: string | null;
  writeDisabled?: boolean;
  onSelectPolicy: (groupName: string, policyName: string) => Promise<void>;
  onTestGroup: (groupName: string, quiet?: boolean) => Promise<void>;
}

type PolicyTab = "groups" | "nodes";
type PolicySort = "default" | "latency" | "name";
const NODE_COLUMNS = "grid min-w-[580px] grid-cols-[90px_minmax(100px,1fr)_minmax(100px,1fr)_82px_minmax(115px,1fr)] items-center gap-3 px-3.5";

export function PoliciesView({
  profile,
  status,
  externalResources,
  resourceActions,
  nodeDelaysMs,
  focusedGroup,
  writeDisabled = false,
  onSelectPolicy,
  onTestGroup,
}: PoliciesViewProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const showToast = useToast();
  const inProgress = useRef(false);
  const mountedRef = useRef(false);
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [selectingKey, setSelectingKey] = useState<string | null>(null);
  const [testProgress, setTestProgress] = useState<{ step: number; total: number } | null>(null);
  const [tab, setTab] = useState<PolicyTab>("groups");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<PolicySort>("default");
  const [hideTimeouts, setHideTimeouts] = useState(false);
  const [showHidden, setShowHidden] = useState(false);
  const [collapsed, setCollapsed] = useState(new Set<string>());

  useLayoutEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useLayoutEffect(() => {
    if (!focusedGroup) return;
    setTab("groups");
    setQuery("");
    setHideTimeouts(false);
    if (profile?.parsed.proxyGroups.some((group) => group.name === focusedGroup && group.hidden)) setShowHidden(true);
    setCollapsed((current) => {
      const next = new Set(current);
      next.delete(focusedGroup);
      return next;
    });
  }, [focusedGroup, profile]);

  if (!profile) {
    return (
      <div className="flex h-full flex-col">
        <PageHeader title="策略组" />
        <EmptyState title="正在加载策略配置…" />
      </div>
    );
  }

  const groups = profile.parsed.proxyGroups;
  const nodes = profile.parsed.proxies;
  const groupNames = new Set(groups.map(({ name }) => name));
  const nodesByName = new Map(nodes.map((node) => [node.name, node]));
  const normalized = query.trim().toLowerCase();
  const matches = (name: string, node?: ProxyNode) =>
    (!hideTimeouts || nodeDelaysMs[name] !== null) &&
    (!normalized || [name, node?.server, node && formatProtocolLabel(node.protocol)].some((value) => value?.toLowerCase().includes(normalized)));
  const sorted = (names: string[]) => {
    if (sort === "name") return [...names].sort((a, b) => a.localeCompare(b));
    if (sort === "latency") {
      const rank = (name: string) => nodeDelaysMs[name] ?? (nodeDelaysMs[name] === null ? Infinity : Number.MAX_VALUE);
      return [...names].sort((a, b) => rank(a) - rank(b));
    }
    return names;
  };
  const hiddenCount = groups.filter(({ hidden }) => hidden).length;
  const visibleGroups = groups.filter(({ hidden, name }) => showHidden || !hidden || name === focusedGroup);
  const filteredGroups = visibleGroups
    .map((group) => ({
      group,
      members: sorted(group.proxies.filter((name) => matches(name, nodesByName.get(name)))),
    }))
    .filter(
      ({ group, members }) =>
        group.name === focusedGroup || !normalized || members.length || group.name.toLowerCase().includes(normalized)
    );
  const matchingNodes = sorted(nodes.filter((node) => matches(node.name, node)).map(({ name }) => name));
  const allCollapsed = filteredGroups.length > 0 && filteredGroups.every(({ group }) => collapsed.has(group.name));
  const subscriptions = externalResources.items.filter((item) => item.kind === "policy-path");
  const subscriptionsByGroup = new Map<string, ExternalResourceItem>();
  const redactedGroupsByLine = new Map<number, ExternalResourceItem | null>();
  const cachedSources = new Map<string, number>();
  for (const item of subscriptions) {
    for (const group of item.associatedGroups) subscriptionsByGroup.set(group, item);
    if (item.associatedGroups.includes("•••")) {
      for (const line of item.referenceLines) redactedGroupsByLine.set(line, redactedGroupsByLine.has(line) ? null : item);
    }
    if (item.hasValidCache) cachedSources.set(item.displayLabel, (cachedSources.get(item.displayLabel) ?? 0) + 1);
  }

  const test = async (targets: ProxyGroup[], batch = false) => {
    if (inProgress.current || targets.length === 0 || writeDisabled) return;
    if (!status.engineRunning) {
      showToast({ tone: "warning", message: "请先启动代理引擎，再测试节点延迟" });
      return;
    }
    inProgress.current = true;
    let failed = 0;
    try {
      for (const [index, group] of targets.entries()) {
        if (!mountedRef.current) return;
        if (batch) setTestProgress({ step: index + 1, total: targets.length });
        setTestingGroup(group.name);
        try {
          await onTestGroup(group.name, batch);
        } catch (error) {
          if (!mountedRef.current) return;
          failed++;
          showToast({ tone: "error", message: `${sanitizeRemoteText(group.name)} 测速失败 · ${sanitizeRemoteText(String(error))}` });
        }
      }
      if (batch && mountedRef.current) {
        showToast({ tone: failed ? "warning" : "success", message: `测速结束 · ${targets.length - failed}/${targets.length} 组完成` });
      }
    } finally {
      inProgress.current = false;
      if (mountedRef.current) {
        setTestingGroup(null);
        setTestProgress(null);
      }
    }
  };

  const handleSelectTile = async (groupName: string, memberName: string) => {
    if (writeDisabled || selectingKey !== null) return;
    const key = `${groupName}::${memberName}`;
    setSelectingKey(key);
    try {
      await onSelectPolicy(groupName, memberName);
    } finally {
      if (mountedRef.current) setSelectingKey(null);
    }
  };

  const copyServer = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address);
      showToast({ tone: "success", message: "已复制服务器地址" });
    } catch {
      showToast({ tone: "error", message: "无法复制服务器地址" });
    }
  };
  const clearFilters = () => {
    setQuery("");
    setHideTimeouts(false);
  };
  const empty = <EmptyState title="没有匹配的策略" action={<Button onClick={clearFilters}>清除筛选</Button>} />;

  return (
    <div className="flex h-full min-w-0 flex-col">
      <PageHeader
        title="策略组"
        subtitle="查看节点、切换手动策略并测试延迟"
        actions={
          <div className="flex w-full flex-wrap items-center gap-2 md:w-auto">
            <SegmentedControl
              fill
              className="w-full md:w-auto"
              aria-label="策略视图"
              value={focusedGroup ? "groups" : tab}
              onChange={setTab}
              options={[
                { value: "groups", label: "策略组" },
                { value: "nodes", label: `全部节点 (${nodes.length})` },
              ]}
            />
            {(subscriptions.length > 0 || groups.some(({ policyPath }) => Boolean(policyPath))) && (
              <ResourceRefreshButton
                syncing={subscriptions.some((item) => resourceActions.isResourceSyncing(item.id))}
                disabled={resourceActions.isAnySyncing || writeDisabled}
                onClick={() => resourceActions.refreshByKind(["policy-path"])}
              >
                更新全部订阅
              </ResourceRefreshButton>
            )}
            <Button
              disabled={testingGroup !== null || visibleGroups.length === 0 || writeDisabled}
              onClick={() => void test(visibleGroups, true)}
              icon={testProgress ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Zap className="size-3.5" />}
            >
              {testProgress ? `测速中 ${testProgress.step}/${testProgress.total}` : "全部测速"}
            </Button>
          </div>
        }
      />

      <div className="flex shrink-0 flex-col gap-2 px-4 pb-3 md:flex-row md:flex-wrap md:items-center md:px-5 lg:px-7">
        <SearchField className="min-w-36 flex-1" value={query} onChange={setQuery} placeholder="搜索节点名、协议或服务器" />
        <div className="flex items-center gap-1.5 overflow-x-auto py-0.5 scrollbar-none md:overflow-visible md:py-0">
          <Select
            size="sm"
            className="w-auto shrink-0 max-md:min-h-11"
            aria-label="节点排序"
            value={sort}
            onChange={(e) => setSort(e.target.value as PolicySort)}
          >
            <option value="default">默认顺序</option>
            <option value="latency">延迟升序</option>
            <option value="name">名称 A-Z</option>
          </Select>
          <Button pill active={hideTimeouts} aria-pressed={hideTimeouts} onClick={() => setHideTimeouts(!hideTimeouts)} className="shrink-0 max-md:min-h-11">
            隐藏超时
          </Button>
          {(tab === "groups" || focusedGroup) && (
            <>
              {hiddenCount > 0 && (
                <Button pill active={showHidden} aria-pressed={showHidden} onClick={() => setShowHidden(!showHidden)} className="shrink-0 max-md:min-h-11">
                  显示隐藏组 ({hiddenCount})
                </Button>
              )}
              <Button
                pill
                disabled={!filteredGroups.length}
                className="shrink-0 max-md:min-h-11"
                onClick={() => setCollapsed(new Set(allCollapsed ? [] : filteredGroups.map(({ group }) => group.name)))}
              >
                {allCollapsed ? "全部展开" : "全部收起"}
              </Button>
            </>
          )}
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 pb-6 md:px-5 lg:px-7 lg:pb-7">
        {tab === "nodes" && !focusedGroup ? (
          matchingNodes.length ? (
            <>
              {/* Desktop node table */}
              <Card className="hidden overflow-x-auto md:block">
                <div className={cn(NODE_COLUMNS, "thead h-7 text-caption font-medium text-secondary")}>
                  <span>协议</span><span>名称</span><span>服务器</span><span>延迟</span><span>来源</span>
                </div>
                {matchingNodes.map((name) => {
                  const node = nodesByName.get(name)!;
                  const address = formatNodeAddress(node);
                  return (
                    <div key={name} className={cn(NODE_COLUMNS, "min-h-9 border-t border-separator py-1 text-xs hover:bg-hover")}>
                      <span><Tag>{formatProtocolLabel(node.protocol)}</Tag></span>
                      <span title={name} className="truncate font-medium">{name}</span>
                      <button
                        type="button"
                        title={`复制 ${address}`}
                        className="truncate text-left font-mono text-secondary hover:text-accent-fg hover:underline"
                        onClick={() => void copyServer(address)}
                      >
                        {address}
                      </button>
                      <Latency delay={nodeDelaysMs[name]} />
                      <span className="truncate text-secondary" title={sanitizeRemoteText(node.source)}>
                        {sanitizeRemoteText(node.source)}
                      </span>
                    </div>
                  );
                })}
              </Card>

              {/* Mobile vertical node cards */}
              <div className="space-y-2 md:hidden">
                {matchingNodes.map((name) => {
                  const node = nodesByName.get(name)!;
                  const address = formatNodeAddress(node);
                  return (
                    <Card key={name} className="space-y-1.5 p-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <Tag>{formatProtocolLabel(node.protocol)}</Tag>
                          <span className="truncate text-body font-medium text-primary">{name}</span>
                        </div>
                        <Latency delay={nodeDelaysMs[name]} signal />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-caption text-secondary">
                        <span className="min-w-0 truncate font-mono">{address}</span>
                        <Button
                          variant="plain"
                          square
                          aria-label={`复制 ${name} 地址`}
                          onClick={() => void copyServer(address)}
                          icon={<Copy className="size-3.5" />}
                        />
                      </div>
                      <div className="truncate text-caption text-tertiary">{sanitizeRemoteText(node.source)}</div>
                    </Card>
                  );
                })}
              </div>
            </>
          ) : (
            empty
          )
        ) : filteredGroups.length ? (
          filteredGroups.map(({ group, members }) => {
            const current = status.selectedPolicies[group.name] ?? group.proxies[0] ?? "DIRECT";
            const automatic = ["url-test", "fallback", "smart"].includes(group.kind);
            const degradedSelector = isLinux && (group.kind === "load-balance" || group.kind === "subnet");
            const open = focusedGroup === group.name || !collapsed.has(group.name);
            const isTesting = testingGroup === group.name;
            const subscription = group.policyPath
              ? subscriptionsByGroup.get(group.name) ?? redactedGroupsByLine.get(group.lineNumber)
              : undefined;
            const syncing = subscription ? resourceActions.isResourceSyncing(subscription.id) : false;
            const waiting =
              subscription &&
              (subscription.status === "uncached" || (syncing && !subscription.hasValidCache)) &&
              (group.proxies.length === 0 || (group.proxies.length === 1 && group.proxies[0] === "DIRECT"));
            const matchedNodes =
              subscription && (cachedSources.get(subscription.displayLabel) ?? 0) <= 1
                ? group.proxies.filter((name) => nodesByName.get(name)?.source === subscription.displayLabel).length
                : null;

            return (
              <section
                key={group.name}
                data-policy-group={group.name}
                tabIndex={-1}
                className="scroll-mt-2 rounded-xl border border-outline bg-surface px-3 py-2 shadow-card"
              >
                <div className="flex min-h-[52px] md:min-h-9 flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    aria-expanded={open}
                    className="flex min-h-11 md:min-h-0 min-w-0 flex-1 items-center gap-2 rounded-md py-1 text-left hover:text-accent-fg"
                    onClick={() =>
                      setCollapsed((previous) => {
                        const next = new Set(previous);
                        if (open) next.add(group.name);
                        else next.delete(group.name);
                        return next;
                      })
                    }
                  >
                    <ChevronRight className={cn("size-3.5 shrink-0 transition-transform motion-reduce:transition-none", open && "rotate-90")} />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate font-semibold" title={group.name}>{group.name}</span>
                        <Tag mono>{group.kind}</Tag>
                        {degradedSelector && (
                          <Tag tone="orange" title="Linux Server 兼容矩阵下该策略组类型降级为手动 selector">
                            降级为 selector
                          </Tag>
                        )}
                      </span>
                      <GroupDescription group={group} />
                    </span>
                  </button>
                  <span className="flex min-w-0 items-center gap-2 text-xs text-secondary">
                    <span className="max-w-36 truncate font-mono text-label" title={current}>{current}</span>
                    <Latency delay={nodeDelaysMs[current]} testing={isTesting} />
                    <span className="whitespace-nowrap">{group.proxies.length} 个成员</span>
                  </span>
                  <div className="flex shrink-0 gap-1">
                    {subscription && (
                      <ResourceRefreshButton
                        variant="plain"
                        syncing={syncing}
                        disabled={resourceActions.isAnySyncing || writeDisabled}
                        onClick={(e) => {
                          e.stopPropagation();
                          resourceActions.refreshResource(subscription.id);
                        }}
                      >
                        刷新订阅
                      </ResourceRefreshButton>
                    )}
                    <Button
                      variant="plain"
                      disabled={testingGroup !== null || writeDisabled}
                      onClick={(e) => {
                        e.stopPropagation();
                        void test([group]);
                      }}
                      icon={isTesting ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Zap className="size-3.5" />}
                    >
                      测试延迟
                    </Button>
                  </div>
                </div>
                {open && (
                  <div className="mt-2 border-t border-separator pt-2">
                    {automatic && <p className="mb-2 text-caption text-secondary">自动策略组由内核测速决定</p>}
                    {degradedSelector && (
                      <p className="mb-2 text-caption text-orange-fg">
                        Linux Server 兼容矩阵下，{group.kind} 策略组已降级为手动选择（selector）。
                      </p>
                    )}
                    {subscription && (
                      <SubscriptionDetails
                        group={group}
                        item={subscription}
                        syncing={syncing}
                        matchedNodes={matchedNodes}
                        nowMs={resourceActions.nowMs}
                      />
                    )}
                    {waiting ? (
                      <div className="flex min-h-8 items-center gap-2 text-xs text-secondary" role="status">
                        {syncing ? (
                          <>
                            <RefreshCw className="size-3.5 animate-spin motion-reduce:animate-none" />
                            正在拉取订阅节点…
                          </>
                        ) : (
                          <>
                            <span>尚无订阅节点，当前使用 DIRECT</span>
                            <ResourceRefreshButton
                              variant="plain"
                              disabled={resourceActions.isAnySyncing || writeDisabled}
                              onClick={() => resourceActions.refreshResource(subscription.id)}
                            >
                              立即拉取
                            </ResourceRefreshButton>
                          </>
                        )}
                      </div>
                    ) : members.length ? (
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-[repeat(auto-fill,minmax(min(212px,100%),1fr))]">
                        {members.map((name) => {
                          const selected = current === name;
                          const node = nodesByName.get(name);
                          const protocol = node
                            ? formatProtocolLabel(node.protocol)
                            : groupNames.has(name)
                              ? "策略组"
                              : isDirectPolicy(name)
                                ? "直连出站"
                                : isReject(name)
                                  ? "拒绝连接"
                                  : "策略";
                          const isSelecting = selectingKey === `${group.name}::${name}`;
                          const Tile = automatic ? "div" : "button";
                          return (
                            <Tile
                              key={name}
                              {...(!automatic && {
                                type: "button",
                                disabled: writeDisabled || selectingKey !== null,
                                "aria-pressed": selected,
                                onClick: () => void handleSelectTile(group.name, name),
                              })}
                              className={cn(
                                "flex min-h-[52px] min-w-0 items-center gap-2 rounded-lg border-[1.5px] px-2.5 py-2 text-left",
                                !automatic && "transition-colors hover:bg-hover active:bg-pressed",
                                selected ? "border-accent bg-selected-soft" : "border-outline bg-surface-subtle"
                              )}
                            >
                              <PolicyGlyph name={name} isGroup={groupNames.has(name)} protocol={protocol} />
                              <span className="min-w-0 flex-1">
                                <span className="block truncate text-body font-medium" title={name}>{name}</span>
                                <span className="mt-0.5 block"><Tag>{protocol}</Tag></span>
                              </span>
                              <Latency delay={nodeDelaysMs[name]} testing={isTesting} signal />
                              {isSelecting ? (
                                <Loader2 className="size-4 shrink-0 animate-spin text-accent-fg motion-reduce:animate-none" />
                              ) : selected ? (
                                <span aria-hidden="true" className="grid size-4 shrink-0 place-items-center rounded-full bg-accent text-white">
                                  <Check className="size-3" />
                                </span>
                              ) : null}
                            </Tile>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="py-2 text-xs text-secondary">{group.proxies.length ? "无匹配成员" : "暂无成员"}</p>
                    )}
                  </div>
                )}
              </section>
            );
          })
        ) : (
          empty
        )}
      </div>
    </div>
  );
}

function formatNodeAddress(node: ProxyNode): string {
  const server = node.server.trim();
  const portHopping = node.protocol === "hysteria2" && node.params["port-hopping"]?.trim();
  const sectionName = node.protocol === "wireguard" && node.params["section-name"]?.trim();
  const host = server.includes(":") && !server.startsWith("[") ? `[${server}]` : server;
  return !host
    ? sectionName || "—"
    : portHopping
      ? `${host} (${portHopping})`
      : node.port > 0
        ? `${host}:${node.port}`
        : host;
}

function GroupDescription({ group }: { group: ProxyGroup }) {
  const label = {
    "url-test": "自动优选",
    fallback: "故障回退",
    "load-balance": "负载均衡",
    smart: "智能选择",
    select: "",
    subnet: "",
  }[group.kind];
  if (!label) return null;
  const parts = [
    label,
    group.intervalSecs != null && `每 ${formatInterval(group.intervalSecs)}`,
    group.toleranceMs != null && `容差 ${group.toleranceMs} ms`,
  ];
  return <span className="block truncate text-caption text-secondary">{parts.filter(Boolean).join(" · ")}</span>;
}

function SubscriptionDetails({
  group,
  item,
  syncing,
  matchedNodes,
  nowMs,
}: {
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
        <span className="tabular-nums">
          匹配 {matchedNodes ?? "—"} / 缓存 {item.entryCount ?? "—"} 个节点 · {formatInterval(group.updateIntervalSecs ?? item.updateIntervalSecs)}
        </span>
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

function PolicyGlyph({ name, isGroup, protocol }: { name: string; isGroup: boolean; protocol: string }) {
  const initials = Array.from(name.replace(/[^\p{L}\p{N}]/gu, "")).slice(0, 2).join("").toUpperCase() || "··";
  const tone = isDirectPolicy(name)
    ? "bg-green/15 text-green-fg"
    : isReject(name)
      ? "bg-red/15 text-red-fg"
      : isGroup
        ? "bg-purple/15 text-purple-fg"
        : /Hysteria|TUIC/.test(protocol)
          ? "bg-teal/15 text-teal-fg"
          : "bg-accent/10 text-accent-fg";
  const Icon = isDirectPolicy(name) ? ArrowRight : isReject(name) ? Ban : isGroup ? Layers : null;
  return (
    <span aria-hidden="true" className={cn("grid size-6 shrink-0 place-items-center rounded-md text-caption font-semibold", tone)}>
      {Icon ? <Icon className="size-3" strokeWidth={2.5} /> : initials}
    </span>
  );
}

export function latencyColor(delay: number | null | undefined) {
  if (delay === undefined) return "text-tertiary";
  if (delay === null || delay >= 260) return "text-red-fg";
  return delay < 120 ? "text-green-fg" : "text-orange-fg";
}

function Latency({ delay, testing, signal }: { delay: number | null | undefined; testing?: boolean; signal?: boolean }) {
  if (testing) return <span role="status" aria-label="测速中" className="shrink-0 motion-safe:animate-pulse text-caption text-secondary">···</span>;
  if (delay === undefined) return <span className="text-caption text-tertiary">—</span>;
  if (delay === null) return <Tag tone="red">超时</Tag>;
  const strength = delay < 120 ? 3 : delay < 260 ? 2 : 1;
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 text-caption font-medium whitespace-nowrap tabular-nums", latencyColor(delay))}>
      {delay} ms
      {signal && (
        <span aria-hidden="true" className="flex h-2.5 items-end gap-0.5">
          {[3, 6, 10].map((height, index) => (
            <span key={height} className={cn("w-0.5 rounded-full bg-current", index >= strength && "opacity-20")} style={{ height }} />
          ))}
        </span>
      )}
    </span>
  );
}
