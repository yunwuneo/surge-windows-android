import { useEffect, useMemo, useRef, useState } from "react";
import {
  Ban,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FlaskConical,
  Loader2,
  MoreHorizontal,
  PanelBottom,
  PanelRight,
  Pause,
  Play,
  Trash2,
  X,
} from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { buildHarArchive, formatEndpoint } from "../lib/captureExport";
import { downloadText } from "../lib/download";
import {
  formatBytes,
  formatDuration,
  formatTimeClock,
  sanitizeInspectionText,
  sanitizeRemoteRule,
  sanitizeRemoteText,
} from "../lib/format";
import { policyTone } from "../lib/policy";
import type { HttpInspectionInfo, MitmConfig, RequestStatus, RuntimeStatus, TrackedRequest } from "../types/surge";
import { ConnectionOverview, TunnelDetail } from "./RequestConnectionView";
import { HttpDetail, httpMethodTone, httpStatusTone, sanitizeHttpInspection } from "./RequestHttpView";
import {
  BottomSheet,
  Button,
  cn,
  EmptyState,
  GroupedList,
  SearchField,
  Section,
  SegmentedControl,
  StatusDot,
  Tag,
  useToast,
} from "./ui";

interface RequestsViewProps {
  requests: TrackedRequest[];
  status: RuntimeStatus;
  mitmConfig?: MitmConfig;
  runtimeBusy: boolean;
  writeDisabled?: boolean;
  onToggleCapture: () => void;
  onEnableMitm: () => void;
  onOpenCa: () => void;
  onOpenCaptureSettings: () => void;
  onAddMitmHostname: (host: string) => void;
  initialSearchQuery?: string;
  onConsumeSearchQuery: () => void;
  focusedRequestId: string | null;
  onFocusHandled: () => void;
  onOpenScriptLogs: (script: string, logId: string | null) => void;
  onClear: () => void;
  onTerminate: (connId: string) => Promise<void>;
  onInspectInRuleTester: (host: string, processPath: string | null, srcIp?: string | null) => void;
}

type FilterPill = "all" | "decrypted" | RequestStatus;
type DetailTab = "overview" | "http" | "rules" | "raw";

const FILTERS: Array<{ value: FilterPill; label: string }> = [
  { value: "all", label: "全部" },
  { value: "active", label: "活跃" },
  { value: "completed", label: "已完成" },
  { value: "rejected", label: "已拦截" },
  { value: "decrypted", label: "已解密" },
];

const DETAIL_TABS: Array<{ value: DetailTab; label: string }> = [
  { value: "overview", label: "概览" },
  { value: "http", label: "HTTP" },
  { value: "rules", label: "规则" },
  { value: "raw", label: "原始" },
];

const DETAIL_KEY = "surge.requests.detailWidth";
const DETAIL_HEIGHT_KEY = "surge.requests.detailHeight";
const DOCK_KEY = "surge.requests.detailDock";
type Dock = "right" | "bottom";
const DETAIL_MIN = 260;
const DETAIL_MAX = 480;
const DETAIL_DEFAULT = 300;
const TABLE_MIN = 340;

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

function readSetting(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function saveSetting(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage unavailable */
  }
}

function loadSize(key: string, fallback: number): number {
  return Number(readSetting(key)) || fallback;
}

const COLUMNS = cn(
  "grid items-center gap-x-1.5 px-3",
  "grid-cols-[12px_minmax(0,1fr)_104px_52px_24px]",
  "@[520px]:grid-cols-[60px_34px_minmax(0,1fr)_104px_60px_52px_24px]",
  "@[628px]:grid-cols-[60px_34px_minmax(0,1fr)_112px_104px_60px_52px_24px]",
  "@[744px]:grid-cols-[60px_34px_minmax(0,1fr)_112px_104px_104px_60px_52px_24px]"
);
const COL_WIDE = "hidden @[520px]:block";
const COL_PROCESS = "hidden @[628px]:block";
const COL_RULE = "hidden @[744px]:block";

export function RequestsView({
  requests,
  status,
  mitmConfig,
  runtimeBusy,
  writeDisabled = false,
  onToggleCapture,
  onEnableMitm,
  onOpenCa,
  onOpenCaptureSettings,
  onAddMitmHostname,
  initialSearchQuery,
  onConsumeSearchQuery,
  focusedRequestId,
  onFocusHandled,
  onOpenScriptLogs,
  onClear,
  onTerminate,
  onInspectInRuleTester,
}: RequestsViewProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const showToast = useToast();
  const [query, setQuery] = useState(initialSearchQuery ?? "");
  const [frozen, setFrozen] = useState<TrackedRequest[] | null>(null);
  const [newRequests, setNewRequests] = useState(0);
  const seen = useRef(new Set<string>());
  const [terminating, setTerminating] = useState<Set<string>>(new Set());
  const terminatingIds = useRef(new Set<string>());
  const [dock, setDock] = useState<Dock>(() => (readSetting(DOCK_KEY) === "bottom" ? "bottom" : "right"));
  const bottom = dock === "bottom";
  const [statusFilter, setStatusFilter] = useState<FilterPill>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("overview");
  const [mobileActionsOpen, setMobileActionsOpen] = useState(false);

  const [detailWidth, setDetailWidth] = useState(() => loadSize(DETAIL_KEY, DETAIL_DEFAULT));
  const [detailHeight, setDetailHeight] = useState(() => loadSize(DETAIL_HEIGHT_KEY, 270));
  const [splitSize, setSplitSize] = useState({ width: 0, height: 0 });
  const grid = useRef<HTMLDivElement>(null);
  const splitRef = useRef<HTMLDivElement>(null);
  const focusRow = useRef<HTMLDivElement>(null);
  const source = frozen ?? requests;
  const captureEnabled = status.httpCaptureEnabled ?? false;
  const actionBlocked = runtimeBusy || writeDisabled;

  useEffect(() => {
    if (initialSearchQuery === undefined) return;
    setQuery(initialSearchQuery);
    setStatusFilter("all");
    setSelectedId(null);
    onConsumeSearchQuery();
  }, [initialSearchQuery, onConsumeSearchQuery]);

  useEffect(() => {
    if (!frozen) return;
    for (const { id } of requests) seen.current.add(id);
    setNewRequests(seen.current.size - frozen.length);
  }, [requests, frozen]);

  useEffect(() => {
    const el = splitRef.current;
    if (!el) return;
    const measure = () => setSplitSize({ width: el.clientWidth, height: el.clientHeight });
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    measure();
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (!focusedRequestId) return;
    const request = requests.find(({ id }) => id === focusedRequestId);
    if (request) {
      seen.current.clear();
      setFrozen(null);
      setStatusFilter("all");
      setQuery("");
      setSelectedId(focusedRequestId);
      setDetailTab(request.http ? "http" : "overview");
    }
    onFocusHandled();
  }, [focusedRequestId, onFocusHandled, requests]);

  useEffect(() => {
    focusRow.current?.scrollIntoView({ block: "nearest" });
  }, [selectedId]);

  const displayRequests = useMemo(
    () =>
      source.map((request) => {
        const matchedRuleRaw = sanitizeRemoteRule(request.matchedRuleRaw);
        const matchedRuleSource = sanitizeRemoteText(request.matchedRuleSource);
        if (request.http) return { ...request, matchedRuleRaw, matchedRuleSource, http: sanitizeHttpInspection(request.http) };
        return matchedRuleRaw === request.matchedRuleRaw && matchedRuleSource === request.matchedRuleSource
          ? request
          : { ...request, matchedRuleRaw, matchedRuleSource };
      }),
    [source]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return displayRequests.filter((r) => {
      if (statusFilter === "decrypted" ? !r.http?.mitmDecrypted : statusFilter !== "all" && r.status !== statusFilter) return false;
      if (!q) return true;
      return (
        r.targetHost.toLowerCase().includes(q) ||
        (r.targetIp?.toLowerCase().includes(q) ?? false) ||
        (r.sourceIp?.toLowerCase().includes(q) ?? false) ||
        r.processName.toLowerCase().includes(q) ||
        r.matchedRuleRaw.toLowerCase().includes(q) ||
        r.finalNode.toLowerCase().includes(q) ||
        (r.http?.sanitizedPath.toLowerCase().includes(q) ?? false) ||
        (r.http?.method.toLowerCase().includes(q) ?? false)
      );
    });
  }, [displayRequests, query, statusFilter]);

  const selected = useMemo(
    () => displayRequests.find((r) => r.id === selectedId) ?? null,
    [displayRequests, selectedId]
  );

  const selectRequest = (request: TrackedRequest) => {
    setSelectedId(request.id);
    if (!selected) setDetailTab(request.http ? "http" : "overview");
  };

  const counts = { all: source.length, active: 0, completed: 0, rejected: 0, decrypted: 0 };
  for (const request of source) {
    counts[request.status]++;
    if (request.http?.mitmDecrypted) counts.decrypted++;
  }
  const toggleFreeze = () => {
    if (frozen) {
      seen.current.clear();
      setFrozen(null);
    } else {
      seen.current = new Set(requests.map(({ id }) => id));
      setNewRequests(0);
      setFrozen(requests);
    }
  };
  const exportRequests = () => {
    try {
      const entries = filtered.map((request) => ({ ...rawFields(request), processPath: request.processPath ? "••••••••" : null }));
      downloadText("surge-requests-" + Date.now() + ".json", JSON.stringify(entries, null, 2), "application/json");
      showToast({ tone: "success", message: `已导出 ${entries.length} 条脱敏请求` });
    } catch {
      showToast({ tone: "error", message: "无法导出请求" });
    }
  };
  const exportHar = () => {
    try {
      downloadText("surge-requests-" + Date.now() + ".har", buildHarArchive(filtered), "application/json");
      showToast({ tone: "success", message: "已导出 " + filtered.length + " 条脱敏请求 · HAR 1.2" });
    } catch {
      showToast({ tone: "error", message: "无法导出 HAR" });
    }
  };
  const terminate = async (id: string) => {
    if (terminatingIds.current.has(id) || writeDisabled) return;
    terminatingIds.current.add(id);
    setTerminating(new Set(terminatingIds.current));
    try {
      await onTerminate(id);
      showToast({ tone: "success", message: "连接已断开" });
    } catch (error) {
      showToast({ tone: "error", message: `断开连接失败 · ${sanitizeInspectionText(String(error))}` });
    } finally {
      terminatingIds.current.delete(id);
      setTerminating(new Set(terminatingIds.current));
    }
  };
  const copyAddress = async (request: TrackedRequest) => {
    try {
      await navigator.clipboard.writeText(request.http?.sanitizedUrl || formatEndpoint(request.targetHost, request.targetPort));
      showToast({ tone: "success", message: "已复制请求地址" });
    } catch {
      showToast({ tone: "error", message: "无法复制请求地址" });
    }
  };

  const sizeKey = bottom ? DETAIL_HEIGHT_KEY : DETAIL_KEY;
  const minSize = bottom ? 170 : DETAIL_MIN;
  const maxSize = bottom
    ? Math.max(minSize, splitSize.height - 128)
    : splitSize.width
      ? Math.max(minSize, Math.min(DETAIL_MAX, splitSize.width - TABLE_MIN))
      : DETAIL_MAX;
  const paneSize = clamp(bottom ? detailHeight : detailWidth, minSize, maxSize);
  const setSize = bottom ? setDetailHeight : setDetailWidth;
  const persistSize = (size: number) => {
    const next = clamp(size, minSize, maxSize);
    setSize(next);
    saveSetting(sizeKey, String(Math.round(next)));
  };
  const onDividerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId) || !splitRef.current) return;
    const rect = splitRef.current.getBoundingClientRect();
    setSize(clamp(bottom ? rect.bottom - e.clientY : rect.right - e.clientX, minSize, maxSize));
  };
  const onDividerKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 48 : 16;
    const next =
      e.key === (bottom ? "ArrowUp" : "ArrowLeft")
        ? paneSize + step
        : e.key === (bottom ? "ArrowDown" : "ArrowRight")
          ? paneSize - step
          : e.key === "Home"
            ? minSize
            : e.key === "End"
              ? maxSize
              : null;
    if (next === null) return;
    e.preventDefault();
    persistSize(next);
  };
  const onGridKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("button") || !filtered.length) return;
    const i = filtered.findIndex((request) => request.id === selectedId);
    const next =
      e.key === "ArrowDown"
        ? Math.min(i + 1, filtered.length - 1)
        : e.key === "ArrowUp"
          ? Math.max(0, i - 1)
          : e.key === "Home"
            ? 0
            : e.key === "End"
              ? filtered.length - 1
              : (e.key === "Enter" || e.key === " ") && i >= 0
                ? i
                : null;
    if (next === null) return;
    e.preventDefault();
    selectRequest(filtered[next]);
  };
  const closeDetail = () => {
    setSelectedId(null);
    grid.current?.focus({ preventScroll: true });
  };

  const emptyHint = capabilities.features.demoMode
    ? "启动引擎并开启系统代理，或在侧边栏打开「演示模式」"
    : "启动代理引擎并从受管设备或显式代理发起请求";

  const detailContent = selected ? (
    <>
      <div className="shrink-0 px-4 pt-3 pb-1">
        <SegmentedControl
          fill
          aria-label="详情分段"
          options={DETAIL_TABS.map((tab) =>
            tab.value === "http"
              ? {
                  ...tab,
                  label: (
                    <span className="inline-flex items-center gap-1">
                      HTTP {selected.http && <StatusDot tone="teal" />}
                    </span>
                  ),
                }
              : tab
          )}
          value={detailTab}
          onChange={setDetailTab}
        />
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        {detailTab === "overview" && <ConnectionOverview request={selected} status={status} config={mitmConfig} />}
        {detailTab === "http" &&
          (selected.http ? (
            <HttpDetail
              key={selected.id}
              request={selected}
              http={selected.http}
              onOpenScriptLogs={onOpenScriptLogs}
              captureEnabled={captureEnabled}
              captureBusy={actionBlocked}
              onToggleCapture={onToggleCapture}
            />
          ) : (
            <TunnelDetail
              request={selected}
              status={status}
              config={mitmConfig}
              busy={actionBlocked}
              {...{ onEnableMitm, onOpenCa, onOpenCaptureSettings, onAddMitmHostname }}
            />
          ))}
        {detailTab === "rules" && <RulesTab req={selected} />}
        {detailTab === "raw" && <RawTab key={selected.id} req={selected} />}
      </div>
    </>
  ) : null;

  return (
    <div
      className="@container relative flex h-full flex-col overflow-hidden"
      onKeyDown={(e) => {
        if (e.key === "Escape" && selected && !e.defaultPrevented) {
          e.preventDefault();
          closeDetail();
        }
      }}
    >
      {/* Desktop unified toolbar */}
      <header className="hidden min-h-11 shrink-0 flex-wrap items-center gap-2 border-b border-separator px-3 py-1.5 md:flex">
        <div className="flex shrink-0 items-baseline gap-2">
          <h1 className="text-body font-semibold">请求</h1>
          <span className="text-xs text-secondary tabular-nums">
            {filtered.length === source.length ? `${source.length} 条` : `${filtered.length} / ${source.length} 条`}
          </span>
        </div>
        <SegmentedControl
          aria-label="状态筛选"
          options={FILTERS.map((filter) => ({
            ...filter,
            label: (
              <>
                {filter.label}
                <span className="rounded-full bg-control px-1 text-caption text-secondary tabular-nums">
                  {counts[filter.value]}
                </span>
              </>
            ),
          }))}
          value={statusFilter}
          onChange={setStatusFilter}
        />
        <div className="ml-auto flex min-w-0 flex-wrap items-center gap-1.5">
          <SearchField
            className="w-36 min-w-0 @[800px]:w-52"
            value={query}
            onChange={setQuery}
            placeholder="搜索请求"
            title="搜索域名、来源 IP、进程、规则或 HTTP 路径"
          />
          <Button
            onClick={toggleFreeze}
            aria-pressed={Boolean(frozen)}
            icon={frozen ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
          >
            {frozen ? "继续" : "暂停"}
            {frozen && <Tag tone="orange">+{newRequests} 条新请求</Tag>}
          </Button>
          <Button
            variant={captureEnabled ? "destructive" : "secondary"}
            aria-pressed={captureEnabled}
            disabled={actionBlocked}
            title="捕获新请求的 HTTP Body。请求与响应每侧最多 64 KiB，共用 16 MiB 环形内存缓存。"
            onClick={onToggleCapture}
            icon={<StatusDot tone={captureEnabled ? "red" : "gray"} />}
          >
            {captureEnabled ? "捕获中" : "捕获 Body"}
          </Button>
          <Button
            disabled={!filtered.length}
            title="导出当前筛选列表（敏感头脱敏，不含 Body）"
            onClick={exportHar}
            icon={<Download className="size-3.5" />}
          >
            导出 HAR
          </Button>
          <Button
            variant="plain"
            square
            title="导出 JSON"
            aria-label="导出 JSON"
            disabled={!filtered.length}
            onClick={exportRequests}
            icon={<Download className="size-3.5" />}
          />
          <Button
            variant="plain"
            disabled={Boolean(frozen) || writeDisabled}
            onClick={onClear}
            title="清空"
            aria-label="清空"
            icon={<Trash2 className="size-3.5" />}
          >
            <span className="hidden @[800px]:inline">清空</span>
          </Button>
        </div>
      </header>

      {/* Mobile compact search + horizontally scrollable filter pills */}
      <header className="flex shrink-0 flex-col gap-2 border-b border-separator px-3.5 py-2 md:hidden">
        <div className="flex items-center gap-2">
          <SearchField
            className="min-w-0 flex-1"
            value={query}
            onChange={setQuery}
            placeholder="搜索域名、来源 IP、规则或路径"
          />
          <Button
            size="md"
            variant="secondary"
            square
            aria-label="更多请求操作"
            onClick={() => setMobileActionsOpen(true)}
            className="min-h-11 min-w-11 shrink-0"
            icon={<MoreHorizontal className="size-4" />}
          />
        </div>
        <div className="flex items-center gap-1.5 overflow-x-auto py-0.5 scrollbar-none">
          {FILTERS.map((filter) => {
            const active = statusFilter === filter.value;
            return (
              <button
                key={filter.value}
                type="button"
                aria-pressed={active}
                onClick={() => setStatusFilter(filter.value)}
                className={cn(
                  "inline-flex min-h-11 shrink-0 items-center gap-1 rounded-full border px-3 text-xs font-medium transition-colors",
                  active
                    ? "border-accent/30 bg-selected-soft text-accent-fg"
                    : "border-outline bg-control text-secondary"
                )}
              >
                <span>{filter.label}</span>
                <span className="font-mono text-caption opacity-80 tabular-nums">{counts[filter.value]}</span>
              </button>
            );
          })}
        </div>
        {(frozen || captureEnabled) && (
          <div className="flex flex-wrap items-center gap-1.5 text-caption">
            {frozen && <Tag tone="orange">已暂停 · +{newRequests} 条新请求</Tag>}
            {captureEnabled && <Tag tone="red">HTTP Body 捕获中</Tag>}
          </div>
        )}
      </header>

      {/* Mobile card list */}
      <div className="min-h-0 flex-1 overflow-y-auto md:hidden">
        {filtered.length === 0 ? (
          <EmptyState title="当前筛选条件下暂无请求" hint={emptyHint} />
        ) : (
          <div className="divide-y divide-separator">
            {filtered.map((req) => {
              const sourceLabel = req.sourceIp || req.processName;
              const isSelected = req.id === selectedId;
              return (
                <button
                  key={req.id}
                  type="button"
                  onClick={() => selectRequest(req)}
                  className={cn(
                    "flex min-h-[68px] w-full flex-col justify-center gap-1.5 px-3.5 py-2.5 text-left transition-colors tabular-nums active:bg-pressed",
                    isSelected ? "bg-selected-soft" : "hover:bg-hover"
                  )}
                >
                  <div className="flex min-w-0 items-center gap-1.5">
                    <StatusCell status={req.status} dotOnly />
                    {req.http && <Tag mono tone={httpMethodTone(req.http.method)}>{req.http.method}</Tag>}
                    {req.http?.statusCode != null && (
                      <Tag mono tone={httpStatusTone(req.http.statusCode)}>{req.http.statusCode}</Tag>
                    )}
                    <span className="min-w-0 flex-1 truncate font-mono text-xs font-medium text-primary">
                      {req.targetHost}
                      <span className="text-secondary">:{req.targetPort}</span>
                    </span>
                    <span className="shrink-0 font-mono text-caption text-secondary">
                      {formatBytes(req.uploadBytes + req.downloadBytes)} · {formatDuration(req.durationMs)}
                    </span>
                  </div>
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-caption">
                    {req.http?.sanitizedPath && (
                      <span className="max-w-[55%] truncate font-mono text-secondary">{req.http.sanitizedPath}</span>
                    )}
                    {req.http?.mitmDecrypted && <Tag tone="teal">MITM</Tag>}
                    {req.http?.hasRewrite && <Tag tone="accent">Rewrite</Tag>}
                    {req.http?.hasMapLocal && <Tag tone="purple">Map Local</Tag>}
                    {req.http?.hasScript && (
                      <Tag
                        tone={
                          req.http.pipeline.some((s) => s.kind === "script" && s.outcome === "error") || req.http.scriptFailed
                            ? "red"
                            : req.http.pipeline.some((s) => s.kind === "script" && s.outcome === "timeout")
                              ? "orange"
                              : "purple"
                        }
                      >
                        Script
                      </Tag>
                    )}
                    {sourceLabel && (
                      <span className="truncate font-mono text-secondary">{sourceLabel}</span>
                    )}
                    <span className="ml-auto flex shrink-0 items-center gap-1">
                      {req.matchedRuleLine && <span className="font-mono text-tertiary">L{req.matchedRuleLine}</span>}
                      <Tag tone={policyTone(req.finalNode)}>{req.finalNode}</Tag>
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Desktop split view: table | detail */}
      <div ref={splitRef} className={cn("hidden min-h-0 flex-1 overflow-hidden md:flex", bottom && "flex-col")}>
        <div className="@container flex min-h-0 min-w-0 flex-1 flex-col">
          <div
            ref={grid}
            role="grid"
            aria-label="请求列表"
            tabIndex={0}
            onKeyDown={onGridKey}
            aria-activedescendant={filtered.some((entry) => entry.id === selectedId) ? `request-row-${selectedId}` : undefined}
            className="min-h-0 flex-1 overflow-y-auto text-xs focus-visible:outline-offset-[-2px]"
          >
            <div
              role="row"
              className={cn(COLUMNS, "thead sticky top-0 z-10 h-6 border-b border-separator text-caption font-medium text-secondary")}
            >
              <div role="columnheader" aria-label="状态">
                <span className={COL_WIDE}>状态</span>
              </div>
              <div role="columnheader" className={COL_WIDE}>协议</div>
              <div role="columnheader">目标主机</div>
              <div role="columnheader" className={COL_PROCESS}>{isLinux ? "来源设备 / 进程" : "进程"}</div>
              <div role="columnheader">策略</div>
              <div role="columnheader" className={COL_RULE}>命中规则</div>
              <div role="columnheader" className="text-end">流量</div>
              <div role="columnheader" className={cn(COL_WIDE, "text-end")}>耗时</div>
              <div role="columnheader" aria-label="连接操作" />
            </div>

            {filtered.length === 0 ? (
              <EmptyState title="当前筛选条件下暂无请求" hint={emptyHint} />
            ) : (
              filtered.map((req) => {
                const isSelected = req.id === selectedId;
                const busy = terminating.has(req.id);
                const originDisplay = isLinux
                  ? req.sourceIp || req.processName || "—"
                  : req.processName || req.sourceIp || "—";
                return (
                  <div
                    key={req.id}
                    ref={isSelected ? focusRow : undefined}
                    role="row"
                    id={`request-row-${req.id}`}
                    aria-selected={isSelected}
                    data-selected={isSelected}
                    onClick={() => {
                      grid.current?.focus({ preventScroll: true });
                      selectRequest(req);
                    }}
                    className={cn(
                      COLUMNS,
                      "group relative border-b border-separator/60 tabular-nums transition-colors duration-120",
                      req.http ? "min-h-[26px] py-1.5" : "h-[26px]",
                      isSelected
                        ? "bg-selected-soft before:absolute before:inset-y-0 before:left-0 before:w-[2.5px] before:bg-accent"
                        : "hover:bg-hover active:bg-pressed"
                    )}
                  >
                    <div role="gridcell"><StatusCell status={req.status} collapsible /></div>
                    <div role="gridcell" className={cn(COL_WIDE, "font-mono text-caption text-secondary")}>{req.network || "TCP"}</div>
                    <div role="gridcell" className="min-w-0 font-mono">
                      <div className="truncate" title={`${req.targetHost}:${req.targetPort}`}>
                        {req.targetHost}
                        <span className="text-secondary">:{req.targetPort}</span>
                      </div>
                      {req.http && <HttpRequestLine http={req.http} />}
                    </div>
                    <div
                      role="gridcell"
                      className={cn(COL_PROCESS, "truncate", isLinux && req.sourceIp && "font-mono")}
                      title={isLinux ? (req.sourceIp || req.processName) : (req.processPath ?? req.processName)}
                    >
                      {originDisplay}
                    </div>
                    <div role="gridcell" className="truncate">
                      <Tag tone={policyTone(req.finalNode)} title={req.policyChain.join(" ▸ ") || req.finalNode}>
                        {req.finalNode}
                      </Tag>
                    </div>
                    <div
                      role="gridcell"
                      className={cn(COL_RULE, "truncate font-mono text-caption tracking-tight text-secondary")}
                      title={req.matchedRuleLine ? `L${req.matchedRuleLine} · ${req.matchedRuleRaw}` : req.matchedRuleRaw}
                    >
                      {req.matchedRuleLine && <span className="mr-1">L{req.matchedRuleLine}</span>}
                      {ruleType(req.matchedRuleRaw)}
                    </div>
                    <div role="gridcell" className="text-end">{formatBytes(req.uploadBytes + req.downloadBytes)}</div>
                    <div role="gridcell" className={cn(COL_WIDE, "text-end", req.durationMs >= 3000 ? "text-orange-fg" : "text-secondary")}>
                      {formatDuration(req.durationMs)}
                    </div>
                    <div role="gridcell">
                      {req.status === "active" && !req.simulated && (
                        <Button
                          square
                          variant="plain"
                          disabled={busy || writeDisabled}
                          className={cn("text-red-fg! opacity-0 group-hover:opacity-100 focus-visible:opacity-100", busy && "opacity-100!")}
                          aria-label={`断开 ${req.targetHost}`}
                          title="断开连接"
                          onClick={(e) => {
                            e.stopPropagation();
                            void terminate(req.id);
                          }}
                          icon={busy ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Ban className="size-3.5" />}
                        />
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Desktop resizable detail pane */}
        {selected && (
          <>
            <div
              role="separator"
              aria-orientation={bottom ? "horizontal" : "vertical"}
              aria-label="调整详情栏尺寸"
              aria-valuemin={minSize}
              aria-valuemax={maxSize}
              aria-valuenow={paneSize}
              tabIndex={0}
              onPointerDown={(e) => {
                e.preventDefault();
                e.currentTarget.setPointerCapture(e.pointerId);
              }}
              onPointerMove={onDividerMove}
              onLostPointerCapture={() => saveSetting(sizeKey, String(Math.round(paneSize)))}
              onKeyDown={onDividerKey}
              onDoubleClick={() => persistSize(bottom ? 270 : DETAIL_DEFAULT)}
              title="拖动调整尺寸，双击恢复默认"
              className={cn("group relative z-10 shrink-0 bg-separator outline-offset-0", bottom ? "h-px cursor-row-resize" : "w-px cursor-col-resize")}
            >
              <span className={cn("absolute", bottom ? "inset-x-0 -top-[3px] h-[7px]" : "inset-y-0 -left-[3px] w-[7px]")} />
              <span
                className={cn(
                  "pointer-events-none absolute bg-accent opacity-0 group-hover:opacity-60 group-active:opacity-100",
                  bottom ? "inset-x-0 -top-px h-[3px]" : "inset-y-0 -left-px w-[3px]"
                )}
              />
            </div>

            <aside
              style={bottom ? { height: paneSize } : { width: paneSize }}
              className="flex min-h-0 shrink-0 flex-col overflow-hidden bg-surface-subtle tabular-nums"
            >
              <div className="flex shrink-0 items-start justify-between gap-2 px-4 pt-3.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs text-secondary">
                    <StatusCell status={selected.status} />
                    <span className="font-mono tabular-nums">{formatTimeClock(selected.startTime)}</span>
                  </div>
                  <div className="mt-1.5 font-mono text-body font-semibold break-all select-text tabular-nums">
                    {formatEndpoint(selected.targetHost, selected.targetPort)}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    variant="plain"
                    square
                    title="复制请求地址"
                    aria-label="复制请求地址"
                    onClick={() => void copyAddress(selected)}
                    icon={<Copy className="size-3.5" />}
                  />
                  <Button
                    variant="plain"
                    square
                    title={bottom ? "右侧停靠" : "底部停靠"}
                    aria-label={bottom ? "右侧停靠" : "底部停靠"}
                    icon={bottom ? <PanelRight className="size-3.5" /> : <PanelBottom className="size-3.5" />}
                    onClick={() => {
                      const next = bottom ? "right" : "bottom";
                      setDock(next);
                      saveSetting(DOCK_KEY, next);
                    }}
                  />
                  <Button variant="plain" square aria-label="关闭详情" onClick={closeDetail} icon={<X className="size-3.5" />} />
                </div>
              </div>

              {detailContent}

              <div className={cn("shrink-0 border-t border-separator px-4 py-2", bottom ? "flex flex-wrap justify-end gap-2" : "space-y-2")}>
                <Button
                  block={!bottom}
                  size="md"
                  onClick={() => onInspectInRuleTester(selected.targetHost, selected.processPath, selected.sourceIp)}
                  icon={<FlaskConical className="size-3.5 text-accent" />}
                >
                  在规则测试器中检查
                </Button>
                {selected.status === "active" && !selected.simulated && (
                  <Button
                    block={!bottom}
                    size="md"
                    variant="destructive"
                    disabled={terminating.has(selected.id) || writeDisabled}
                    onClick={() => void terminate(selected.id)}
                    icon={terminating.has(selected.id) ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Ban className="size-3.5" />}
                  >
                    断开此连接
                  </Button>
                )}
              </div>
            </aside>
          </>
        )}
      </div>

      {/* Mobile full-screen detail drawer — anchored inside content container BELOW GlobalStatusStack so 60s countdown & stale banners remain visible! */}
      {selected && (
        <div className="absolute inset-0 z-20 flex flex-col bg-window text-primary md:hidden">
          <header className="flex shrink-0 items-center gap-2 border-b border-separator bg-panel-solid/95 pr-[max(8px,var(--safe-right))] pl-[max(4px,var(--safe-left))] backdrop-blur-md">
            <button
              type="button"
              aria-label="返回请求列表"
              onClick={closeDetail}
              className="flex size-11 shrink-0 items-center justify-center rounded-lg text-primary active:bg-pressed"
            >
              <ChevronLeft className="size-5" aria-hidden="true" />
            </button>
            <div className="min-w-0 flex-1 py-2">
              <div className="truncate font-mono text-body font-semibold">
                {formatEndpoint(selected.targetHost, selected.targetPort)}
              </div>
              <div className="flex items-center gap-2 text-caption text-secondary">
                <StatusCell status={selected.status} />
                <span className="font-mono tabular-nums">{formatTimeClock(selected.startTime)}</span>
              </div>
            </div>
            <button
              type="button"
              aria-label="复制请求地址"
              onClick={() => void copyAddress(selected)}
              className="flex size-11 shrink-0 items-center justify-center rounded-lg text-secondary active:bg-pressed"
            >
              <Copy className="size-4" aria-hidden="true" />
            </button>
          </header>

          {detailContent}

          <footer className="flex shrink-0 flex-col gap-2 border-t border-separator bg-panel-solid px-4 pt-2.5 pb-[max(0.75rem,var(--safe-bottom))]">
            <Button
              size="lg"
              block
              onClick={() => {
                const targetHost = selected.targetHost;
                const proc = selected.processPath;
                const src = selected.sourceIp;
                closeDetail();
                onInspectInRuleTester(targetHost, proc, src);
              }}
              icon={<FlaskConical className="size-4 text-accent" />}
            >
              在规则测试器中检查
            </Button>
            {selected.status === "active" && !selected.simulated && (
              <Button
                size="lg"
                block
                variant="destructive"
                disabled={terminating.has(selected.id) || writeDisabled}
                onClick={() => void terminate(selected.id)}
                icon={terminating.has(selected.id) ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" /> : <Ban className="size-4" />}
              >
                断开此连接
              </Button>
            )}
          </footer>
        </div>
      )}

      {/* Mobile list actions BottomSheet */}
      <BottomSheet open={mobileActionsOpen} title="请求列表操作" onClose={() => setMobileActionsOpen(false)}>
        <div className="space-y-2">
          <Button
            size="lg"
            block
            variant="secondary"
            onClick={() => {
              toggleFreeze();
              setMobileActionsOpen(false);
            }}
            icon={frozen ? <Play className="size-4" /> : <Pause className="size-4" />}
          >
            {frozen ? `恢复实时刷新 (+${newRequests})` : "暂停实时刷新"}
          </Button>
          <Button
            size="lg"
            block
            variant={captureEnabled ? "destructive" : "secondary"}
            disabled={actionBlocked}
            onClick={() => {
              onToggleCapture();
              setMobileActionsOpen(false);
            }}
            icon={<StatusDot tone={captureEnabled ? "red" : "gray"} />}
          >
            {captureEnabled ? "停止 HTTP Body 捕获" : "开启 HTTP Body 捕获"}
          </Button>
          <Button
            size="lg"
            block
            variant="secondary"
            disabled={!filtered.length}
            onClick={() => {
              exportHar();
              setMobileActionsOpen(false);
            }}
            icon={<Download className="size-4" />}
          >
            导出脱敏 HAR ({filtered.length} 条)
          </Button>
          <Button
            size="lg"
            block
            variant="secondary"
            disabled={!filtered.length}
            onClick={() => {
              exportRequests();
              setMobileActionsOpen(false);
            }}
            icon={<Download className="size-4" />}
          >
            导出脱敏 JSON
          </Button>
          <Button
            size="lg"
            block
            variant="destructive"
            disabled={Boolean(frozen) || writeDisabled}
            onClick={() => {
              onClear();
              setMobileActionsOpen(false);
            }}
            icon={<Trash2 className="size-4" />}
          >
            清空近期请求记录
          </Button>
        </div>
      </BottomSheet>
    </div>
  );
}

function HttpRequestLine({ http }: { http: HttpInspectionInfo }) {
  const scriptError = http.pipeline.some((step) => step.kind === "script" && step.outcome === "error");
  const scriptTimedOut = http.pipeline.some((step) => step.kind === "script" && step.outcome === "timeout");
  const scriptTone = scriptError ? "red" : scriptTimedOut ? "orange" : http.scriptFailed ? "red" : "purple";
  return (
    <div className="mt-0.5 space-y-0.5 text-caption">
      <div className="flex items-center gap-1.5">
        <span className="shrink-0"><Tag mono tone={httpMethodTone(http.method)}>{http.method}</Tag></span>
        {http.statusCode !== null && <span className="shrink-0"><Tag mono tone={httpStatusTone(http.statusCode)}>{http.statusCode}</Tag></span>}
        <span className="min-w-0 truncate text-secondary" title={http.sanitizedPath}>{http.sanitizedPath}</span>
      </div>
      {(http.mitmDecrypted || http.hasRewrite || http.hasMapLocal || http.hasScript) && (
        <div className="flex flex-wrap gap-1">
          {http.mitmDecrypted && <Tag tone="teal">MITM</Tag>}
          {http.hasRewrite && <Tag tone="accent">Rewrite</Tag>}
          {http.hasMapLocal && <Tag tone="purple">Map Local</Tag>}
          {http.hasScript && (
            <Tag tone={scriptTone} title={scriptError ? "脚本异常" : scriptTimedOut ? "脚本超时" : undefined}>
              Script
            </Tag>
          )}
        </div>
      )}
    </div>
  );
}

function RulesTab({ req }: { req: TrackedRequest }) {
  return (
    <Section
      title="规则追踪"
      action={
        req.matchedRuleLine ? (
          <Tag mono>
            <span className="tabular-nums">行 {req.matchedRuleLine}</span>
          </Tag>
        ) : undefined
      }
    >
      <GroupedList>
        <MetaRow label="来源" value={req.matchedRuleSource} />
        <MetaRow label="规则" value={req.matchedRuleRaw} mono block />
        <div className="px-3.5 py-2">
          <div className="mb-1.5 text-xs text-secondary">策略求值路径</div>
          <div className="flex flex-wrap items-center gap-1">
            {req.policyChain.map((step, idx) => (
              <div key={`${step}-${idx}`} className="flex items-center gap-1">
                {idx > 0 && <ChevronRight className="size-3 text-secondary" />}
                <Tag mono tone={policyTone(step)}>
                  {step}
                </Tag>
              </div>
            ))}
          </div>
        </div>
      </GroupedList>
    </Section>
  );
}

function rawFields(req: TrackedRequest, hideLocalPath = false): Record<string, unknown> {
  const safe: TrackedRequest = {
    ...req,
    kernelRule: req.kernelRule && sanitizeInspectionText(req.kernelRule),
    kernelRulePayload: req.kernelRulePayload && sanitizeInspectionText(req.kernelRulePayload),
    http: req.http
      ? {
          ...req.http,
          pipeline: req.http.pipeline.map((step) => ({ ...step, name: sanitizeInspectionText(step.name) })),
        }
      : undefined,
  };
  if (hideLocalPath) {
    const { processPath: _omitted, ...withoutProcessPath } = safe;
    return withoutProcessPath;
  }
  return safe as unknown as Record<string, unknown>;
}

function RawTab({ req }: { req: TrackedRequest }) {
  const capabilities = useCapabilities();
  const hideLocalPath = !capabilities.features.openDataDir;
  const showToast = useToast();
  const [mode, setMode] = useState<"kv" | "json">("kv");
  const text = useMemo(() => {
    const fields = rawFields(req, hideLocalPath);
    return mode === "json"
      ? JSON.stringify(fields, null, 2)
      : Object.entries(fields)
          .map(([key, value]) => `${key}: ${typeof value === "string" ? value : JSON.stringify(value, null, 2)}`)
          .join("\n");
  }, [req, mode, hideLocalPath]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      showToast({ tone: "success", message: "已复制脱敏请求字段" });
    } catch {
      showToast({ tone: "error", message: "无法复制请求字段" });
    }
  };
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedControl
          aria-label="原始字段显示格式"
          value={mode}
          onChange={setMode}
          options={[
            { value: "kv", label: "KV" },
            { value: "json", label: "JSON" },
          ]}
        />
        <Button onClick={copy} icon={<Copy className="size-3.5" />}>
          复制（脱敏）
        </Button>
      </div>
      <pre
        aria-label="原始请求字段"
        className="overflow-x-auto rounded-md border border-outline bg-field p-2.5 font-mono text-caption leading-relaxed whitespace-pre-wrap wrap-anywhere select-text"
      >
        {text}
      </pre>
    </div>
  );
}

function StatusCell({
  status,
  collapsible,
  dotOnly,
}: {
  status: RequestStatus;
  collapsible?: boolean;
  dotOnly?: boolean;
}) {
  const tone = status === "active" ? "green" : status === "rejected" ? "red" : "gray";
  const label = status === "active" ? "活跃" : status === "rejected" ? "已拦截" : "完成";
  return (
    <span className="flex items-center gap-1.5 whitespace-nowrap" title={label}>
      <StatusDot tone={tone} />
      {!dotOnly && <span className={cn(collapsible && "hidden @[520px]:inline")}>{label}</span>}
    </span>
  );
}

function ruleType(raw: string): string {
  return raw.split(",")[0].trim();
}

function MetaRow({
  label,
  value,
  mono,
  block,
}: {
  label: string;
  value: string;
  mono?: boolean;
  block?: boolean;
}) {
  return (
    <div className={cn("px-3.5 py-1.5 text-xs", !block && "flex items-center justify-between gap-3")}>
      <span className="shrink-0 text-secondary">{label}</span>
      <span
        className={cn(
          "text-label select-text tabular-nums",
          block ? "mt-0.5 block break-all" : "truncate",
          mono && "font-mono"
        )}
      >
        {value}
      </span>
    </div>
  );
}
