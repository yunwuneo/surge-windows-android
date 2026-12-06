import { useEffect, useMemo, useRef, useState } from "react";
import { Ban, Check, ChevronRight, Copy, FlaskConical, Trash2, X } from "lucide-react";
import { formatBytes, formatDuration, formatTimeClock, sanitizeInspectionText, sanitizeRemoteRule, sanitizeRemoteText } from "../lib/format";
import { isReject, policyTone } from "../lib/policy";
import type { HttpInspectionInfo, RequestStatus, TrackedRequest } from "../types/surge";
import { HttpDetail, httpStatusTone, sanitizeHttpInspection } from "./RequestHttpView";
import {
  Button,
  cn,
  EmptyState,
  GroupedList,
  SearchField,
  SegmentedControl,
  Section,
  StatusDot,
  Tag,
} from "./ui";

interface RequestsViewProps {
  requests: TrackedRequest[];
  mitmEnabled: boolean;
  focusedRequestId: string | null;
  onFocusHandled: () => void;
  onOpenScriptLogs: (script: string, logId: string | null) => void;
  onClear: () => void;
  onTerminate: (connId: string) => void;
  onInspectInRuleTester: (host: string, processPath: string | null) => void;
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

/* Detail pane width: draggable divider, persisted. */
const DETAIL_KEY = "surge.requests.detailWidth";
const DETAIL_MIN = 260;
const DETAIL_MAX = 480;
const DETAIL_DEFAULT = 300;
/** The table pane never shrinks below this while dragging (keeps the compact tier usable). */
const TABLE_MIN = 340;

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

function loadDetailWidth(): number {
  try {
    const v = Number(localStorage.getItem(DETAIL_KEY));
    if (Number.isFinite(v) && v > 0) return clamp(v, DETAIL_MIN, DETAIL_MAX);
  } catch {
    // storage unavailable
  }
  return DETAIL_DEFAULT;
}

function saveDetailWidth(v: number) {
  try {
    localStorage.setItem(DETAIL_KEY, String(Math.round(v)));
  } catch {
    // storage unavailable
  }
}

/*
 * Responsive columns, driven by the width of the table pane (container queries) so the
 * inspector being open/closed, its width and the window size all reduce columns gracefully.
 * The target host is always the flexible, widest column.
 *   < 560   dot · host · policy · traffic
 *   ≥ 560   status · proto · host · policy · traffic · time
 *   ≥ 636   + process
 *   ≥ 744   + hit rule (type + line)
 * Column order in the DOM: status, proto, host, process, policy, rule, traffic, time.
 */
const COLUMNS = cn(
  "grid items-center gap-x-1.5 px-4",
  "grid-cols-[14px_minmax(120px,1fr)_76px_60px]",
  "@[560px]:grid-cols-[48px_28px_minmax(180px,1fr)_76px_60px_46px]",
  "@[636px]:grid-cols-[48px_28px_minmax(180px,1fr)_76px_76px_60px_46px]",
  "@[744px]:grid-cols-[48px_28px_minmax(180px,1fr)_76px_76px_104px_60px_46px]"
);

const COL_WIDE = "hidden @[560px]:block";
const COL_PROCESS = "hidden @[636px]:block";
const COL_RULE = "hidden @[744px]:block";

export function RequestsView({
  requests,
  mitmEnabled,
  focusedRequestId,
  onFocusHandled,
  onOpenScriptLogs,
  onClear,
  onTerminate,
  onInspectInRuleTester,
}: RequestsViewProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<FilterPill>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("overview");

  const [detailWidth, setDetailWidth] = useState(loadDetailWidth);
  const [splitWidth, setSplitWidth] = useState(0);
  const splitRef = useRef<HTMLDivElement>(null);
  const focusRow = useRef<HTMLDivElement>(null);
  const offersDecryptedFilter = mitmEnabled || requests.some((r) => r.http?.mitmDecrypted);

  useEffect(() => {
    const el = splitRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setSplitWidth(el.clientWidth));
    ro.observe(el);
    setSplitWidth(el.clientWidth);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (!focusedRequestId) return;
    const request = requests.find(({ id }) => id === focusedRequestId);
    if (request) {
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

  useEffect(() => {
    if (!offersDecryptedFilter && statusFilter === "decrypted") setStatusFilter("all");
  }, [offersDecryptedFilter, statusFilter]);

  const displayRequests = useMemo(() => requests.map((request) => {
    const matchedRuleRaw = sanitizeRemoteRule(request.matchedRuleRaw);
    const matchedRuleSource = sanitizeRemoteText(request.matchedRuleSource);
    if (request.http) return { ...request, matchedRuleRaw, matchedRuleSource, http: sanitizeHttpInspection(request.http) };
    return matchedRuleRaw === request.matchedRuleRaw && matchedRuleSource === request.matchedRuleSource
      ? request : { ...request, matchedRuleRaw, matchedRuleSource };
  }), [requests]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return displayRequests.filter((r) => {
      if (statusFilter === "decrypted" ? !r.http?.mitmDecrypted : statusFilter !== "all" && r.status !== statusFilter) return false;
      if (!q) return true;
      return (
        r.targetHost.toLowerCase().includes(q) ||
        (r.targetIp?.toLowerCase().includes(q) ?? false) ||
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
    if (!request.http && detailTab === "http") setDetailTab("overview");
    else if (!selected && request.http) setDetailTab("http");
  };

  // Effective bounds: 260–480, and never so wide that the table pane drops below its minimum.
  const maxWidth = splitWidth ? Math.max(DETAIL_MIN, Math.min(DETAIL_MAX, splitWidth - TABLE_MIN)) : DETAIL_MAX;
  const paneWidth = clamp(detailWidth, DETAIL_MIN, maxWidth);

  const onDividerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
  };
  const onDividerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId) || !splitRef.current) return;
    const rect = splitRef.current.getBoundingClientRect();
    setDetailWidth(clamp(rect.right - e.clientX, DETAIL_MIN, maxWidth));
  };
  const onDividerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
    saveDetailWidth(paneWidth);
  };
  const onDividerKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 48 : 16;
    let next: number | null = null;
    if (e.key === "ArrowLeft") next = paneWidth + step;
    else if (e.key === "ArrowRight") next = paneWidth - step;
    else if (e.key === "Home") next = DETAIL_MIN;
    else if (e.key === "End") next = maxWidth;
    if (next === null) return;
    e.preventDefault();
    const v = clamp(next, DETAIL_MIN, maxWidth);
    setDetailWidth(v);
    saveDetailWidth(v);
  };
  const resetWidth = () => {
    setDetailWidth(DETAIL_DEFAULT);
    saveDetailWidth(DETAIL_DEFAULT);
  };

  return (
    <div className="@container flex h-full flex-col overflow-hidden">
      {/* Unified toolbar (SGDMainWindowController): title, segmented filter, search, clear */}
      <header className="flex h-11 shrink-0 items-center gap-3 border-b border-separator px-4">
        <div className="flex shrink-0 items-baseline gap-2">
          <h1 className="text-body font-semibold">请求</h1>
          <span className="text-xs text-secondary tabular-nums">
            {filtered.length === requests.length
              ? `${requests.length} 条`
              : `${filtered.length} / ${requests.length} 条`}
          </span>
        </div>
        <SegmentedControl
          aria-label="状态筛选"
          options={offersDecryptedFilter ? FILTERS : FILTERS.filter((filter) => filter.value !== "decrypted")}
          value={statusFilter}
          onChange={setStatusFilter}
        />
        <div className="ml-auto flex min-w-0 items-center gap-1.5">
          <SearchField
            className="w-36 min-w-0 @[800px]:w-52"
            value={query}
            onChange={setQuery}
            placeholder="搜索请求"
            title="搜索域名、IP、进程、规则或 HTTP 路径"
          />
          <Button
            variant="plain"
            onClick={onClear}
            title="清空"
            aria-label="清空"
            icon={<Trash2 className="size-3.5" />}
          >
            <span className="hidden @[800px]:inline">清空</span>
          </Button>
        </div>
      </header>

      {/* Split view: table | detail */}
      <div ref={splitRef} className="flex min-h-0 flex-1 overflow-hidden">
        <div className="@container flex min-w-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 overflow-y-auto text-xs">
            {/* Sticky TableHeader row */}
            <div
              className={cn(
                COLUMNS,
                "thead sticky top-0 z-10 h-6 border-b border-separator text-caption font-medium text-secondary"
              )}
            >
              <div>
                <span className={COL_WIDE}>状态</span>
              </div>
              <div className={COL_WIDE}>协议</div>
              <div>目标主机</div>
              <div className={COL_PROCESS}>进程</div>
              <div>策略</div>
              <div className={COL_RULE}>命中规则</div>
              <div className="text-end">流量</div>
              <div className={cn(COL_WIDE, "text-end")}>耗时</div>
            </div>

            {filtered.length === 0 ? (
              <EmptyState
                title="当前筛选条件下暂无请求"
                hint="启动引擎并开启系统代理，或在侧边栏打开「演示模式」"
              />
            ) : (
              filtered.map((req) => {
                const isSelected = req.id === selectedId;
                const dim = isSelected ? "text-white/75" : "text-secondary";
                return (
                  <div
                    key={req.id}
                    ref={isSelected ? focusRow : undefined}
                    role="row"
                    tabIndex={0}
                    aria-selected={isSelected}
                    data-selected={isSelected}
                    onClick={() => selectRequest(req)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        selectRequest(req);
                      }
                    }}
                    className={cn(
                      COLUMNS,
                      "border-b border-separator/60 tabular-nums transition-colors duration-120",
                      req.http ? "min-h-[26px] py-1.5" : "h-[26px]",
                      isSelected ? "bg-accent text-white" : "hover:bg-hover active:bg-pressed"
                    )}
                  >
                    <StatusCell status={req.status} selected={isSelected} collapsible />
                    <div className={cn(COL_WIDE, "font-mono text-caption", dim)}>{req.network || "TCP"}</div>
                    <div className="min-w-0 font-mono">
                      <div className="truncate" title={`${req.targetHost}:${req.targetPort}`}>
                        {req.targetHost}
                        <span className={dim}>:{req.targetPort}</span>
                      </div>
                      {req.http && <HttpRequestLine http={req.http} selected={isSelected} />}
                    </div>
                    <div className={cn(COL_PROCESS, "truncate")} title={req.processPath ?? req.processName}>
                      {req.processName}
                    </div>
                    <div className="truncate">
                      <NodeTag node={req.finalNode} chain={req.policyChain} onAccent={isSelected} />
                    </div>
                    <div
                      className={cn(COL_RULE, "truncate font-mono text-caption tracking-tight", dim)}
                      title={req.matchedRuleLine ? `L${req.matchedRuleLine} · ${req.matchedRuleRaw}` : req.matchedRuleRaw}
                    >
                      {req.matchedRuleLine && <span className="mr-1">L{req.matchedRuleLine}</span>}
                      {ruleType(req.matchedRuleRaw)}
                    </div>
                    <div className="text-end">{formatBytes(req.uploadBytes + req.downloadBytes)}</div>
                    <div className={cn(COL_WIDE, "text-end", dim)}>{formatDuration(req.durationMs)}</div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Draggable 1px Separator divider + detail pane (hidden while nothing is selected) */}
        {selected && (
          <>
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="调整详情栏宽度"
              aria-valuemin={DETAIL_MIN}
              aria-valuemax={maxWidth}
              aria-valuenow={paneWidth}
              tabIndex={0}
              onPointerDown={onDividerDown}
              onPointerMove={onDividerMove}
              onPointerUp={onDividerUp}
              onPointerCancel={onDividerUp}
              onKeyDown={onDividerKey}
              onDoubleClick={resetWidth}
              title="拖动调整宽度，双击恢复默认"
              className="group relative w-px shrink-0 cursor-col-resize bg-separator outline-offset-0"
            >
              {/* wider invisible hit area */}
              <span className="absolute inset-y-0 -left-[3px] w-[7px]" />
              <span className="absolute inset-y-0 -left-px w-[3px] bg-accent opacity-0 transition-opacity duration-120 group-hover:opacity-60 group-active:opacity-100" />
            </div>

            <aside
              style={{ width: paneWidth }}
              className="flex shrink-0 flex-col overflow-hidden tabular-nums"
            >
              <div className="flex shrink-0 items-start justify-between gap-2 px-4 pt-3.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs text-secondary">
                    <StatusCell status={selected.status} />
                    <span className="font-mono tabular-nums">{formatTimeClock(selected.startTime)}</span>
                  </div>
                  <div className="mt-1.5 font-mono text-body font-semibold break-all select-text tabular-nums">
                    {selected.targetHost}:{selected.targetPort}
                  </div>
                </div>
                <Button
                  variant="plain"
                  square
                  aria-label="关闭详情"
                  onClick={() => setSelectedId(null)}
                  icon={<X className="size-3.5" />}
                />
              </div>

              <div className="shrink-0 px-4 pt-3 pb-1">
                <SegmentedControl
                  fill
                  aria-label="详情分段"
                  options={DETAIL_TABS}
                  value={detailTab}
                  onChange={setDetailTab}
                />
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
                {detailTab === "overview" && <OverviewTab req={selected} />}
                {detailTab === "http" && (
                  selected.http ? (
                    <HttpDetail key={selected.id} requestId={selected.id} http={selected.http} onOpenScriptLogs={onOpenScriptLogs} />
                  ) : <EmptyState title="暂无 HTTP 详情" />
                )}
                {detailTab === "rules" && <RulesTab req={selected} />}
                {detailTab === "raw" && <RawTab key={selected.id} req={selected} />}
              </div>

              <div className="shrink-0 space-y-2 border-t border-separator px-4 py-3">
                <Button
                  block
                  size="md"
                  onClick={() => onInspectInRuleTester(selected.targetHost, selected.processPath)}
                  icon={<FlaskConical className="size-3.5 text-accent" />}
                >
                  在规则测试器中检查
                </Button>
                {selected.status === "active" && !selected.simulated && (
                  <Button
                    block
                    size="md"
                    variant="destructive"
                    onClick={() => onTerminate(selected.id)}
                    icon={<Ban className="size-3.5" />}
                  >
                    断开此连接
                  </Button>
                )}
              </div>
            </aside>
          </>
        )}
      </div>
    </div>
  );
}

function HttpRequestLine({ http, selected }: { http: HttpInspectionInfo; selected: boolean }) {
  const scriptError = http.pipeline.some((step) => step.kind === "script" && step.outcome === "error");
  const scriptTimedOut = http.pipeline.some((step) => step.kind === "script" && step.outcome === "timeout");
  const scriptTone = scriptError ? "red" : scriptTimedOut ? "orange" : http.scriptFailed ? "red" : "purple";
  return (
    <div className="mt-0.5 space-y-0.5 text-caption">
      <div className="flex items-center gap-1.5">
        <span className="shrink-0 font-medium">{http.method}</span>
        {http.statusCode !== null && <Tag mono tone={httpStatusTone(http.statusCode)} onAccent={selected}>{http.statusCode}</Tag>}
        <span className={cn("min-w-0 truncate", selected ? "text-white/75" : "text-secondary")} title={http.sanitizedPath}>{http.sanitizedPath}</span>
      </div>
      {(http.mitmDecrypted || http.hasRewrite || http.hasMapLocal || http.hasScript) && (
        <div className="flex flex-wrap gap-1">
          {http.mitmDecrypted && <Tag tone="teal" onAccent={selected}>MITM</Tag>}
          {http.hasRewrite && <Tag tone="accent" onAccent={selected}>Rewrite</Tag>}
          {http.hasMapLocal && <Tag tone="purple" onAccent={selected}>Map Local</Tag>}
          {http.hasScript && <Tag tone={scriptTone} onAccent={selected} title={scriptError ? "脚本异常" : scriptTimedOut ? "脚本超时" : undefined}>Script</Tag>}
        </div>
      )}
    </div>
  );
}

/* ---- detail segments ---- */

function OverviewTab({ req }: { req: TrackedRequest }) {
  return (
    <Section title="连接信息">
      <GroupedList>
        <MetaRow label="解析 IP" value={req.targetIp ?? "未解析"} mono />
        <MetaRow label="传输协议" value={req.network} mono />
        <MetaRow label="进程" value={req.processName} />
        {req.processPath && <MetaRow label="路径" value={req.processPath} mono block />}
        <MetaRow
          label="流量"
          value={`↑ ${formatBytes(req.uploadBytes)}  ↓ ${formatBytes(req.downloadBytes)}`}
          mono
        />
        <MetaRow label="持续时间" value={formatDuration(req.durationMs)} mono />
      </GroupedList>
    </Section>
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
                <Tag mono tone={isReject(step) ? "red" : "gray"}>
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

/** Every TrackedRequest field as a `key: value` line. */
function toRawText(req: TrackedRequest): string {
  const fields = req.http ? { ...req, http: {
    ...req.http,
    pipeline: req.http.pipeline.map((step) => ({ ...step, name: sanitizeInspectionText(step.name) })),
  } } : req;
  return Object.entries(fields)
    .map(([key, value]) => `${key}: ${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join("\n");
}

/** Read-only multi-line monospace viewer (the NSTextView in SGDRequestDetailViewController). */
function RawTab({ req }: { req: TrackedRequest }) {
  const [copied, setCopied] = useState(false);
  const text = useMemo(() => toRawText(req), [req]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable: the text stays selectable in the viewer
    }
  };

  return (
    <div className="flex min-h-full flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="min-w-0 truncate text-xs text-secondary">TrackedRequest</span>
        <Button
          onClick={copy}
          icon={copied ? <Check className="size-3.5 text-green" /> : <Copy className="size-3.5" />}
        >
          {copied ? "已复制" : "复制（脱敏）"}
        </Button>
      </div>
      <textarea
        readOnly
        spellCheck={false}
        aria-label="原始请求字段"
        value={text}
        className="min-h-[260px] w-full flex-1 resize-none overflow-auto rounded-md border border-outline bg-field p-2.5 font-mono text-caption leading-relaxed text-label"
      />
    </div>
  );
}

function StatusCell({
  status,
  selected,
  collapsible,
}: {
  status: RequestStatus;
  selected?: boolean;
  /** Inside the table: collapse to a dot below the 560px pane width. */
  collapsible?: boolean;
}) {
  const tone = status === "active" ? "green" : status === "rejected" ? "red" : "gray";
  const label = status === "active" ? "活跃" : status === "rejected" ? "已拦截" : "完成";
  return (
    <span className="flex items-center gap-1.5" title={label}>
      <StatusDot tone={selected ? "white" : tone} />
      <span className={cn(selected && "text-white", collapsible && "hidden @[560px]:inline")}>
        {label}
      </span>
    </span>
  );
}

/** `DOMAIN-SUFFIX,openai.com,Proxy` → `DOMAIN-SUFFIX` */
function ruleType(raw: string): string {
  return raw.split(",")[0].trim();
}

/** Quiet neutral policy tag; only REJECT carries colour. */
function NodeTag({
  node,
  chain,
  onAccent,
}: {
  node: string;
  chain: string[];
  onAccent: boolean;
}) {
  return (
    <Tag
      tone={policyTone(node)}
      onAccent={onAccent}
      title={chain.length > 1 ? chain.join(" ▸ ") : node}
    >
      {node}
    </Tag>
  );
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
