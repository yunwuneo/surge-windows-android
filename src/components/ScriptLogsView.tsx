import { useEffect, useRef, useState } from "react";
import { ChevronRight, Copy, Loader2, Pause, Play, Trash2 } from "lucide-react";
import { EMPTY_SCRIPT_LOGS, surgeBridge } from "../lib/bridge";
import { formatDuration, formatScriptPhase, formatTimeClock, sanitizeInspectionText, sanitizeInspectionUrl } from "../lib/format";
import type { ScriptEntry, ScriptLogEntry, ScriptRunOutcome, TrackedRequest } from "../types/surge";
import { Banner, Button, cn, EmptyState, SearchField, SegmentedControl, Select, StatusDot, Tag, useToast } from "./ui";

const OUTCOMES = {
  ok: { label: "成功", tone: "green" },
  timeout: { label: "超时", tone: "orange" },
  error: { label: "异常", tone: "red" },
} as const satisfies Record<ScriptRunOutcome, { label: string; tone: "green" | "orange" | "red" }>;

type ResultFilter = "all" | "ok" | "failed";
const RESULT_FILTERS: Array<{ value: ResultFilter; label: string }> = [
  { value: "all", label: "全部" },
  { value: "ok", label: "成功" },
  { value: "failed", label: "异常" },
];

function logText(entry: ScriptLogEntry) {
  return {
    script: sanitizeInspectionText(entry.scriptName),
    url: entry.sanitizedUrl ? sanitizeInspectionUrl(entry.sanitizedUrl) : null,
    summary: entry.modificationSummary && sanitizeInspectionText(entry.modificationSummary),
    console: entry.consoleLines.map(sanitizeInspectionText),
    notifications: entry.notifications.map(({ title, subtitle, body }) => ({
      title: sanitizeInspectionText(title),
      subtitle: subtitle && sanitizeInspectionText(subtitle),
      body: sanitizeInspectionText(body),
    })),
    error: entry.errorMessage && sanitizeInspectionText(entry.errorMessage),
  };
}

const LOG_COLUMNS = "grid grid-cols-[12px_57px_47px_minmax(0,1fr)_52px_minmax(0,1.3fr)_53px] items-center gap-1.5 px-3";

export function ScriptLogsView({
  scripts,
  requests,
  revision,
  scriptFilter,
  focusedLogId,
  writeDisabled = false,
  onFilterChange,
  onOpenRequest,
}: {
  scripts: ScriptEntry[];
  requests: TrackedRequest[];
  revision: number;
  scriptFilter: string | null;
  focusedLogId: string | null;
  writeDisabled?: boolean;
  onFilterChange: (script: string | null) => void;
  onOpenRequest: (id: string) => void;
}) {
  const showToast = useToast();
  const [snapshot, setSnapshot] = useState(EMPTY_SCRIPT_LOGS);
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [clearing, setClearing] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState(focusedLogId);
  const [resultFilter, setResultFilter] = useState<ResultFilter>("all");
  const [search, setSearch] = useState("");
  const latestRevision = useRef(revision);
  const focusedRow = useRef<HTMLDivElement>(null);
  const inFlight = useRef(false);
  const operation = useRef(0);
  latestRevision.current = revision;

  useEffect(() => {
    if (paused || clearing) return;
    const generation = ++operation.current;
    let loadedRevision: number | null = null;
    let retryAfter = 0;
    const refresh = async () => {
      if (
        inFlight.current ||
        Date.now() < retryAfter ||
        (loadedRevision !== null && loadedRevision >= latestRevision.current)
      ) {
        return;
      }
      inFlight.current = true;
      try {
        const next = await surgeBridge.getScriptLogs();
        if (operation.current !== generation) return;
        loadedRevision = next.revision;
        setSnapshot(next);
        setError(null);
      } catch (err) {
        if (operation.current !== generation) return;
        retryAfter = Date.now() + 2000;
        setError(sanitizeInspectionText(String(err)));
      } finally {
        inFlight.current = false;
        if (operation.current === generation) setLoading(false);
      }
    };

    void refresh();
    const timer = window.setInterval(refresh, 300);
    return () => {
      operation.current += 1;
      window.clearInterval(timer);
    };
  }, [paused, clearing]);

  const clearLogs = async () => {
    if (clearing || writeDisabled) return;
    operation.current += 1;
    setClearing(true);
    try {
      await surgeBridge.clearScriptLogs();
      setSnapshot(EMPTY_SCRIPT_LOGS);
      setExpandedId(null);
      setPaused(false);
      setConfirmClear(false);
      setError(null);
      showToast({ tone: "success", message: "已清空脚本运行日志" });
    } catch (err) {
      setError(sanitizeInspectionText(String(err)));
    } finally {
      setClearing(false);
    }
  };

  const scriptNames = Array.from(
    new Set([
      ...scripts.map((script) => script.name),
      ...snapshot.entries.map((entry) => entry.scriptName),
      ...(scriptFilter === null ? [] : [scriptFilter]),
    ])
  ).sort();
  const filteredScriptName = scriptFilter === null ? null : sanitizeInspectionText(scriptFilter);
  const query = search.trim().toLowerCase();
  const filtered = snapshot.entries.flatMap((entry) => {
    const text = logText(entry);
    if (filteredScriptName !== null && text.script !== filteredScriptName && entry.id !== focusedLogId) return [];
    if (resultFilter !== "all" && (entry.outcome === "ok") !== (resultFilter === "ok")) return [];
    return !query || JSON.stringify(text).toLowerCase().includes(query) ? [{ entry, text }] : [];
  });
  const pending = Math.max(0, revision - snapshot.revision);
  const requestIds = new Set(requests.map(({ id }) => id));
  const hasFocusedLog = focusedLogId !== null && filtered.some(({ entry }) => entry.id === focusedLogId);

  useEffect(() => {
    if (hasFocusedLog) {
      setExpandedId(focusedLogId);
      focusedRow.current?.scrollIntoView({ block: "nearest" });
    }
  }, [focusedLogId, hasFocusedLog]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          size="sm"
          className="w-36 min-w-0 max-md:w-full"
          aria-label="按脚本筛选"
          value={scriptFilter ?? ""}
          onChange={(event) => onFilterChange(event.target.value || null)}
        >
          <option value="">全部脚本</option>
          {scriptNames.map((name) => (
            <option key={name} value={name}>
              {sanitizeInspectionText(name)}
            </option>
          ))}
        </Select>
        <SegmentedControl aria-label="日志结果" options={RESULT_FILTERS} value={resultFilter} onChange={setResultFilter} />
        <SearchField className="min-w-28 flex-1" value={search} onChange={setSearch} placeholder="搜索日志" />
        <Button onClick={() => setPaused(!paused)} disabled={loading || clearing} icon={paused ? <Play className="size-3" /> : <Pause className="size-3" />}>
          {paused ? "继续" : "暂停"}
        </Button>
        <Button
          onClick={() => setConfirmClear(true)}
          disabled={clearing || writeDisabled || (snapshot.entries.length === 0 && !pending)}
          icon={clearing ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <Trash2 className="size-3.5" />}
        >
          清空日志
        </Button>
      </div>

      {confirmClear && (
        <Banner tone="orange">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>
              <strong>仅清空内存中的脚本运行日志，不影响 <code>$persistentStore</code> 持久化键值。</strong>
            </span>
            <div className="flex gap-2">
              <Button disabled={clearing} onClick={() => setConfirmClear(false)}>
                取消
              </Button>
              <Button variant="destructive" disabled={clearing || writeDisabled} onClick={() => void clearLogs()}>
                确认清空日志
              </Button>
            </div>
          </div>
        </Banner>
      )}

      {paused && (
        <Banner tone="orange">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span role="status" className="tabular-nums">
              已暂停刷新 · {pending} 条待加载
            </span>
            <Button variant="plain" onClick={() => setPaused(false)}>
              恢复刷新
            </Button>
          </div>
        </Banner>
      )}
      {error && <Banner onDismiss={() => setError(null)}>{error}</Banner>}
      {loading ? (
        <div role="status" className="flex items-center gap-2 px-1 py-2 text-xs text-secondary">
          <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" />
          正在读取脚本日志
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState title="暂无匹配的脚本日志" hint="HTTP 请求或响应触发脚本后，运行记录会显示在此处。" />
      ) : (
        <>
          {/* Desktop table */}
          <div className="hidden max-h-[65vh] overflow-auto rounded-xl border border-outline bg-surface shadow-card md:block">
            <div className={cn(LOG_COLUMNS, "thead sticky top-0 z-10 min-w-[500px] border-b border-separator py-1.5 text-caption font-medium text-secondary")}>
              <span aria-hidden="true" />
              <span>时间</span>
              <span>结果</span>
              <span>脚本</span>
              <span>阶段</span>
              <span>摘要</span>
              <span className="text-end">耗时</span>
            </div>
            <div className="min-w-[500px] divide-y divide-separator">
              {filtered.map(({ entry, text }) => {
                const open = expandedId === entry.id;
                const outcome = OUTCOMES[entry.outcome];
                const summary = text.error || text.summary || text.console[0] || (entry.modified ? "已修改 HTTP 消息" : "—");
                return (
                  <div key={entry.id} ref={entry.id === focusedLogId ? focusedRow : undefined}>
                    <button
                      type="button"
                      aria-expanded={open}
                      className={cn(LOG_COLUMNS, "w-full py-2 text-left text-xs tabular-nums hover:bg-hover")}
                      onClick={() => setExpandedId(open ? null : entry.id)}
                    >
                      <ChevronRight className={cn("size-3 text-secondary transition-transform duration-120", open && "rotate-90")} />
                      <time dateTime={entry.timestamp} className="text-secondary">{formatTimeClock(entry.timestamp)}</time>
                      <span className="flex items-center gap-1"><StatusDot tone={outcome.tone} />{outcome.label}</span>
                      <span className="truncate text-label" title={text.script}>{text.script}</span>
                      <span className="justify-self-start"><Tag mono title={formatScriptPhase(entry.hook)}>{formatScriptPhase(entry.hook)}</Tag></span>
                      <span className="truncate text-secondary" title={summary}>{summary}</span>
                      <span className="text-end text-secondary">{formatDuration(entry.durationMs)}</span>
                    </button>
                    {open && (
                      <LogDetails
                        entry={entry}
                        text={text}
                        onLocate={entry.requestId && requestIds.has(entry.requestId) ? () => onOpenRequest(entry.requestId!) : undefined}
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Mobile expandable log cards */}
          <div className="space-y-2 md:hidden">
            {filtered.map(({ entry, text }) => {
              const open = expandedId === entry.id;
              const outcome = OUTCOMES[entry.outcome];
              const summary = text.error || text.summary || text.console[0] || (entry.modified ? "已修改 HTTP 消息" : "—");
              return (
                <div key={entry.id} className="overflow-hidden rounded-xl border border-outline bg-surface shadow-card">
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => setExpandedId(open ? null : entry.id)}
                    className="flex min-h-[56px] w-full flex-col gap-1 px-3 py-2.5 text-left text-xs tabular-nums active:bg-pressed"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <StatusDot tone={outcome.tone} />
                        <span className="truncate font-medium text-label">{text.script}</span>
                        <Tag mono>{formatScriptPhase(entry.hook)}</Tag>
                      </div>
                      <span className="shrink-0 font-mono text-caption text-secondary">
                        {formatTimeClock(entry.timestamp)} · {formatDuration(entry.durationMs)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="min-w-0 flex-1 truncate text-caption text-secondary">{summary}</span>
                      <ChevronRight className={cn("size-3.5 shrink-0 text-secondary transition-transform", open && "rotate-90")} />
                    </div>
                  </button>
                  {open && (
                    <LogDetails
                      entry={entry}
                      text={text}
                      onLocate={entry.requestId && requestIds.has(entry.requestId) ? () => onOpenRequest(entry.requestId!) : undefined}
                    />
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

function LogDetails({
  entry,
  text,
  onLocate,
}: {
  entry: ScriptLogEntry;
  text: ReturnType<typeof logText>;
  onLocate?: () => void;
}) {
  const showToast = useToast();
  const [copied, setCopied] = useState(false);
  const copyReset = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(copyReset.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(
        JSON.stringify(
          {
            timestamp: entry.timestamp,
            ...text,
            hook: entry.hook,
            outcome: entry.outcome,
            durationMs: entry.durationMs,
          },
          null,
          2
        )
      );
      setCopied(true);
      window.clearTimeout(copyReset.current);
      copyReset.current = window.setTimeout(() => setCopied(false), 1800);
      showToast({ tone: "success", message: "已复制脱敏日志" });
    } catch {
      showToast({ tone: "error", message: "无法复制脚本日志" });
    }
  };

  return (
    <div className="space-y-2 border-t border-separator/60 bg-surface-subtle px-4 py-2.5 text-xs break-words select-text tabular-nums">
      {text.url && <p className="font-mono break-all">{text.url}</p>}
      {text.summary && <p>{text.summary}</p>}
      {text.console.length > 0 && (
        <div>
          <div className="text-secondary">console.log</div>
          <pre className="mt-1 overflow-x-auto rounded-md border border-outline bg-field p-2 font-mono whitespace-pre-wrap break-all">
            {text.console.join("\n")}
          </pre>
        </div>
      )}
      {text.notifications.length > 0 && (
        <div>
          <div className="text-secondary">$notification</div>
          <ul className="mt-1 space-y-1">
            {text.notifications.map(({ title, subtitle, body }, index) => (
              <li key={index}>{[title, subtitle, body].filter(Boolean).join(" · ")}</li>
            ))}
          </ul>
        </div>
      )}
      {text.error && <p className="text-red-fg">{text.error}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={copy} icon={<Copy className="size-3.5" />}>
          {copied ? "已复制" : "复制脱敏日志"}
        </Button>
        {onLocate && (
          <Button variant="plain" onClick={onLocate}>
            定位请求
          </Button>
        )}
      </div>
    </div>
  );
}
