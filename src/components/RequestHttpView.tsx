import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Copy, Download, Eye, EyeOff, Loader2 } from "lucide-react";
import { surgeBridge } from "../lib/bridge";
import { buildHarArchive, buildSanitizedCurl, formatHexDump } from "../lib/captureExport";
import { downloadText } from "../lib/download";
import { formatDuration, formatScriptPhase, isSensitiveHttpHeader, sanitizeInspectionText, sanitizeInspectionUrl } from "../lib/format";
import type { CapturedBodyPayload, HttpHeaderPhase, HttpHeaderSummary, HttpInspectionInfo, HttpPipelineStepKind, TrackedRequest } from "../types/surge";
import { Button, GroupedList, Row, SearchField, Section, SegmentedControl, StatusDot, Tag, cn, useToast } from "./ui";
import type { Tone } from "./ui/Tag";

const MASKED_VALUE = "••••••••";
const REVEAL_TIME_MS = 15_000;
const STEP_LABELS: Record<HttpPipelineStepKind, string> = {
  "url-rewrite": "URL Rewrite",
  "header-rewrite": "Header Rewrite",
  "map-local": "Map Local",
  script: "Script",
};

function sanitizeHeader(header: HttpHeaderSummary): HttpHeaderSummary {
  const sensitive = header.sensitive || isSensitiveHttpHeader(header.name);
  if (sensitive) {
    const alreadyMasked = /^(?:(?:Bearer|Basic|Digest|Negotiate) )?••••••••$/.test(header.value);
    return { ...header, sensitive, value: alreadyMasked ? header.value : MASKED_VALUE };
  }
  const value = /^(?:location|referer|content-location)$/i.test(header.name) && header.value.startsWith("/")
    ? sanitizeInspectionUrl(header.value) : sanitizeInspectionText(header.value);
  return { ...header, value };
}

export function sanitizeHttpInspection(http: HttpInspectionInfo): HttpInspectionInfo {
  return {
    ...http,
    sanitizedUrl: http.sanitizedUrl ? sanitizeInspectionUrl(http.sanitizedUrl) : "",
    sanitizedPath: http.sanitizedPath ? sanitizeInspectionUrl(http.sanitizedPath) : "",
    rewrittenUrl: http.rewrittenUrl && sanitizeInspectionUrl(http.rewrittenUrl),
    contentType: http.contentType && sanitizeInspectionText(http.contentType),
    requestContentType: http.requestContentType && sanitizeInspectionText(http.requestContentType),
    requestContentEncoding: http.requestContentEncoding && sanitizeInspectionText(http.requestContentEncoding),
    responseContentEncoding: http.responseContentEncoding && sanitizeInspectionText(http.responseContentEncoding),
    statusText: http.statusText && sanitizeInspectionText(http.statusText),
    requestHeaders: http.requestHeaders.map(sanitizeHeader),
    responseHeaders: http.responseHeaders.map(sanitizeHeader),
    pipeline: http.pipeline.map((step) => ({
      ...step,
      summary: sanitizeInspectionText(step.summary),
      source: sanitizeInspectionText(step.source),
    })),
  };
}

export function httpStatusTone(code: number): Tone {
  if (code >= 500) return "red";
  if (code >= 400) return "orange";
  if (code >= 300) return "accent";
  if (code >= 200) return "green";
  return "gray";
}

export function httpMethodTone(method: string): Tone {
  switch (method.toUpperCase()) {
    case "GET": return "sky";
    case "POST": return "green";
    case "PUT":
    case "PATCH": return "orange";
    case "DELETE": return "red";
    default: return "gray";
  }
}

type CaptureControls = {
  captureEnabled: boolean;
  captureBusy: boolean;
  onToggleCapture: () => void;
};

export function HttpDetail({ request, http, onOpenScriptLogs, captureEnabled, captureBusy, onToggleCapture }: {
  request: TrackedRequest;
  http: HttpInspectionInfo;
  onOpenScriptLogs: (script: string, logId: string | null) => void;
} & CaptureControls) {
  const showToast = useToast();
  const [bodies, setBodies] = useState<Partial<Record<HttpHeaderPhase, CapturedBodyPayload | null>>>({});
  const [bodyLoading, setBodyLoading] = useState(new Set<HttpHeaderPhase>());
  const [includeBodies, setIncludeBodies] = useState(false);
  const [panel, setPanel] = useState<"summary" | "headers" | "bodies">("summary");
  const bodyPending = useRef(new Set<HttpHeaderPhase>());
  const [revealedMap, setRevealedMap] = useState<Record<string, { value: string; expiresAt: number }>>({});
  const [headerSearch, setHeaderSearch] = useState("");
  const [now, setNow] = useState(Date.now);
  const hasRevealed = Object.keys(revealedMap).length > 0;
  const [loading, setLoading] = useState(new Set<string>());
  const scope = useRef(0);
  const headerScope = useRef(0);
  const pending = useRef(new Set<string>());
  const timers = useRef(new Map<string, number>());

  useEffect(() => {
    if (!hasRevealed) return;
    const clock = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(clock);
  }, [hasRevealed]);

  // The parent keys this detail by request ID and unmounts it when the HTTP tab closes.
  useLayoutEffect(() => {
    const activeTimers = timers.current;
    const activeRequests = pending.current;
    return () => {
      scope.current += 1;
      activeTimers.forEach((timer) => window.clearTimeout(timer));
      activeTimers.clear();
      activeRequests.clear();
    };
  }, []);

  const mask = (key: string) => {
    window.clearTimeout(timers.current.get(key));
    timers.current.delete(key);
    setRevealedMap((current) => {
      const next = { ...current };
      delete next[key];
      return next;
    });
  };

  const toggleHeader = async (phase: HttpHeaderPhase, header: HttpHeaderSummary) => {
    const key = `${phase}:${header.index}`;
    if (Object.hasOwn(revealedMap, key)) {
      mask(key);
      return;
    }
    if (!header.sensitive || pending.current.has(key)) return;
    pending.current.add(key);
    setLoading(new Set(pending.current));
    const generation = scope.current;
    const headerGeneration = headerScope.current;
    try {
      const revealed = await surgeBridge.revealRequestHeader(request.id, phase, header.index);
      if (scope.current !== generation || headerScope.current !== headerGeneration) return;
      if (!revealed || revealed.name.toLowerCase() !== header.name.toLowerCase()) {
        showToast({ tone: "warning", message: "该头部的原始值已不可用" });
        return;
      }
      const revealedAt = Date.now();
      setNow(revealedAt);
      setRevealedMap((current) => ({ ...current, [key]: { value: revealed.value, expiresAt: revealedAt + REVEAL_TIME_MS } }));
      timers.current.set(key, window.setTimeout(() => mask(key), REVEAL_TIME_MS));
    } catch {
      if (scope.current === generation && headerScope.current === headerGeneration) {
        showToast({ tone: "error", message: "无法读取该头部的原始值" });
      }
    } finally {
      if (scope.current === generation) {
        pending.current.delete(key);
        setLoading(new Set(pending.current));
      }
    }
  };

  const copyHeaders = async (headers: HttpHeaderSummary[]) => {
    try {
      await navigator.clipboard.writeText(headers.map(({ name, value }) => `${name}: ${value}`).join("\n"));
      showToast({ tone: "success", message: "已复制脱敏头部" });
    } catch {
      showToast({ tone: "error", message: "无法复制头部" });
    }
  };

  const loadBody = async (phase: HttpHeaderPhase) => {
    if (bodyPending.current.has(phase) || bodies[phase] != null) return;
    const generation = scope.current;
    bodyPending.current.add(phase);
    setBodyLoading(new Set(bodyPending.current));
    try {
      const body = await surgeBridge.getRequestBody(request.id, phase);
      if (scope.current !== generation) return;
      setBodies((current) => ({ ...current, [phase]: body?.requestId === request.id && body.phase === phase ? body : null }));
    } catch (error) {
      if (scope.current === generation) showToast({ tone: "error", message: "无法读取 Body · " + sanitizeInspectionText(String(error)) });
    } finally {
      bodyPending.current.delete(phase);
      if (scope.current === generation) setBodyLoading(new Set(bodyPending.current));
    }
  };

  const copyCurl = async () => {
    try {
      await navigator.clipboard.writeText(buildSanitizedCurl(request, includeBodies ? bodies.request : undefined));
      showToast({ tone: "success", message: "已复制 cURL，敏感头已脱敏" });
    } catch {
      showToast({ tone: "error", message: "无法复制 cURL" });
    }
  };

  const exportHar = () => {
    try {
      const payloads = includeBodies ? new Map([[request.id, { req: bodies.request, res: bodies.response }]]) : undefined;
      downloadText("surge-request-" + Date.now() + ".har", buildHarArchive([request], payloads), "application/json");
      showToast({ tone: "success", message: "已导出 HAR，敏感头已脱敏" });
    } catch {
      showToast({ tone: "error", message: "无法导出 HAR" });
    }
  };

  const changePanel = (next: typeof panel) => {
    if (next !== "headers") {
      headerScope.current++;
      timers.current.forEach((timer) => window.clearTimeout(timer));
      timers.current.clear();
      setRevealedMap({});
    }
    setPanel(next);
  };

  return (
    <div className="min-w-0 space-y-4 tabular-nums">
      <div className="flex flex-wrap items-center gap-1.5">
        <Button icon={<Copy className="size-3" />} title="复制适用于 Bash / Git Bash 的脱敏命令" onClick={() => void copyCurl()}>复制 cURL</Button>
        <Button icon={<Download className="size-3" />} onClick={exportHar}>导出 HAR</Button>
        <Tag mono>{http.protocolVersion}</Tag>
        {http.timingTtfbMs != null && <Tag mono>TTFB {formatDuration(http.timingTtfbMs)}</Tag>}
        {http.mitmDecrypted && <Tag tone="teal">MITM 已解密</Tag>}
      </div>
      {(bodies.request || bodies.response) && (
        <label className="flex items-start gap-1.5 text-caption text-secondary">
          <input type="checkbox" className="accent-accent" checked={includeBodies} onChange={(event) => setIncludeBodies(event.target.checked)} />
          导出包含已加载的 Body（正文可能含敏感数据）
        </label>
      )}
      <SegmentedControl fill size="sm" aria-label="HTTP 详情分组" value={panel} onChange={changePanel}
        options={[{ value: "summary", label: "摘要与管道" }, { value: "headers", label: "请求/响应头" }, { value: "bodies", label: "请求/响应体" }]} />
      {panel === "summary" && <>
        <Section title="HTTP 摘要">
          <GroupedList>
            <div className="flex flex-wrap items-center gap-1.5 px-3.5 py-2">
              <Tag mono tone={httpMethodTone(http.method)}>{http.method}</Tag>
              {http.statusCode !== null && (
                <Tag mono tone={httpStatusTone(http.statusCode)} title={http.statusText ?? undefined}>{http.statusCode}</Tag>
              )}
              {!http.mitmDecrypted && <Tag tone="gray">明文 HTTP</Tag>}
            </div>
            {http.sanitizedUrl && <HttpAddress label="URL" value={http.sanitizedUrl} />}
            {http.rewrittenUrl && <HttpAddress label="改写后 URL" value={http.rewrittenUrl} />}
            {http.contentType && <Row label="内容类型" sub={http.contentType} />}
          </GroupedList>
        </Section>
        <Section title="重写与脚本命中链">
          {http.pipeline.length === 0 ? <p className="px-1 text-xs text-secondary">无命中步骤</p> : (
            <GroupedList>
              <ol className="divide-y divide-separator">
                {http.pipeline.map((step, i) => {
                  const tone = step.outcome === "error" ? "red" : step.outcome === "timeout" ? "orange"
                    : step.outcome === "applied" ? "green" : "gray";
                  const outcome = { applied: "已应用", "matched-noop": "命中", timeout: "超时", error: "异常" }[step.outcome];
                  return (
                    <li key={i} className="space-y-1 px-3.5 py-2 text-xs">
                      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
                        <StatusDot tone={tone} />
                        <span className="font-medium">{STEP_LABELS[step.kind]}</span>
                        <Tag mono>{formatScriptPhase(step.phase)}</Tag>
                        <span className="text-secondary">{outcome}</span>
                      </div>
                      <p className="wrap-anywhere">{[sanitizeInspectionText(step.name), step.summary].filter(Boolean).join(" · ")}</p>
                      <div className="flex flex-wrap items-center gap-1.5 text-caption text-secondary">
                        {step.lineNumber > 0 && <span title={step.source}>L{step.lineNumber}</span>}
                        <span>{formatDuration(step.durationMs)}</span>
                        {step.kind === "script" && <Button variant="plain" onClick={() => onOpenScriptLogs(step.name, step.scriptLogId)}>日志</Button>}
                      </div>
                    </li>
                  );
                })}
              </ol>
            </GroupedList>
          )}
        </Section>
      </>}
      {panel === "headers" && <>
        <SearchField value={headerSearch} onChange={setHeaderSearch} placeholder="搜索请求头与响应头" />
        {([["request", "请求头", http.requestHeaders], ["response", "响应头", http.responseHeaders]] as const).map(
          ([phase, title, headers]) => {
            const query = headerSearch.trim().toLowerCase();
            const visible = headers.filter(({ name, value }) => name.toLowerCase().includes(query) || value.toLowerCase().includes(query));
            return (
              <Section key={phase} title={`${title} · ${headers.length}`} action={
                <Button variant="plain" disabled={!visible.length} icon={<Copy className="size-3" />} onClick={() => copyHeaders(visible)}>复制（脱敏）</Button>
              }>
                {visible.length === 0 ? <p className="px-1 text-xs text-secondary">{headers.length ? "没有匹配的头部" : "暂无头部"}</p> : (
                  <GroupedList>
                    {visible.map((header) => {
                      const key = `${phase}:${header.index}`;
                      const revealed = revealedMap[key];
                      const headerRewrite = header.modifiedBy === "header-rewrite";
                      const script = header.modifiedBy === "script";
                      const action = revealed ? "隐藏" : "查看";
                      return (
                        <div key={key} className={cn("relative flex min-w-0 flex-wrap items-start gap-1.5 px-3.5 py-1.5 text-xs",
                          (headerRewrite || script) && "before:absolute before:inset-y-1 before:left-0 before:w-0.5",
                          headerRewrite && "before:bg-accent", script && "before:bg-purple")}>
                          <div className="min-w-20 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono break-all text-secondary">{header.name}</span>
                              {(headerRewrite || script) && <Tag tone={script ? "purple" : "accent"}>{script ? "Script" : "Header Rewrite"}</Tag>}
                            </div>
                            <p className="font-mono break-all whitespace-pre-wrap select-text">{revealed?.value ?? header.value}</p>
                          </div>
                          {header.sensitive && (
                            <Button variant="plain" square={!revealed} pill={Boolean(revealed)} aria-label={action + " " + header.name} aria-pressed={Boolean(revealed)}
                              className={cn(revealed && "bg-orange/10 text-orange-fg! tabular-nums")}
                              title={revealed ? "隐藏原始值" : "查看原始值（15 秒）"} disabled={loading.has(key)}
                              icon={loading.has(key) ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> :
                                revealed ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                              onClick={() => toggleHeader(phase, header)}>
                              {revealed && `${Math.max(0, Math.ceil((revealed.expiresAt - now) / 1000))}s 后隐藏`}
                            </Button>
                          )}
                        </div>
                      );
                    })}
                  </GroupedList>
                )}
              </Section>
            );
          }
        )}
      </>}
      {panel === "bodies" && <>
        <BodySection title="请求体" body={bodies.request} expected={http.hasCapturedRequestBody}
          size={http.requestBodySize} contentType={http.requestContentType} contentEncoding={http.requestContentEncoding}
          loading={bodyLoading.has("request")} onLoad={() => void loadBody("request")}
          {...{ captureEnabled, captureBusy, onToggleCapture }} />
        <BodySection title="响应体" body={bodies.response} expected={http.hasCapturedResponseBody}
          size={http.responseBodySize} contentType={http.contentType} contentEncoding={http.responseContentEncoding}
          loading={bodyLoading.has("response")} onLoad={() => void loadBody("response")}
          {...{ captureEnabled, captureBusy, onToggleCapture }} />
      </>}
    </div>
  );
}

function BodySection({ title, body, expected, size, contentType, contentEncoding, loading, onLoad,
  captureEnabled, captureBusy, onToggleCapture }: CaptureControls & {
  title: string;
  body?: CapturedBodyPayload | null;
  expected?: boolean;
  size?: number | null;
  contentType?: string | null;
  contentEncoding?: string | null;
  loading: boolean;
  onLoad: () => void;
}) {
  const canLoad = expected === true || (expected == null && captureEnabled && size !== 0);
  const notice = body === null ? "缓存中暂无正文，可能已被新请求淘汰。"
    : !captureEnabled && !canLoad ? "这条请求没有捕获正文。开启后将捕获新请求。"
      : size === 0 ? "正文为空。" : canLoad ? "按需读取该请求的正文缓存。" : "这条请求没有捕获正文。";
  return (
    <Section title={title} action={!body && canLoad && <Button disabled={loading} onClick={onLoad}>{loading ? "读取中…" : body === null ? "重新读取" : "读取 Body"}</Button>}>
      <GroupedList>
        {body ? <BodyViewer body={body} label={title} /> : (
          <div className="space-y-2 px-3.5 py-2 text-xs text-secondary">
            {(size != null || contentType || contentEncoding) && (
              <p className="wrap-anywhere">{[contentType, contentEncoding, size != null ? size.toLocaleString("zh-CN") + " B" : null]
                .filter(Boolean).map((part) => sanitizeInspectionText(String(part))).join(" · ")}</p>
            )}
            <p role="status">{notice}</p>
            {!captureEnabled && <Button disabled={captureBusy} onClick={onToggleCapture}>开启捕获 Body</Button>}
          </div>
        )}
      </GroupedList>
    </Section>
  );
}

type BodyMode = "pretty" | "text" | "hex";

function BodyViewer({ body, label }: { body: CapturedBodyPayload; label: string }) {
  const showToast = useToast();
  const [mode, setMode] = useState<BodyMode | null>(null);
  const text = useMemo(() => {
    if (body.textPreview != null) return body.textPreview;
    try {
      return new TextDecoder().decode(Uint8Array.from(atob(body.bytesBase64), (char) => char.charCodeAt(0)));
    } catch {
      return "";
    }
  }, [body]);
  const pretty = useMemo(() => {
    if (body.isBinary || body.truncated) return null;
    try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return null; }
  }, [body.isBinary, body.truncated, text]);
  const activeMode = mode ?? (body.isBinary ? "hex" : pretty === null ? "text" : "pretty");
  const view = useMemo(() => {
    if (activeMode !== "hex") return activeMode === "pretty" ? pretty ?? text : text;
    try { return formatHexDump(body.bytesBase64, body.capturedBytes); } catch { return "无法解码缓存中的字节"; }
  }, [activeMode, pretty, text, body]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(view);
      showToast({ tone: "success", message: "已复制" + label });
    } catch {
      showToast({ tone: "error", message: "无法复制" + label });
    }
  };
  return (
    <div className="min-w-0 space-y-2 px-3 py-2">
      <div className="flex flex-wrap items-center gap-1.5 text-caption text-secondary">
        {body.contentType && <span className="wrap-anywhere">{sanitizeInspectionText(body.contentType)}</span>}
        {body.contentEncoding && <Tag mono>{sanitizeInspectionText(body.contentEncoding)}</Tag>}
        <span>总计 {body.totalBytes.toLocaleString("zh-CN")} B · 已捕获 {body.capturedBytes.toLocaleString("zh-CN")} B</span>
        {body.truncated && <Tag tone="orange">截断至 64 KiB</Tag>}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedControl<BodyMode> aria-label={label + "显示方式"} value={activeMode} onChange={setMode}
          options={[...(pretty === null ? [] : [{ value: "pretty" as const, label: "Pretty JSON" }]),
            { value: "text", label: "文本" }, { value: "hex", label: "Hex Dump" }]} />
        <Button variant="plain" disabled={!view} onClick={() => void copy()} icon={<Copy className="size-3" />}>复制</Button>
      </div>
      <pre aria-label={label} tabIndex={0} className={cn("max-h-72 max-w-full overflow-auto rounded-md border border-outline bg-field p-2 font-mono text-caption select-text",
        activeMode !== "hex" && "whitespace-pre-wrap wrap-anywhere")}>{view || "正文为空"}</pre>
    </div>
  );
}

function HttpAddress({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 space-y-0.5 px-3.5 py-1.5 text-xs">
      <div className="text-secondary">{label}</div>
      <div className="font-mono break-all select-text">{value}</div>
    </div>
  );
}
