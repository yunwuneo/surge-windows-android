import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Copy, Eye, EyeOff, Loader2 } from "lucide-react";
import { surgeBridge } from "../lib/bridge";
import { formatDuration, formatScriptPhase, isSensitiveHttpHeader, sanitizeInspectionText, sanitizeInspectionUrl } from "../lib/format";
import type { HttpHeaderPhase, HttpHeaderSummary, HttpInspectionInfo, HttpPipelineStepKind } from "../types/surge";
import { Button, GroupedList, Row, Section, StatusDot, Tag } from "./ui";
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

export function HttpDetail({ requestId, http, onOpenScriptLogs }: {
  requestId: string;
  http: HttpInspectionInfo;
  onOpenScriptLogs: (script: string, logId: string | null) => void;
}) {
  const [revealedMap, setRevealedMap] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(new Set<string>());
  const [notice, setNotice] = useState<string | null>(null);
  const scope = useRef(0);
  const pending = useRef(new Set<string>());
  const timers = useRef(new Map<string, number>());

  useEffect(() => {
    if (!notice) return;
    const timeout = window.setTimeout(() => setNotice(null), 3_000);
    return () => window.clearTimeout(timeout);
  }, [notice]);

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
    setNotice(null);
    const generation = scope.current;
    try {
      const revealed = await surgeBridge.revealRequestHeader(requestId, phase, header.index);
      if (scope.current !== generation) return;
      if (!revealed || revealed.name.toLowerCase() !== header.name.toLowerCase()) {
        setNotice("该头部的原始值已不可用。");
        return;
      }
      setRevealedMap((current) => ({ ...current, [key]: revealed.value }));
      timers.current.set(key, window.setTimeout(() => mask(key), REVEAL_TIME_MS));
    } catch {
      if (scope.current === generation) setNotice("无法读取该头部的原始值。");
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
      setNotice("已复制脱敏头部");
    } catch {
      setNotice("无法复制头部");
    }
  };

  return (
    <div className="min-w-0 space-y-4 tabular-nums">
      <Section title="HTTP 摘要">
        <GroupedList>
          <div className="flex flex-wrap items-center gap-1.5 px-3.5 py-2">
            <Tag mono>{http.method}</Tag>
            {http.statusCode !== null && (
              <Tag mono tone={httpStatusTone(http.statusCode)} title={http.statusText ?? undefined}>{http.statusCode}</Tag>
            )}
            <Tag mono>{http.protocolVersion}</Tag>
            {http.mitmDecrypted && <Tag tone="teal">MITM 已解密</Tag>}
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
                    <p className="break-all">{[sanitizeInspectionText(step.name), step.summary].filter(Boolean).join(" · ")}</p>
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
      {([["request", "请求头", http.requestHeaders], ["response", "响应头", http.responseHeaders]] as const).map(
        ([phase, title, headers]) => (
          <Section key={phase} title={title} action={
            <Button variant="plain" disabled={!headers.length} icon={<Copy className="size-3" />} onClick={() => copyHeaders(headers)}>复制（脱敏）</Button>
          }>
            {headers.length === 0 ? <p className="px-1 text-xs text-secondary">暂无头部</p> : (
              <GroupedList>
                {headers.map((header) => {
                  const key = `${phase}:${header.index}`;
                  const revealed = Object.hasOwn(revealedMap, key);
                  const action = revealed ? "隐藏" : "查看";
                  return (
                    <div key={key} className="flex min-w-0 items-start gap-1.5 px-3.5 py-1.5 text-xs">
                      <div className="min-w-0 flex-1">
                        <p className="font-mono break-all text-secondary">{header.name}</p>
                        <p className="font-mono break-all whitespace-pre-wrap select-text">{revealed ? revealedMap[key] : header.value}</p>
                      </div>
                      {header.sensitive && (
                        <Button variant="plain" square aria-label={`${action} ${header.name}`} aria-pressed={revealed}
                          title={revealed ? "隐藏原始值" : "查看原始值（15 秒）"} disabled={loading.has(key)}
                          icon={loading.has(key) ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> :
                            revealed ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                          onClick={() => toggleHeader(phase, header)} />
                      )}
                    </div>
                  );
                })}
              </GroupedList>
            )}
          </Section>
        )
      )}
      {notice && <p role="status" className="sticky bottom-0 rounded-md border border-outline bg-panel-solid px-2 py-1 text-caption text-secondary">{notice}</p>}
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
