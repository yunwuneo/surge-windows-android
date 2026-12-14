import { Copy, Plus, Shield } from "lucide-react";
import { useCapabilities } from "../lib/capabilities";
import { formatEndpoint } from "../lib/captureExport";
import { formatDuration, formatTimeClock, sanitizeInspectionText } from "../lib/format";
import type { MitmConfig, RuntimeStatus, TrackedRequest } from "../types/surge";
import { Banner, Button, GroupedList, Section, Tag, useToast } from "./ui";

const STATES = { active: "活跃传输中", completed: "已完成", rejected: "已被策略拦截" } as const;
const number = new Intl.NumberFormat("zh-CN");

function normalizeHostname(host: string): string {
  return host.trim().replace(/\.+$/, "").replace(/^\[(.+)\]$/, "$1").toLowerCase();
}

function inboundLabel(type?: string | null): string {
  if (!type) return "—";
  return ({ mixed: "Mixed", socks: "SOCKS5", socks5: "SOCKS5", http: "HTTP", tun: "TUN" } as Record<string, string>)[type.toLowerCase()] ?? type;
}

function matchesMitmHost(pattern: string, host: string, port: number, tcp: boolean): boolean {
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(pattern);
  const hostPort = bracketed ?? /^([^:]+)(?::(\d+))?$/.exec(pattern);
  const name = normalizeHostname(hostPort?.[1] ?? pattern);
  const explicitPort = hostPort?.[2];
  if (explicitPort != null ? Number(explicitPort) !== 0 && Number(explicitPort) !== port : !tcp && port !== 443 && port !== 80) return false;
  if (name.startsWith("*.") && !/[*?]/.test(name.slice(2))) {
    return host.endsWith(name.slice(1)) && host.length > name.length - 1;
  }
  if (!/[*?]/.test(name)) {
    if (name === host) return true;
    // URL normalizes equivalent IPv6 representations.
    try { return name.includes(":") && host.includes(":") && new URL("http://[" + name + "]").host === new URL("http://[" + host + "]").host; }
    catch { return false; }
  }
  const regexp = Array.from(name, (char) => char === "*" ? ".*" : char === "?" ? "." : char.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")).join("");
  return new RegExp("^" + regexp + "$", "u").test(host);
}

function inspectionState(req: TrackedRequest, status: RuntimeStatus, config?: MitmConfig, systemTrustCapable = true): {
  message: string;
  action?: "enable" | "trust" | "add" | "settings";
} {
  if (req.http) {
    return { message: req.http.mitmDecrypted ? "已解密 · " + req.http.protocolVersion : "明文 HTTP · " + req.http.protocolVersion };
  }
  if (req.network && req.network.toUpperCase() !== "TCP") return { message: req.network.toUpperCase() + " / 非 HTTP 协议连接" };
  if (req.status === "rejected") return { message: "连接被策略拦截，未进入 HTTP 解密" };
  const host = normalizeHostname(req.targetHost || req.targetIp || "");
  if (!host) return { message: "尚未观察到目标主机名或 HTTP 数据" };
  if (host === "localhost" || host.endsWith(".localhost") || /^127\.|^::1$|^::ffff:(?:127\.|7f)/.test(host)) {
    return { message: "回环地址已由内核排除" };
  }
  if (req.targetPort === 80) return { message: "尚未观察到明文 HTTP 数据" };
  if (req.targetPort !== 443 && !config?.tcpConnection &&
    !config?.hostnames.some((item) => matchesMitmHost(item.replace(/^-/, "").trim(), host, req.targetPort, false))) {
    return { message: "非标准 HTTPS 端口，未观察到 HTTP 数据。可在 [MITM] 指定主机与端口。", action: "settings" };
  }
  if (!status.mitm.enabled) return { message: "HTTPS 解密 (MITM) 尚未启用", action: "enable" };
  if (status.mitm.ca.trustStatus === "expired") {
    return { message: "CA 根证书已过期", action: "trust" };
  }
  if (systemTrustCapable && status.mitm.ca.trustStatus !== "trusted") {
    return { message: "CA 根证书尚未受系统信任", action: "trust" };
  }
  if (!systemTrustCapable && status.mitm.ca.trustStatus === "missing") {
    return { message: "尚未生成服务端 MITM CA 根证书", action: "trust" };
  }
  const patterns = config?.hostnames;
  if (patterns) {
    const matches = (pattern: string) => matchesMitmHost(pattern.trim(), host, req.targetPort, Boolean(config.tcpConnection));
    const excluded = patterns.find((pattern) => pattern.startsWith("-") && matches(pattern.slice(1)));
    if (excluded) return { message: "该主机命中排除规则 " + sanitizeInspectionText(excluded), action: "settings" };
    if (!patterns.some((pattern) => !pattern.startsWith("-") && matches(pattern))) {
      const canAdd = host.length <= 253 && host.split(".").every((label) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label));
      return { message: "主机 " + host + " 未包含在 [MITM] hostname 白名单中", action: canAdd ? "add" : "settings" };
    }
  }
  if (!status.mitm.active && status.engineRunning) return { message: "HTTPS 解密监听当前未就绪", action: "trust" };
  return { message: "未观察到可解密的 HTTP 数据，可能是已有隧道或非 HTTP 流量" };
}

function ConnectionRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-3 px-3 py-1.5 text-xs">
      <dt className="text-secondary">{label}</dt>
      <dd className="text-right font-mono wrap-anywhere select-text">{value}</dd>
    </div>
  );
}

function TrafficRatio({ request }: { request: TrackedRequest }) {
  const total = request.uploadBytes + request.downloadBytes;
  const up = total > 0 ? (request.uploadBytes / total) * 100 : 0;
  const down = total > 0 ? 100 - up : 0;
  return (
    <div className="space-y-1.5 px-3 py-2 text-caption tabular-nums">
      <div className="flex flex-wrap justify-between gap-x-3">
        <span>↑ {number.format(request.uploadBytes)} B · {up.toFixed(1)}%</span>
        <span>↓ {number.format(request.downloadBytes)} B · {down.toFixed(1)}%</span>
      </div>
      <div className="flex h-1.5 overflow-hidden rounded-full bg-control" aria-hidden="true">
        <div className="bg-cyan" style={{ width: up + "%" }} />
        <div className="bg-download" style={{ width: down + "%" }} />
      </div>
    </div>
  );
}

function ConnectionMetadata({ request: req, tunnel }: { request: TrackedRequest; tunnel?: boolean }) {
  const capabilities = useCapabilities();
  const hideLocalPath = !capabilities.features.openDataDir;
  const showToast = useToast();
  const copy = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
      showToast({ tone: "success", message: "已复制进程路径" });
    } catch {
      showToast({ tone: "error", message: "无法复制进程路径" });
    }
  };
  return (
    <Section title={tunnel ? "可观测连接元数据" : "连接信息"}>
      <GroupedList>
        <dl className="divide-y divide-separator">
          <ConnectionRow label={tunnel ? "主机 / SNI" : "目标地址"} value={formatEndpoint(req.targetHost, req.targetPort)} />
          <ConnectionRow label="远端 IP" value={req.targetIp ?? "—"} />
          <ConnectionRow label="来源端点" value={formatEndpoint(req.sourceIp, req.sourcePort)} />
          <ConnectionRow label="入站协议" value={inboundLabel(req.inboundType)} />
          <ConnectionRow label="DNS 模式" value={req.dnsMode ?? "—"} />
          <ConnectionRow label="传输协议" value={req.network.toUpperCase() || "—"} />
          {!tunnel && <ConnectionRow label="进程" value={req.processName || "—"} />}
          {!tunnel && !hideLocalPath && req.processPath && (
            <div className="flex items-start justify-between gap-2 px-3 py-1.5 text-xs">
              <dt className="shrink-0 text-secondary">进程路径</dt>
              <dd className="min-w-0 flex-1 text-right font-mono wrap-anywhere select-text">{req.processPath}</dd>
              <dd><Button variant="plain" square aria-label="复制进程路径" onClick={() => void copy(req.processPath!)} icon={<Copy className="size-3" />} /></dd>
            </div>
          )}
          <ConnectionRow label="状态 · 耗时" value={STATES[req.status] + " · " + formatDuration(req.durationMs)} />
          {req.http?.timingTtfbMs != null && <ConnectionRow label="TTFB" value={formatDuration(req.http.timingTtfbMs)} />}
        </dl>
        <TrafficRatio request={req} />
      </GroupedList>
    </Section>
  );
}

export function ConnectionOverview({ request: req, status, config }: { request: TrackedRequest; status: RuntimeStatus; config?: MitmConfig }) {
  const capabilities = useCapabilities();
  const rule = [req.matchedRuleLine && "L" + req.matchedRuleLine, req.matchedRuleSource, req.matchedRuleRaw].filter(Boolean).join(" · ");
  const kernelRule = req.kernelRule && sanitizeInspectionText([req.kernelRule, req.kernelRulePayload].filter(Boolean).join(" · "));
  const policy = [...req.policyChain];
  if (req.finalNode && policy.at(-1) !== req.finalNode) policy.push(req.finalNode);
  const notes = [
    ["入站接入", [formatTimeClock(req.startTime), inboundLabel(req.inboundType), formatEndpoint(req.sourceIp, req.sourcePort), req.processName].filter(Boolean)],
    ["规则匹配", [rule || "暂无规则记录", kernelRule && "内核 " + kernelRule].filter(Boolean)],
    ["策略路由", [policy.join(" → ") || "—"]],
    ["远端目标 / TLS", [formatEndpoint(req.targetHost, req.targetPort), req.targetIp,
      req.targetPort === 443 && !req.http && req.network.toUpperCase() === "TCP" && "HTTPS / TLS 隧道",
      req.http?.timingTtfbMs != null && "TTFB " + formatDuration(req.http.timingTtfbMs)].filter(Boolean)],
    ["MITM / 捕获", [inspectionState(req, status, config, capabilities.features.mitmCaSystemTrust).message,
      req.http && (req.http.hasCapturedRequestBody || req.http.hasCapturedResponseBody) ? "已捕获 Body" : ""].filter(Boolean)],
    ["连接状态", [STATES[req.status], req.endTime ? formatTimeClock(req.endTime) : null, formatDuration(req.durationMs)].filter(Boolean)],
  ] as const;
  return (
    <div className="space-y-4">
      <ConnectionMetadata request={req} />
      <Section title="连接生命周期" action={<Tag>Notes</Tag>}>
        <GroupedList>
          <ol className="px-3 py-2.5">
            {notes.map(([title, details], index) => (
              <li key={title} className="relative grid grid-cols-[0.625rem_minmax(0,1fr)] gap-2 pb-3 last:pb-0">
                <span aria-hidden="true" className="relative pt-1.5">
                  {index !== notes.length - 1 && <span className="absolute top-2.5 bottom-[-0.875rem] left-[3px] w-px bg-separator" />}
                  <span className="relative block size-1.5 rounded-full bg-accent" />
                </span>
                <div className="text-xs">
                  <p className="font-medium">{title}</p>
                  <p className="mt-0.5 text-secondary wrap-anywhere select-text">{details.join(" · ")}</p>
                </div>
              </li>
            ))}
          </ol>
        </GroupedList>
      </Section>
    </div>
  );
}

export function TunnelDetail({ request, status, config, busy, onEnableMitm, onOpenCa, onOpenCaptureSettings, onAddMitmHostname }: {
  request: TrackedRequest;
  status: RuntimeStatus;
  config?: MitmConfig;
  busy: boolean;
  onEnableMitm: () => void;
  onOpenCa: () => void;
  onOpenCaptureSettings: () => void;
  onAddMitmHostname: (host: string) => void;
}) {
  const capabilities = useCapabilities();
  const { message, action } = inspectionState(request, status, config, capabilities.features.mitmCaSystemTrust);
  const host = normalizeHostname(request.targetHost || request.targetIp || "");
  return (
    <div className="space-y-4">
      <Banner tone={action ? "orange" : "gray"} icon={<Shield className="size-4" />}>
        <div className="space-y-2 wrap-anywhere">
          <p>{message}</p>
          {action === "enable" && <Button disabled={busy} onClick={onEnableMitm}>开启 HTTPS 解密</Button>}
          {action === "trust" && <Button onClick={onOpenCa}>管理 CA 根证书</Button>}
          {action === "settings" && <Button onClick={onOpenCaptureSettings}>编辑 MITM 主机名</Button>}
          {action === "add" && <Button disabled={busy} className="max-w-full" title={"将 " + host + " 加入 MITM 主机名"}
            icon={<Plus className="size-3 shrink-0" />} onClick={() => onAddMitmHostname(host)}>
            <span className="truncate">将 {host} 加入 MITM 主机名</span>
          </Button>}
        </div>
      </Banner>
      <ConnectionMetadata request={request} tunnel />
    </div>
  );
}
