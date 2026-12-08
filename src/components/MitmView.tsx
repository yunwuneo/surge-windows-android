import { useEffect, useRef, useState } from "react";
import { Check, Copy, Download, Loader2, Shield } from "lucide-react";
import { surgeBridge } from "../lib/bridge";
import {
  formatBytes, formatExactTime, formatFingerprint, formatScriptPhase, isSensitiveHttpHeader,
  sanitizeInspectionPattern, sanitizeInspectionText, sanitizeInspectionUrl, sanitizeRemoteUrl,
} from "../lib/format";
import type {
  CaTrustStatus, ExternalResourcesSnapshot, MitmCaInfo, PersistentStoreEntrySummary,
  RuntimeStatus, ScriptEntry, SurgeConfig, TrackedRequest,
} from "../types/surge";
import { ResourceRefreshButton, ResourceStatusTag, type ExternalResourceActions } from "./ExternalResourceUi";
import { ScriptLogsView } from "./ScriptLogsView";
import { Banner, Button, Card, cn, EmptyState, GroupedList, PageHeader, Row, SearchField, Section, SegmentedControl, Switch, Tag, useToast } from "./ui";
import type { Tone } from "./ui/Tag";

export type MitmSubTab = "ca" | "rewrites" | "scripts" | "logs";

const TABS: Array<{ value: MitmSubTab; label: string }> = [
  { value: "ca", label: "MITM 与证书" },
  { value: "rewrites", label: "重写与映射" },
  { value: "scripts", label: "脚本" },
  { value: "logs", label: "日志" },
];

interface MitmViewProps {
  status: RuntimeStatus;
  config: SurgeConfig | undefined;
  subTab: MitmSubTab;
  onChangeSubTab: (tab: MitmSubTab) => void;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  requests: TrackedRequest[];
  scriptLogsRevision: number;
  scriptErrorCount: number;
  scriptLogFilter: string | null;
  focusedLogId: string | null;
  onLogFilterChange: (script: string | null) => void;
  onOpenScriptLogs: (script: string) => void;
  onOpenRequest: (id: string) => void;
  onEditConfig: () => void;
  onToggleMitm: () => void;
  mitmBusy: boolean;
  caBusy: boolean;
  runCaAction: (action: () => Promise<void>) => Promise<void>;
  onCaChanged: (ca: MitmCaInfo) => void;
}

export function MitmView(props: MitmViewProps) {
  const { config, status, subTab, onChangeSubTab, externalResources, resourceActions } = props;
  const rewriteCount = (config?.urlRewrites.length ?? 0) + (config?.headerRewrites.length ?? 0) + (config?.mapLocals.length ?? 0);
  const rewriteError = config?.diagnostics.some(({ severity, section }) => severity === "error" && /rewrite|map local/i.test(section));
  const scriptError = externalResources.items.some(({ kind, status }) => kind === "script" && status === "error");
  const errors = { ca: status.mitm.ca.trustStatus === "expired", rewrites: rewriteError, scripts: scriptError, logs: props.scriptErrorCount > 0 };
  const tabs = TABS.map((tab) => ({
    ...tab,
    label: <>{tab.label}{tab.value === "rewrites" ? ` (${rewriteCount})` : tab.value === "scripts" ? ` (${config?.scripts.length ?? 0})` : ""}
      {errors[tab.value] && <span className="size-1.5 shrink-0 rounded-full bg-red" role="img" aria-label="有错误" />}</>,
  }));
  return (
    <div className="flex h-full min-w-0 flex-col tabular-nums">
      <PageHeader title="解密与脚本" subtitle="管理 HTTPS 解密、重写规则与脚本执行" actions={
        <SegmentedControl aria-label="解密与脚本" options={tabs} value={subTab} onChange={onChangeSubTab} />
      } />
      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto px-7 pb-7">
        {subTab === "ca" && <CaPanel {...props} />}
        {subTab === "rewrites" && <RewritesPanel config={config} enabled={status.mitm.enabled} onOpenCa={() => onChangeSubTab("ca")} />}
        {subTab === "scripts" && (
          <ScriptsPanel scripts={config?.scripts ?? []} resources={externalResources} actions={resourceActions}
            onOpenLogs={props.onOpenScriptLogs} />
        )}
        {subTab === "logs" && (
          <ScriptLogsView scripts={config?.scripts ?? []} requests={props.requests}
            revision={props.scriptLogsRevision} scriptFilter={props.scriptLogFilter}
            focusedLogId={props.focusedLogId} onFilterChange={props.onLogFilterChange} onOpenRequest={props.onOpenRequest} />
        )}
      </div>
    </div>
  );
}

const TRUST: Record<CaTrustStatus, { tone: Tone; label: string }> = {
  missing: { tone: "gray", label: "未生成" },
  untrusted: { tone: "orange", label: "已生成未信任" },
  trusted: { tone: "green", label: "已受系统信任" },
  expired: { tone: "red", label: "已过期" },
  "manual-required": { tone: "orange", label: "需手动信任" },
};

function CaPanel({ status, config, onToggleMitm, mitmBusy, caBusy, runCaAction, onCaChanged, onEditConfig }: MitmViewProps) {
  const [query, setQuery] = useState("");
  const [confirmReset, setConfirmReset] = useState(false);
  const showToast = useToast();
  const { enabled, active, listenPort, ca } = status.mitm;
  const declared = config?.mitm;
  const caLabel = TRUST[ca.trustStatus];
  const hosts = declared?.hostnames ?? [];
  const hasIncludes = hosts.some((host) => !host.startsWith("-"));
  const activeHint = active && listenPort !== null ? `监听 127.0.0.1:${listenPort}` : enabled ? "已启用，等待引擎启动" : "未启用";
  const hostHint = hasIncludes ? activeHint : `${activeHint} · 未配置解密主机名`;
  const allowInstall = ca.exists && ca.trustStatus === "untrusted";
  const allowUninstall = ca.exists && (ca.trustStatus === "trusted" || ca.trustStatus === "expired");
  const caDisabled = caBusy || mitmBusy;

  const changeCa = (action: () => Promise<MitmCaInfo>, message: string, trustAction?: "install" | "uninstall") => runCaAction(async () => {
    try {
      const nextCa = await action();
      onCaChanged(nextCa);
      setConfirmReset(false);
      if (trustAction === "install" && nextCa.trustStatus !== "trusted") {
        const failure = {
          expired: { tone: "error", message: "根证书已过期，请重置并重新信任" },
          "manual-required": { tone: "warning", message: "请手动信任根证书" },
          untrusted: { tone: "warning", message: "根证书仍未获得系统信任" },
          missing: { tone: "error", message: "找不到根证书，请先生成 CA" },
        } as const;
        showToast(failure[nextCa.trustStatus]);
      } else if (trustAction === "uninstall" && nextCa.trustStatus === "trusted") {
        showToast({ tone: "warning", message: "根证书仍受系统信任" });
      } else {
        showToast({ tone: "success", message });
      }
    } catch (err) {
      const error = String(err);
      const cancellation = error.indexOf("CANCELLED:");
      showToast(cancellation >= 0
        ? { tone: "info", message: error.slice(cancellation + "CANCELLED:".length).trim() }
        : { tone: "error", message: sanitizeInspectionText(error) });
    }
  });

  const exportCa = () => runCaAction(async () => {
    try {
      const { path } = await surgeBridge.exportMitmCaPem();
      if (path) showToast({ tone: "success", message: `已导出 PEM · ${path}` });
    } catch (err) {
      showToast({ tone: "error", message: sanitizeInspectionText(String(err)) });
    }
  });

  const copyFingerprint = async () => {
    if (!ca.sha256Fingerprint) return;
    try {
      await navigator.clipboard.writeText(ca.sha256Fingerprint);
      showToast({ tone: "info", message: "已复制 SHA-256 指纹" });
    } catch {
      showToast({ tone: "error", message: "无法复制 SHA-256 指纹" });
    }
  };

  const ready = [
    ca.exists && ca.trustStatus !== "expired",
    ca.trustStatus === "trusted",
    enabled && hasIncludes,
  ];
  const currentStep = ready.indexOf(false);
  const steps = ["生成根证书", "安装至 Windows 信任区", "开启 HTTPS 解密与主机名"];
  const nextAction = currentStep === 0 ? ca.exists ? { label: "重置 CA", run: () => setConfirmReset(true) } :
    { label: "生成 CA", run: () => changeCa(() => surgeBridge.generateMitmCa(), "已生成本地根证书") } :
    currentStep === 1 ? allowInstall ? {
      label: "安装证书", run: () => changeCa(surgeBridge.installMitmCaTrust, "已安装至 Windows 信任区", "install"),
    } : { label: "导出 PEM", run: exportCa } :
    !hasIncludes ? { label: "配置主机名", run: onEditConfig } : { label: "开启解密", run: onToggleMitm };
  return (
    <div className="space-y-4">
      <ol className="grid gap-2 sm:grid-cols-3" aria-label="HTTPS 解密就绪步骤">
        {steps.map((label, index) => (
          <li key={label} aria-current={index === currentStep ? "step" : undefined}>
            <div className={cn("flex h-full flex-wrap items-center gap-2 rounded-xl border px-3 py-2.5 shadow-card",
              index === currentStep ? "border-accent bg-selected-soft" : "border-outline bg-surface")}>
              <span className={cn("grid size-5 shrink-0 place-items-center rounded-full text-caption font-medium",
                ready[index] ? "bg-green/15 text-green-fg" : "bg-control text-secondary")}>
                {ready[index] ? <Check className="size-3" aria-label="已完成" /> : index + 1}
              </span>
              <span className="flex-1 text-xs font-medium">{label}</span>
              {index === currentStep && <Button variant="primary" disabled={caDisabled || status.platform === "browser-preview"}
                onClick={nextAction.run}>{nextAction.label}</Button>}
            </div>
          </li>
        ))}
      </ol>
      <Section title="运行时引擎">
        <GroupedList>
          <Row label="HTTPS 解密 (MITM)" sub={hostHint} icon={<Shield className="size-4 shrink-0 text-teal" />}
            trailing={<Switch label="HTTPS 解密 (MITM)" checked={enabled} disabled={mitmBusy || caBusy} onChange={onToggleMitm} />} />
        </GroupedList>
      </Section>

      <Section title="本地根证书（Root CA）">
        <GroupedList>
          <Row label={ca.commonName ?? "根证书"} trailing={<Tag tone={caLabel.tone}>{caLabel.label}</Tag>} />
          {ca.exists && (
            <>
              <Row label="签名密钥算法" trailing={ca.keyAlgorithm} />
              <Row label="SHA-256 指纹" trailing={
                ca.sha256Fingerprint ? (
                  <>
                    <span className="font-mono" title={ca.sha256Fingerprint}>{formatFingerprint(ca.sha256Fingerprint)}</span>
                    <Button variant="plain" square title="复制 SHA-256 指纹" aria-label="复制 SHA-256 指纹"
                      onClick={copyFingerprint} icon={<Copy className="size-3.5" />} />
                  </>
                ) : "—"
              } />
              <Row label="有效期" sub={
                <span className="tabular-nums">{formatExactTime(ca.notBefore)} 至 {formatExactTime(ca.notAfter)}</span>
              } trailing={ca.remainingDays === null ? "—" : ca.trustStatus === "expired" ? "已过期" : `剩余 ${Math.max(0, ca.remainingDays)} 天`} />
            </>
          )}
          <Row label="信任区" trailing={<span className="font-mono">{ca.trustStoreLocation ?? "—"}</span>} />
          <div className="space-y-2 px-3.5 py-2">
            <div className="flex flex-wrap items-center gap-2">
              {!ca.exists && <Button variant="primary" disabled={caDisabled || status.platform === "browser-preview"} onClick={() => changeCa(() => surgeBridge.generateMitmCa(), "已生成本地根证书")}>生成 CA</Button>}
              {allowInstall && <Button variant="primary" disabled={caDisabled} onClick={() => changeCa(surgeBridge.installMitmCaTrust, "已安装至 Windows 信任区", "install")}>安装至 Windows 信任区</Button>}
              {allowUninstall && <Button disabled={caDisabled} onClick={() => changeCa(surgeBridge.uninstallMitmCaTrust, "已卸载系统信任", "uninstall")}>卸载信任</Button>}
              {ca.exists && (
                <>
                  <Button disabled={caDisabled} icon={<Download className="size-3.5" />} onClick={exportCa}>导出 PEM</Button>
                  <Button variant={ca.trustStatus === "expired" ? "primary" : "plain"} disabled={caDisabled || confirmReset} onClick={() => setConfirmReset(true)}>重置 CA</Button>
                </>
              )}
              {caBusy && <Loader2 role="status" aria-label="正在处理证书" className="size-3.5 animate-spin text-secondary motion-reduce:animate-none" />}
            </div>
            {ca.trustStatus === "expired" && <p className="text-caption text-secondary">根证书已过期，请重置并重新信任</p>}
            {allowInstall && <p className="text-caption text-secondary">安装时 Windows 会显示系统安全确认。</p>}
            {status.platform === "browser-preview" && <p className="text-caption text-secondary">请在桌面窗口中管理本地证书。</p>}
          </div>
          {confirmReset && (
            <div className="flex flex-wrap items-center justify-between gap-2 bg-control/50 px-3.5 py-2">
              <p className="min-w-0 text-xs text-secondary">重置会替换现有根证书。新证书需要重新信任。</p>
              <div className="flex gap-2">
                <Button disabled={caDisabled} onClick={() => setConfirmReset(false)}>取消</Button>
                <Button variant="destructive" disabled={caDisabled} onClick={() => changeCa(() => surgeBridge.generateMitmCa(true), "已重置本地根证书")}>确认重置</Button>
              </div>
            </div>
          )}
        </GroupedList>
      </Section>

      <Section title="配置声明 [MITM]" action={<Button variant="plain" onClick={onEditConfig}>编辑配置</Button>}>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          {([
            ["enable", declared?.enable],
            ["skip-server-cert-verify", declared?.skipServerCertVerify],
            ["h2", declared?.h2],
            ["tcp-connection", declared?.tcpConnection],
            ["ca-p12", declared?.hasCaP12],
            ["ca-passphrase", declared?.hasCaPassphrase],
          ] as const).map(([label, value]) => (
            <Card key={label} className="flex flex-wrap content-start items-center justify-between gap-1.5 px-3 py-2">
              <span className="break-all font-mono text-caption text-label">{label}</span>
              <Tag mono tone={value ? label === "skip-server-cert-verify" ? "orange" : label === "enable" ? "teal" : "green" : "gray"}>
                {value === undefined ? "—" : String(value)}
              </Tag>
              {label === "skip-server-cert-verify" && value && <p className="basis-full text-caption text-orange-fg">已跳过服务器证书校验</p>}
            </Card>
          ))}
        </div>
      </Section>

      <Section title="MITM 主机名" action={<SearchField className="w-36" value={query} onChange={setQuery} placeholder="搜索主机名" />}>
        <MitmHostnames hostnames={hosts} query={query} />
      </Section>
    </div>
  );
}

export function MitmHostnames({ hostnames, query = "" }: { hostnames: string[]; query?: string }) {
  const filter = query.trim().toLowerCase();
  const filtered = hostnames.map(sanitizeInspectionText).filter((host) => host.toLowerCase().includes(filter));
  const included = filtered.filter((host) => !host.startsWith("-"));
  const excluded = filtered.filter((host) => host.startsWith("-"));
  if (filtered.length === 0) {
    return <EmptyState title={filter ? "没有匹配的主机名" : "未配置解密主机名"} />;
  }
  const groups: Array<{ title: string; hosts: string[]; tone: Tone }> = [
    { title: "解密包含项", hosts: included, tone: "gray" },
    { title: "解密排除项 · 始终透传", hosts: excluded, tone: "orange" },
  ];
  return (
    <div className="space-y-2">
      {groups.filter(({ hosts }) => hosts.length > 0).map(({ title, hosts, tone }) => (
        <div key={title} className="min-w-0 space-y-1">
          <p className="text-caption text-secondary">{title}</p>
          <div className="flex min-w-0 flex-wrap gap-1.5">
            {hosts.map((host, i) => <Tag key={i} tone={tone} mono title={host}>{host}</Tag>)}
          </div>
        </div>
      ))}
    </div>
  );
}

type RewriteKind = "url" | "header" | "map";
type RewriteFilter = "all" | RewriteKind;
const REWRITE_FILTERS: Array<{ value: RewriteFilter; label: string }> = [
  { value: "all", label: "全部" }, { value: "url", label: "URL Rewrite" },
  { value: "header", label: "Header Rewrite" }, { value: "map", label: "Map Local" },
];

interface RewriteRow {
  line: number;
  action: string;
  pattern: string;
  target: string;
  source: string;
  disabled?: boolean;
}

function RewritesPanel({ config, enabled, onOpenCa }: { config?: SurgeConfig; enabled: boolean; onOpenCa: () => void }) {
  const [category, setCategory] = useState<RewriteFilter>("all");
  const [search, setSearch] = useState("");
  const urls = config?.urlRewrites ?? [];
  const headers = config?.headerRewrites ?? [];
  const maps = config?.mapLocals ?? [];
  const groups: Array<{ value: RewriteKind; label: string; rows: RewriteRow[] }> = [
    { value: "url", label: "URL Rewrite", rows: urls.map((rule) => ({
      line: rule.lineNumber,
      action: rule.mode,
      pattern: rule.pattern,
      target: /^(?:https?:\/\/|\/|\\)/i.test(rule.replacement) ? sanitizeInspectionUrl(rule.replacement) : rule.replacement,
      source: rule.source,
    })) },
    { value: "header", label: "Header Rewrite", rows: headers.map((rule) => ({
      line: rule.lineNumber,
      action: `${formatScriptPhase(rule.scope)} · ${rule.action}`,
      pattern: rule.pattern,
      target: [rule.headerName, ...(isSensitiveHttpHeader(rule.headerName)
        ? rule.value !== null || rule.valueRegex !== null ? ["••••••••"] : []
        : [rule.valueRegex, rule.value])].filter(Boolean).join(" · "),
      source: rule.source,
    })) },
    { value: "map", label: "Map Local", rows: maps.map((rule) => ({
      line: rule.lineNumber,
      action: `${rule.statusCode} · ${rule.dataType}`,
      pattern: rule.pattern,
      target: rule.dataType === "file" ? "file 类型已禁用" : rule.dataType === "tiny-gif" ? "内置 GIF" :
        `${formatBytes(new TextEncoder().encode(rule.data).length)} · ${rule.headers.length} 个头部`,
      source: rule.source,
      disabled: rule.dataType === "file",
    })) },
  ];
  const hasHttpsRule = [...urls, ...headers, ...maps].some(({ pattern }) => /https\??:\\?\/\\?\//i.test(pattern));
  const query = search.trim().toLowerCase();
  const visible = groups.filter(({ value }) => category === "all" || category === value).map((group) => ({
    ...group,
    rows: group.rows.map((row) => ({
      ...row,
      pattern: sanitizeInspectionPattern(row.pattern),
      target: sanitizeInspectionText(row.target),
      source: sanitizeInspectionText(row.source),
    })).filter((row) => Object.values(row).some((value) => String(value).toLowerCase().includes(query))),
  }));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SegmentedControl aria-label="重写类型" options={REWRITE_FILTERS} value={category} onChange={setCategory} />
        <SearchField className="min-w-36 flex-1" value={search} onChange={setSearch} placeholder="搜索规则" />
      </div>
      {!enabled && hasHttpsRule && (
        <Banner tone="gray">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>HTTPS 解密未开启，仅明文 HTTP 会命中</span>
            <Button variant="plain" onClick={onOpenCa}>前往开启</Button>
          </div>
        </Banner>
      )}
      {visible.every(({ rows }) => rows.length === 0) && (
        <EmptyState title="暂无匹配的重写或映射" hint="可在配置中添加 URL Rewrite、Header Rewrite 或 Map Local 规则。" />
      )}
      {visible.filter(({ rows }) => rows.length > 0).map(({ value, label, rows }) => (
        <Section key={value} title={label}><RewriteTable label={label} rows={rows} /></Section>
      ))}
    </div>
  );
}

function RewriteTable({ label, rows }: { label: string; rows: RewriteRow[] }) {
  return (
    <Card className="max-h-[55vh] overflow-auto">
      <table aria-label={label} className="w-full min-w-[520px] table-fixed border-separate border-spacing-0 text-left text-xs">
        <thead className="thead sticky top-0 z-10 border-b border-separator text-caption text-secondary">
          <tr>
            <th scope="col" className="w-12 px-2 py-1.5 font-medium">行号</th>
            <th scope="col" className="w-28 px-2 py-1.5 font-medium">动作 / 阶段</th>
            <th scope="col" className="w-[30%] px-2 py-1.5 font-medium">Pattern</th>
            <th scope="col" className="px-2 py-1.5 font-medium">目标</th>
            <th scope="col" className="w-[17%] px-2 py-1.5 font-medium">来源</th>
          </tr>
        </thead>
        <tbody className="[&_tr+tr_td]:border-t [&_tr+tr_td]:border-separator">
          {rows.map((row, index) => (
            <tr key={index} className="align-top hover:bg-hover">
              <td className="px-2 py-2 font-mono text-secondary">{row.line || "—"}</td>
              <td className="px-2 py-2">
                <Tag mono title={row.action} tone={/reject/i.test(row.action) ? "red" : /header-(?:del|remove)/i.test(row.action) ? "orange" :
                  /header-(?:add|replace)/i.test(row.action) ? "purple" : /^3\d\d/.test(row.action) ? "accent" : "gray"}>{row.action}</Tag>
              </td>
              <td className="px-2 py-2 font-mono break-all">{row.pattern}</td>
              <td className="px-2 py-2 break-all">{row.disabled ? <Tag tone="orange">{row.target}</Tag> : row.target || "—"}</td>
              <td className="px-2 py-2 break-all text-secondary">{row.source || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

type ScriptFilter = "all" | "http-request" | "http-response";
const SCRIPT_FILTERS: Array<{ value: ScriptFilter; label: string }> = [
  { value: "all", label: "全部" }, { value: "http-request", label: "http-request" }, { value: "http-response", label: "http-response" },
];

function ScriptsPanel({ scripts, resources, actions, onOpenLogs }: {
  scripts: ScriptEntry[];
  resources: ExternalResourcesSnapshot;
  actions: ExternalResourceActions;
  onOpenLogs: (script: string) => void;
}) {
  const [kind, setKind] = useState<ScriptFilter>("all");
  const [search, setSearch] = useState("");
  const query = search.trim().toLowerCase();
  const remoteItems = resources.items.filter((item) => item.kind === "script");
  const rows = scripts.flatMap((script) => {
    const phase = script.kind || script.scriptType.replace(/^type=/, "");
    if (kind !== "all" && kind !== phase) return [];
    const remote = /^https?:\/\//i.test(script.scriptPath);
    const path = remote ? sanitizeRemoteUrl(script.scriptPath) : sanitizeInspectionUrl(script.scriptPath);
    const name = sanitizeInspectionText(script.name);
    const pattern = script.pattern ? sanitizeInspectionPattern(script.pattern) : "—";
    const source = sanitizeInspectionText(script.source);
    if (![name, path, pattern, source].some((value) => value.toLowerCase().includes(query))) return [];
    const resource = remote ? remoteItems.find((item) => item.associatedPolicies.includes(script.name)
      && item.referenceLines.includes(script.lineNumber)) : undefined;
    return [{ script, phase, path, name, pattern, source, resource }];
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <SegmentedControl aria-label="脚本触发类型" options={SCRIPT_FILTERS} value={kind} onChange={setKind} />
        <SearchField className="min-w-28 flex-1" value={search} onChange={setSearch} placeholder="搜索脚本" />
        {remoteItems.length > 0 && (
          <ResourceRefreshButton syncing={remoteItems.some(({ id }) => actions.isResourceSyncing(id))}
            disabled={actions.isAnySyncing} onClick={() => actions.refreshByKind(["script"])}>更新远程脚本</ResourceRefreshButton>
        )}
      </div>
      {rows.length === 0 ? (
        <EmptyState title="暂无匹配的脚本" hint="在配置的 [Script] 段添加 HTTP 请求或响应脚本。" />
      ) : (
        <GroupedList>
          {rows.map(({ script, phase, path, name, pattern, source, resource }, index) => (
            <div key={`${script.source}-${script.lineNumber}-${index}`} className="space-y-1.5 px-3.5 py-2.5">
              <div className="flex min-w-0 items-center gap-2">
                <span className="min-w-0 flex-1 truncate text-body font-medium text-label" title={name}>{name}</span>
                <Tag tone="purple" mono>{sanitizeInspectionText(phase)}</Tag>
                {resource && <ResourceStatusTag status={actions.isResourceSyncing(resource.id) ? "syncing" : resource.status} />}
                {resource && (
                  <ResourceRefreshButton square variant="plain" title="刷新此脚本" aria-label={`刷新 ${name}`}
                    syncing={actions.isResourceSyncing(resource.id)} disabled={actions.isAnySyncing}
                    onClick={() => actions.refreshResource(resource.id)} />
                )}
                <Button variant="plain" onClick={() => onOpenLogs(script.name)}>日志</Button>
              </div>
              <p className="font-mono text-xs break-all">{pattern}</p>
              <p className="font-mono text-caption break-all text-secondary">{path} · {source || "配置"} · L{script.lineNumber}</p>
              <div className="flex flex-wrap gap-1">
                {!script.enabled && <Tag>已停用</Tag>}
                {script.requiresBody && <Tag>requires-body</Tag>}
                {script.timeoutSecs !== null && <Tag>timeout {script.timeoutSecs}s</Tag>}
                {script.binaryBodyMode && <Tag>binary-body-mode</Tag>}
              </div>
            </div>
          ))}
        </GroupedList>
      )}
      <PersistentStorePanel />
    </div>
  );
}

function PersistentStorePanel() {
  const showToast = useToast();
  const [open, setOpen] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [entries, setEntries] = useState<PersistentStoreEntrySummary[]>([]);
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);

  const run = async (action?: () => Promise<unknown>, message?: string) => {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    try {
      if (action) await action();
      setEntries(await surgeBridge.listPersistentStoreEntries());
      if (message) showToast({ tone: "success", message });
    } catch (err) {
      showToast({ tone: "error", message: sanitizeInspectionText(String(err)) });
    } finally {
      lock.current = false;
      setBusy(false);
    }
  };

  useEffect(() => {
    if (open) void run();
  }, [open]);

  return (
    <Section title="持久化存储 ($persistentStore)" action={
      <Button variant="plain" aria-expanded={open} onClick={() => {
        setOpen(!open);
        setConfirmClear(false);
      }}>{open ? "收起" : "展开"}</Button>
    }>
      {open && (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div role="status" className="flex items-center gap-2 text-xs text-secondary">
              {busy && <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" />}
              {entries.length} 个键
            </div>
            <Button variant="destructive" disabled={busy || confirmClear || entries.length === 0} onClick={() => setConfirmClear(true)}>清空</Button>
          </div>
          {confirmClear && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-control/50 px-3.5 py-2">
              <p className="min-w-0 text-xs text-secondary">清空会删除脚本持久化存储中的全部键。</p>
              <div className="flex gap-2">
                <Button disabled={busy} onClick={() => setConfirmClear(false)}>取消</Button>
                <Button variant="destructive" disabled={busy || entries.length === 0} onClick={() => run(async () => {
                  await surgeBridge.clearPersistentStore();
                  setConfirmClear(false);
                }, "已清空脚本存储")}>确认清空</Button>
              </div>
            </div>
          )}
          {entries.length > 0 ? (
            <GroupedList>
              {entries.map(({ key, valueBytes }) => (
                <Row key={key} label={<span className="font-mono">{sanitizeInspectionText(key)}</span>}
                  sub={<span className="tabular-nums">•••••••• · {formatBytes(valueBytes)}</span>}
                  trailing={<Button variant="plain" disabled={busy} onClick={() => run(() => surgeBridge.deletePersistentStoreKey(key), "已删除存储键")}>删除</Button>} />
              ))}
            </GroupedList>
          ) : !busy && <EmptyState title="持久化存储为空" />}
        </div>
      )}
    </Section>
  );
}
