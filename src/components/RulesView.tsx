import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ArrowRight, Ban, Check, ChevronDown, Sparkles } from "lucide-react";
import type { ExternalResourceItem, ExternalResourcesSnapshot, ProfileSummary, RuleEvalInput, RuleTraceResult, SurgeRule } from "../types/surge";
import { sanitizeInspectionText, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { isDirectPolicy, isRejectPolicy, policyTone } from "../lib/policy";
import { ExternalResourceTable, ResourceHealthTag, ResourceIssueDot, ResourceRefreshButton, resourceIssueTone, RULESET_KINDS, type ExternalResourceActions } from "./ExternalResourceUi";
import {
  Button,
  Card,
  cn,
  Field,
  GroupedList,
  PageHeader,
  SearchField,
  Section,
  Tag,
  TextField, EmptyState, Select, Switch, useToast,
} from "./ui";

interface RulesViewProps {
  profile: ProfileSummary | null;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  prefillHost?: string;
  prefillProcess?: string | null;
  onEvaluate: (input: RuleEvalInput) => Promise<RuleTraceResult>;
}

const RULE_COLUMNS =
  "grid grid-cols-[36px_40px_108px_minmax(0,1fr)_minmax(72px,100px)_minmax(64px,112px)] items-center gap-2 px-3.5";
const NUM = "text-end tabular-nums";
const RULE_TYPES = ["全部", "DOMAIN", "IP", "PROCESS", "RULE-SET", "GEOIP", "FINAL"] as const;
type RuleType = typeof RULE_TYPES[number];
const TYPE_TONES = { 全部: "gray", DOMAIN: "teal", IP: "accent", PROCESS: "purple", "RULE-SET": "purple", GEOIP: "green", FINAL: "orange" } as const;
const HISTORY_KEY = "surge.rules.testHistory";
const DEFAULT_INPUT: RuleEvalInput = { urlOrHost: "https://api.openai.com/v1/responses" };
const URL_PORTS: Record<string, number> = { "http:": 80, "https:": 443, "ftp:": 21, "ws:": 80, "wss:": 443 };

function evaluationInput(input: RuleEvalInput): RuleEvalInput {
  if (!input.protocol || !input.urlOrHost.includes("://")) return input;
  try {
    const url = new URL(input.urlOrHost);
    if (!url.hostname) return input;
    // A URL's scheme takes precedence in the evaluator. Keep its host and port for an explicit transport.
    return { ...input, urlOrHost: url.hostname.replace(/^\[|\]$/g, ""),
      destPort: input.destPort ?? (url.port ? Number(url.port) : URL_PORTS[url.protocol] ?? null) };
  } catch {
    return input;
  }
}

function ruleType(kind: string): RuleType {
  const type = kind.toUpperCase();
  if (type === "DOMAIN-SET" || type === "RULE-SET") return "RULE-SET";
  if (type.startsWith("DOMAIN")) return "DOMAIN";
  if (type.includes("IP") && type !== "GEOIP") return "IP";
  if (type.startsWith("PROCESS") || type === "PACKAGE-NAME") return "PROCESS";
  return type === "GEOIP" || type === "FINAL" ? type : "全部";
}

function readHistory(): RuleEvalInput[] {
  try {
    const value: unknown = JSON.parse(sessionStorage.getItem(HISTORY_KEY) ?? "[]");
    return Array.isArray(value) ? value.filter((item) => item && typeof item.urlOrHost === "string").slice(0, 5) : [];
  } catch {
    return [];
  }
}

function isExternalRule(rule: SurgeRule) {
  const kind = rule.kind.toUpperCase();
  return kind === "DOMAIN-SET" || (kind === "RULE-SET" && rule.pattern.trim().toUpperCase() !== "LAN");
}

export function RulesView({ profile, externalResources, resourceActions, prefillHost, prefillProcess, onEvaluate }: RulesViewProps) {
  const showToast = useToast();
  const [input, setInput] = useState<RuleEvalInput>(() => prefillHost ? { urlOrHost: prefillHost, processPath: prefillProcess } : DEFAULT_INPUT);
  const [trace, setTrace] = useState<RuleTraceResult | null>(null);
  const [history, setHistory] = useState(readHistory);
  const [advanced, setAdvanced] = useState(false);
  const [live, setLive] = useState(false);
  const [ruleSearch, setRuleSearch] = useState("");
  const [type, setType] = useState<RuleType>("全部");
  const [highlight, setHighlight] = useState<{ id: number; source: string } | null>(null);
  const matchedRow = useRef<HTMLDivElement>(null);
  const latestTest = useRef(0);
  const debounce = useRef<number | undefined>(undefined);
  const replayed = useRef<RuleEvalInput | null>(null);
  const [ruleSetsOpen, setRuleSetsOpen] = useState<{ profile: string | undefined; open: boolean }>();
  const ruleSetsId = useId();

  const runTest = async (values: RuleEvalInput, remember = true) => {
    window.clearTimeout(debounce.current);
    const request = ++latestTest.current;
    const normalized = {
      urlOrHost: values.urlOrHost.trim(),
      processPath: values.processPath?.trim() || null,
      resolvedIp: values.resolvedIp?.trim() || null,
      protocol: values.protocol || null,
      destPort: values.destPort ?? null,
      srcIp: values.srcIp?.trim() || null,
    };
    if (!normalized.urlOrHost) {
      setTrace(null);
      return;
    }
    if (normalized.destPort !== null && (!Number.isInteger(normalized.destPort) || normalized.destPort < 1 || normalized.destPort > 65_535)) {
      setTrace(null);
      if (remember) showToast({ tone: "warning", message: "目标端口须为 1–65535 的整数" });
      return;
    }
    try {
      const result = await onEvaluate(evaluationInput(normalized));
      if (request !== latestTest.current) return;
      setTrace(result);
      if (remember) setHistory((previous) => {
        const key = JSON.stringify(normalized);
        return [normalized, ...previous.filter((entry) => JSON.stringify(entry) !== key)].slice(0, 5);
      });
    } catch (error) {
      if (request !== latestTest.current) return;
      setTrace(null);
      if (remember) showToast({ tone: "error", message: `规则测试失败 · ${sanitizeInspectionText(String(error))}` });
    }
  };

  useEffect(() => {
    try { sessionStorage.setItem(HISTORY_KEY, JSON.stringify(history)); } catch { /* storage unavailable */ }
  }, [history]);

  const lastPrefill = useRef({ host: prefillHost, process: prefillProcess });
  useEffect(() => {
    const changed = lastPrefill.current.host !== prefillHost || lastPrefill.current.process !== prefillProcess;
    lastPrefill.current = { host: prefillHost, process: prefillProcess };
    if (changed && prefillHost) {
      const next = { ...input, urlOrHost: prefillHost, processPath: prefillProcess };
      setInput(next);
      if (!live) void runTest(next, false);
    } else if (profile && !live) {
      void runTest(input, false);
    }
    return () => { latestTest.current++; };
  }, [profile?.name, profile?.profileRevision, prefillHost, prefillProcess]);

  useEffect(() => {
    if (!live || !profile) return;
    if (replayed.current === input) {
      replayed.current = null;
      return;
    }
    debounce.current = window.setTimeout(() => void runTest(input, false), 250);
    return () => window.clearTimeout(debounce.current);
  }, [input, live, profile?.name, profile?.profileRevision]);

  useEffect(() => {
    if (!highlight) return;
    matchedRow.current?.scrollIntoView({ block: "center" });
    const timer = window.setTimeout(() => setHighlight(null), 1600);
    return () => window.clearTimeout(timer);
  }, [highlight]);

  const change = useCallback((field: keyof RuleEvalInput, value: string | number | null) => {
    latestTest.current++;
    setInput((previous) => ({ ...previous, [field]: value }));
  }, []);

  const { remoteRuleSets, resourcesByLine, health, entryCount } = useMemo(() => {
    const remoteRuleSets = externalResources.items.filter((item) => item.kind === "rule-set" || item.kind === "domain-set");
    const resourcesByLine = new Map<number, ExternalResourceItem | null>();
    const health = { errorCount: 0, fallbackCount: 0, uncachedCount: 0, syncingCount: 0 };
    let entryCount = 0;
    for (const item of remoteRuleSets) {
      for (const line of item.referenceLines) {
        const previous = resourcesByLine.get(line);
        // Modules and the profile can use the same line number for different resources.
        resourcesByLine.set(line, previous !== undefined && previous !== item ? null : item);
      }
      if (item.status === "error") health.errorCount++;
      if (item.status === "stale-fallback") health.fallbackCount++;
      if (item.status === "uncached") health.uncachedCount++;
      if (item.status === "syncing") health.syncingCount++;
      entryCount += item.entryCount ?? 0;
    }
    return { remoteRuleSets, resourcesByLine, health, entryCount };
  }, [externalResources.items]);

  const defaultOpen = remoteRuleSets.length <= 4 || Boolean(resourceIssueTone(health));
  const expanded = ruleSetsOpen && ruleSetsOpen.profile === profile?.name ? ruleSetsOpen.open : defaultOpen;

  const matchedRule = trace?.matchedRule;
  const matchedResource = matchedRule && isExternalRule(matchedRule) ? resourcesByLine.get(matchedRule.lineNumber) : null;
  const matchedRuleLabel = matchedRule && (isExternalRule(matchedRule)
    ? [matchedRule.kind, sanitizeRemoteUrl(matchedResource?.displayLabel ?? matchedRule.pattern), sanitizeRemoteText(matchedRule.policy)].join(", ")
    : sanitizeRemoteText(matchedRule.raw));

  const rules = profile?.parsed.rules ?? [];
  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return rules.filter((rule) =>
      (type === "全部" || ruleType(rule.kind) === type) &&
      (!q || [(isExternalRule(rule) ? `${rule.kind} ${sanitizeRemoteUrl(rule.pattern)}` : rule.raw), rule.policy, rule.source]
        .some((part) => part.toLowerCase().includes(q)))
    );
  }, [rules, ruleSearch, type]);

  const clearFilters = () => { setRuleSearch(""); setType("全部"); };
  const jumpToRule = (rule: SurgeRule) => {
    if (!filteredRules.some(({ id, source }) => id === rule.id && source === rule.source)) clearFilters();
    setHighlight({ id: rule.id, source: rule.source });
  };

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="规则"
        subtitle="规则测试器与当前生效的规则列表"
        actions={remoteRuleSets.length > 0 && (
          <ResourceRefreshButton
            disabled={resourceActions.isAnySyncing}
            syncing={remoteRuleSets.some((item) => resourceActions.isResourceSyncing(item.id))}
            onClick={() => resourceActions.refreshByKind(RULESET_KINDS)}
          >
            更新规则集
          </ResourceRefreshButton>
        )}
      />

      <div className="flex-1 space-y-6 overflow-y-auto px-7 pb-7">
        {/* Rule tester */}
        <Section title="规则测试器">
          <Card className="space-y-3 p-4">
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void runTest(input); }}>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-[minmax(0,5fr)_minmax(0,4fr)_minmax(0,3fr)_auto] lg:items-end">
                <Field label="目标 URL / 域名 / IP:端口">
                  <TextField mono value={input.urlOrHost} onChange={(e) => change("urlOrHost", e.target.value)}
                    placeholder="例如 https://claude.ai 或 192.168.1.1:80" />
                </Field>
                <Field label="本地进程名或路径（可选）">
                  <TextField mono value={input.processPath ?? ""} onChange={(e) => change("processPath", e.target.value)} placeholder="例如 Telegram.exe" />
                </Field>
                <Field label="解析 IP（可选）">
                  <TextField mono value={input.resolvedIp ?? ""} onChange={(e) => change("resolvedIp", e.target.value)} placeholder="10.0.0.5" />
                </Field>
                <Button className="self-end justify-self-start" variant="primary" type="submit" size="md" disabled={!input.urlOrHost.trim()}>测试</Button>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button variant="plain" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}
                  icon={<ChevronDown className={cn("size-3.5", advanced && "rotate-180")} />}>高级条件</Button>
                <span className="flex items-center gap-2 text-xs text-secondary">
                  <Switch checked={live} label="实时匹配" onChange={() => setLive(!live)} /> 实时匹配
                </span>
              </div>
              {advanced && <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <Field label="传输协议">
                  <Select value={input.protocol ?? ""} onChange={(e) => change("protocol", e.target.value)}>
                    <option value="">自动</option><option value="tcp">TCP</option><option value="udp">UDP</option>
                  </Select>
                </Field>
                <Field label="目标端口">
                  <TextField mono type="number" min={1} max={65535} value={input.destPort ?? ""} onChange={(e) => change("destPort", e.target.value ? Number(e.target.value) : null)} />
                </Field>
                <Field label="源 IP">
                  <TextField mono value={input.srcIp ?? ""} onChange={(e) => change("srcIp", e.target.value)} placeholder="192.168.1.10" />
                </Field>
              </div>}
            </form>
            {history.length > 0 && <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-caption">
              <span className="text-secondary">最近测试</span>
              {history.map((entry, index) => (
                <Button key={index} pill className="max-w-56" onClick={() => {
                  if (live) replayed.current = entry;
                  setInput(entry);
                  if (entry.protocol || entry.destPort || entry.srcIp) setAdvanced(true);
                  void runTest(entry);
                }} title={sanitizeInspectionText(entry.urlOrHost)}><span className="truncate font-mono">{sanitizeInspectionText(entry.urlOrHost)}</span></Button>
              ))}
            </div>}
          </Card>
        </Section>

        {/* Trace result */}
        {trace && (
          <Section
            title="测试结果"
            action={
              <span className="text-caption text-secondary tabular-nums">
                扫描 {trace.evaluatedCount} 条规则 · {trace.elapsedMicros} μs
              </span>
            }
          >
            <GroupedList>
              <div className="flex min-h-9 items-center gap-3 px-3.5 py-1.5">
                <span className="w-14 shrink-0 text-xs text-secondary">命中规则</span>
                {matchedRule ? (
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <Button variant="plain" className="px-0!" onClick={() => jumpToRule(matchedRule)} title="定位生效规则">
                      <Tag tone="accent" mono>L{matchedRule.lineNumber}</Tag>
                    </Button>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs select-text" title={matchedRuleLabel ?? undefined}>
                      {matchedRuleLabel}
                    </span>
                    {matchedResource && <ResourceIssueDot status={matchedResource.status} />}
                    <Tag tone={matchedRule.source.startsWith("module:") ? "purple" : "gray"}>
                      {sanitizeRemoteText(matchedRule.source)}
                    </Tag>
                  </div>
                ) : (
                  <span className="text-body text-secondary">未命中任何显式规则，默认回退 DIRECT</span>
                )}
              </div>

              {trace.notes.map((n, idx) => (
                <div key={idx} className="flex items-center gap-2 px-3.5 py-1.5 text-xs text-orange-fg">
                  <Sparkles className="size-3 shrink-0" />
                  {sanitizeRemoteText(n)}
                </div>
              ))}

              {trace.policyChain.map((step, i) => {
                const last = i === trace.policyChain.length - 1;
                const tone = policyTone(step);
                const Icon = isRejectPolicy(step) ? Ban : isDirectPolicy(step) ? ArrowRight : Check;
                return (
                  <div
                    key={`${step}-${i}`}
                    className={cn(
                      "flex h-8 items-center gap-3 px-3.5",
                      last && { red: "bg-red/10", green: "bg-green/10", accent: "bg-selected-soft" }[tone]
                    )}
                  >
                    <span className="w-14 shrink-0 text-xs text-secondary tabular-nums">
                      {i === 0 ? "策略链路" : ""}
                    </span>
                    <span className="w-4 shrink-0 text-caption text-secondary tabular-nums">{i + 1}</span>
                    <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", last && "font-medium")}>
                      {step}
                    </span>
                    {last && (
                      <Tag tone={tone}><span className="inline-flex items-center gap-1"><Icon className="size-3" />最终出站</span></Tag>
                    )}
                  </div>
                );
              })}
            </GroupedList>
          </Section>
        )}

        {remoteRuleSets.length > 0 && (
          <Section
            title={<span className="tabular-nums">远程规则集 · {remoteRuleSets.length}</span>}
            action={
              <>
                <span className="text-caption text-secondary tabular-nums">{entryCount} 条条目</span>
                <ResourceHealthTag health={health} />
                <Button
                  variant="plain"
                  aria-expanded={expanded}
                  aria-controls={ruleSetsId}
                  icon={<ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />}
                  onClick={() => setRuleSetsOpen({ profile: profile?.name, open: !expanded })}
                >
                  {expanded ? "收起" : "展开"}
                </Button>
              </>
            }
          >
            <div id={ruleSetsId}>
              {expanded && <ExternalResourceTable items={remoteRuleSets} actions={resourceActions} label="远程规则集" />}
            </div>
          </Section>
        )}

        {/* Ruleset */}
        <Section
          title={`生效规则 · ${filteredRules.length} / ${rules.length}`}
          action={
            <SearchField
              className="w-64"
              value={ruleSearch}
              onChange={setRuleSearch}
              placeholder="过滤规则类型、域名或策略"
            />
          }
        >
          <div className="mb-2 flex flex-wrap gap-1.5" aria-label="规则类型筛选">
            {RULE_TYPES.map((value) => <Button key={value} pill active={type === value} aria-pressed={type === value}
              onClick={() => setType(value)}>{value}</Button>)}
          </div>
          <Card className="min-h-[340px] max-h-[68vh] overflow-auto">
            <div
              className={cn(
                RULE_COLUMNS,
                "thead sticky top-0 z-10 h-6 border-b border-separator text-caption font-medium text-secondary"
              )}
            >
              <span className="text-end">序号</span>
              <span className="text-end">行</span>
              <span>类型</span>
              <span>匹配内容</span>
              <span>策略</span>
              <span className="text-end">来源</span>
            </div>
            {filteredRules.length === 0 && <EmptyState title="没有匹配的规则" action={<Button onClick={clearFilters}>清除筛选</Button>} />}
            <div className="divide-y divide-separator">
              {filteredRules.map((rule) => {
                const marked = highlight?.id === rule.id && highlight.source === rule.source;
                const options = [...new Set([...(rule.options ?? []), ...(rule.noResolve ? ["no-resolve"] : [])])];
                const remote = isExternalRule(rule);
                const resource = remote ? resourcesByLine.get(rule.lineNumber) : null;
                const pattern = remote ? sanitizeRemoteUrl(resource?.displayLabel ?? rule.pattern) : sanitizeRemoteText(rule.pattern);
                return (
                  <div
                    key={`${rule.source}:${rule.id}`}
                    ref={marked ? matchedRow : undefined}
                    className={cn(RULE_COLUMNS, "min-h-7 scroll-mt-7 py-1 font-mono text-xs transition-colors hover:bg-hover",
                      marked && "bg-selected-soft outline-1 -outline-offset-1 outline-accent/40 motion-safe:animate-pulse")}
                  >
                    <span className={cn(NUM, "text-tertiary")}>#{rule.id}</span>
                    <span className={cn(NUM, "text-tertiary")}>L{rule.lineNumber}</span>
                    <span><Tag mono tone={TYPE_TONES[ruleType(rule.kind)]}>{rule.kind}</Tag></span>
                    <span className="min-w-0">
                      <span className="flex min-w-0 items-center gap-1.5"><span className="truncate" title={pattern}>{pattern}</span>
                        {resource && <ResourceIssueDot status={resource.status} />}</span>
                      {options.length > 0 && <span className="mt-0.5 flex flex-wrap gap-1">
                        {options.map((option) => <Tag key={option} mono>{sanitizeRemoteText(option)}</Tag>)}
                      </span>}
                    </span>
                    <span className="min-w-0"><Tag tone={policyTone(rule.policy)} title={sanitizeRemoteText(rule.policy)}>{sanitizeRemoteText(rule.policy)}</Tag></span>
                    <span className="min-w-0 max-w-full justify-self-end">
                      <Tag tone={rule.source.startsWith("module:") ? "purple" : "gray"}>{sanitizeRemoteText(rule.source)}</Tag>
                    </span>
                  </div>
                );
              })}
            </div>
          </Card>
        </Section>
      </div>
    </div>
  );
}
