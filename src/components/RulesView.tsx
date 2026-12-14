import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ArrowRight, Ban, Check, ChevronDown, Sparkles } from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { sanitizeInspectionText, sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { isDirectPolicy, isRejectPolicy, policyTone } from "../lib/policy";
import type {
  ExternalResourceItem,
  ExternalResourcesSnapshot,
  ProfileSummary,
  RuleEvalInput,
  RuleTraceResult,
  SurgeRule,
} from "../types/surge";
import {
  ExternalResourceTable,
  ResourceHealthTag,
  ResourceIssueDot,
  ResourceRefreshButton,
  resourceIssueTone,
  RULESET_KINDS,
  type ExternalResourceActions,
} from "./ExternalResourceUi";
import {
  Button,
  Card,
  cn,
  EmptyState,
  Field,
  GroupedList,
  PageHeader,
  SearchField,
  Section,
  Select,
  Switch,
  Tag,
  TextField,
  useToast,
} from "./ui";

interface RulesViewProps {
  profile: ProfileSummary | null;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  writeDisabled?: boolean;
  prefillHost?: string;
  prefillProcess?: string | null;
  prefillSrcIp?: string | null;
  knownSourceIps?: string[];
  onEvaluate: (input: RuleEvalInput) => Promise<RuleTraceResult>;
}

const RULE_COLUMNS =
  "grid grid-cols-[36px_40px_108px_minmax(0,1fr)_minmax(72px,100px)_minmax(64px,112px)] items-center gap-2 px-3.5";
const NUM = "text-end tabular-nums";
const RULE_TYPES = ["全部", "DOMAIN", "IP", "PROCESS", "RULE-SET", "GEOIP", "FINAL"] as const;
type RuleType = (typeof RULE_TYPES)[number];
const TYPE_TONES = {
  全部: "gray",
  DOMAIN: "teal",
  IP: "accent",
  PROCESS: "purple",
  "RULE-SET": "purple",
  GEOIP: "green",
  FINAL: "orange",
} as const;
const HISTORY_KEY = "surge.rules.testHistory";
const DEFAULT_INPUT: RuleEvalInput = { urlOrHost: "https://api.openai.com/v1/responses" };
const URL_PORTS: Record<string, number> = { "http:": 80, "https:": 443, "ftp:": 21, "ws:": 80, "wss:": 443 };

function evaluationInput(input: RuleEvalInput): RuleEvalInput {
  if (!input.protocol || !input.urlOrHost.includes("://")) return input;
  try {
    const url = new URL(input.urlOrHost);
    if (!url.hostname) return input;
    return {
      ...input,
      urlOrHost: url.hostname.replace(/^\[|\]$/g, ""),
      destPort: input.destPort ?? (url.port ? Number(url.port) : URL_PORTS[url.protocol] ?? null),
    };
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

export function RulesView({
  profile,
  externalResources,
  resourceActions,
  writeDisabled = false,
  prefillHost,
  prefillProcess,
  prefillSrcIp,
  knownSourceIps = [],
  onEvaluate,
}: RulesViewProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const showToast = useToast();
  const [input, setInput] = useState<RuleEvalInput>(() =>
    prefillHost ? { urlOrHost: prefillHost, processPath: prefillProcess, srcIp: prefillSrcIp } : DEFAULT_INPUT
  );
  const [trace, setTrace] = useState<RuleTraceResult | null>(null);
  const [history, setHistory] = useState(readHistory);
  const [advanced, setAdvanced] = useState(false);
  const [live, setLive] = useState(false);
  const [ruleSearch, setRuleSearch] = useState("");
  const [type, setType] = useState<RuleType>("全部");
  const [highlight, setHighlight] = useState<{ id: number; source: string } | null>(null);
  const matchedDesktopRow = useRef<HTMLDivElement>(null);
  const matchedMobileCard = useRef<HTMLDivElement>(null);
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
      if (remember) {
        setHistory((previous) => {
          const key = JSON.stringify(normalized);
          return [normalized, ...previous.filter((entry) => JSON.stringify(entry) !== key)].slice(0, 5);
        });
      }
    } catch (error) {
      if (request !== latestTest.current) return;
      setTrace(null);
      if (remember) showToast({ tone: "error", message: `规则测试失败 · ${sanitizeInspectionText(String(error))}` });
    }
  };

  useEffect(() => {
    try {
      sessionStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch {
      /* storage unavailable */
    }
  }, [history]);

  const lastPrefill = useRef({ host: prefillHost, process: prefillProcess, srcIp: prefillSrcIp });
  useEffect(() => {
    const changed =
      lastPrefill.current.host !== prefillHost ||
      lastPrefill.current.process !== prefillProcess ||
      lastPrefill.current.srcIp !== prefillSrcIp;
    lastPrefill.current = { host: prefillHost, process: prefillProcess, srcIp: prefillSrcIp };
    if (changed && prefillHost) {
      const next = { ...input, urlOrHost: prefillHost, processPath: prefillProcess, srcIp: prefillSrcIp ?? input.srcIp };
      setInput(next);
      if (!live) void runTest(next, false);
    } else if (profile && !live) {
      void runTest(input, false);
    }
    return () => {
      latestTest.current++;
    };
  }, [profile?.name, profile?.profileRevision, prefillHost, prefillProcess, prefillSrcIp]);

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
    const isMobile = typeof window !== "undefined" && window.innerWidth < 768;
    const target = isMobile ? matchedMobileCard.current : matchedDesktopRow.current;
    target?.scrollIntoView({ behavior: "smooth", block: "center" });
    const timer = window.setTimeout(() => setHighlight(null), 2000);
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
  const matchedRuleLabel =
    matchedRule &&
    (isExternalRule(matchedRule)
      ? [matchedRule.kind, sanitizeRemoteUrl(matchedResource?.displayLabel ?? matchedRule.pattern), sanitizeRemoteText(matchedRule.policy)].join(", ")
      : sanitizeRemoteText(matchedRule.raw));

  const rules = profile?.parsed.rules ?? [];
  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return rules.filter(
      (rule) =>
        (type === "全部" || ruleType(rule.kind) === type) &&
        (!q ||
          [isExternalRule(rule) ? `${rule.kind} ${sanitizeRemoteUrl(rule.pattern)}` : rule.raw, rule.policy, rule.source].some((part) =>
            part.toLowerCase().includes(q)
          ))
    );
  }, [rules, ruleSearch, type]);

  const clearFilters = () => {
    setRuleSearch("");
    setType("全部");
  };
  const jumpToRule = (rule: SurgeRule) => {
    if (!filteredRules.some(({ id, source }) => id === rule.id && source === rule.source)) clearFilters();
    setHighlight({ id: rule.id, source: rule.source });
  };

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="规则"
        subtitle="规则测试器与当前生效的规则列表"
        actions={
          remoteRuleSets.length > 0 && (
            <ResourceRefreshButton
              disabled={resourceActions.isAnySyncing || writeDisabled || resourceActions.writeDisabled}
              syncing={remoteRuleSets.some((item) => resourceActions.isResourceSyncing(item.id))}
              onClick={() => resourceActions.refreshByKind(RULESET_KINDS)}
            >
              更新规则集
            </ResourceRefreshButton>
          )
        }
      />

      <div className="flex-1 space-y-5 overflow-y-auto px-4 pb-6 md:px-5 lg:space-y-6 lg:px-7 lg:pb-7">
        {/* Rule tester */}
        <Section title="规则测试器">
          <Card className="space-y-3 p-3.5 md:p-4">
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                void runTest(input);
              }}
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-[minmax(0,5fr)_minmax(0,3fr)_minmax(0,3fr)_auto] lg:items-end">
                <Field label="目标 URL / 域名 / IP:端口">
                  <TextField
                    mono
                    value={input.urlOrHost}
                    onChange={(e) => change("urlOrHost", e.target.value)}
                    placeholder="例如 https://claude.ai 或 192.168.1.1:80"
                  />
                </Field>
                {isLinux ? (
                  <Field label="来源设备 IP（旁路排障高频）">
                    <TextField
                      mono
                      value={input.srcIp ?? ""}
                      onChange={(e) => change("srcIp", e.target.value)}
                      placeholder="192.168.1.50"
                    />
                  </Field>
                ) : (
                  <Field label="本地进程名或路径（可选）">
                    <TextField
                      mono
                      value={input.processPath ?? ""}
                      onChange={(e) => change("processPath", e.target.value)}
                      placeholder="例如 Telegram.exe"
                    />
                  </Field>
                )}
                <div className="grid grid-cols-2 gap-2">
                  <Field label="传输协议">
                    <Select value={input.protocol ?? ""} onChange={(e) => change("protocol", e.target.value)}>
                      <option value="">自动</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </Select>
                  </Field>
                  <Field label="目标端口">
                    <TextField
                      mono
                      type="number"
                      min={1}
                      max={65535}
                      placeholder="443"
                      value={input.destPort ?? ""}
                      onChange={(e) => change("destPort", e.target.value ? Number(e.target.value) : null)}
                    />
                  </Field>
                </div>
                <Button
                  className="w-full self-end sm:w-auto sm:justify-self-start max-md:h-11"
                  variant="primary"
                  type="submit"
                  size="md"
                  disabled={!input.urlOrHost.trim()}
                >
                  测试规则
                </Button>
              </div>

              {isLinux && knownSourceIps.length > 0 && (
                <div className="flex items-center gap-1.5 overflow-x-auto py-0.5 text-caption scrollbar-none">
                  <span className="shrink-0 text-secondary">快速选择来源 IP</span>
                  {knownSourceIps.slice(0, 8).map((ip) => (
                    <Button
                      key={ip}
                      pill
                      active={input.srcIp === ip}
                      className="shrink-0 font-mono max-md:min-h-11"
                      onClick={() => change("srcIp", input.srcIp === ip ? null : ip)}
                    >
                      {ip}
                    </Button>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3">
                <Button
                  variant="plain"
                  aria-expanded={advanced}
                  onClick={() => setAdvanced(!advanced)}
                  icon={<ChevronDown className={cn("size-3.5 transition-transform", advanced && "rotate-180")} />}
                >
                  高级条件
                </Button>
                <span className="flex items-center gap-2 text-xs text-secondary">
                  <Switch checked={live} label="实时匹配" onChange={() => setLive(!live)} /> 实时匹配
                </span>
              </div>

              {advanced && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label="解析 IP（可选）">
                    <TextField
                      mono
                      value={input.resolvedIp ?? ""}
                      onChange={(e) => change("resolvedIp", e.target.value)}
                      placeholder="10.0.0.5"
                    />
                  </Field>
                  {isLinux ? (
                    <Field label="本地进程名/路径（仅适用本机流量，转发流量无远端进程名）">
                      <TextField
                        mono
                        value={input.processPath ?? ""}
                        onChange={(e) => change("processPath", e.target.value)}
                        placeholder="curl / sing-box"
                      />
                    </Field>
                  ) : (
                    <Field label="源 IP（可选）">
                      <TextField
                        mono
                        value={input.srcIp ?? ""}
                        onChange={(e) => change("srcIp", e.target.value)}
                        placeholder="192.168.1.10"
                      />
                    </Field>
                  )}
                </div>
              )}
            </form>

            {history.length > 0 && (
              <div className="flex min-w-0 items-center gap-1.5 overflow-x-auto py-0.5 text-caption scrollbar-none md:flex-wrap md:overflow-visible">
                <span className="shrink-0 text-secondary">最近测试</span>
                {history.map((entry, index) => (
                  <Button
                    key={index}
                    pill
                    className="max-w-56 shrink-0 max-md:min-h-11"
                    onClick={() => {
                      if (live) replayed.current = entry;
                      setInput(entry);
                      if (entry.resolvedIp || (isLinux && entry.processPath) || (!isLinux && entry.srcIp)) setAdvanced(true);
                      void runTest(entry);
                    }}
                    title={sanitizeInspectionText(entry.urlOrHost)}
                  >
                    <span className="truncate font-mono">{sanitizeInspectionText(entry.urlOrHost)}</span>
                  </Button>
                ))}
              </div>
            )}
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
              <div className="flex min-h-10 flex-wrap items-center gap-2 px-3.5 py-2">
                <span className="w-14 shrink-0 text-xs text-secondary">命中规则</span>
                {matchedRule ? (
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <Button variant="plain" className="px-0!" onClick={() => jumpToRule(matchedRule)} title="定位生效规则">
                      <Tag tone="accent" mono>L{matchedRule.lineNumber}</Tag>
                    </Button>
                    <span className="min-w-0 flex-1 font-mono text-xs break-all select-text md:truncate" title={matchedRuleLabel ?? undefined}>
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
                      "flex min-h-9 items-center gap-3 px-3.5 py-1",
                      last && { red: "bg-red/10", green: "bg-green/10", accent: "bg-selected-soft" }[tone]
                    )}
                  >
                    <span className="w-14 shrink-0 text-xs text-secondary tabular-nums">{i === 0 ? "策略链路" : ""}</span>
                    <span className="w-4 shrink-0 text-caption text-secondary tabular-nums">{i + 1}</span>
                    <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", last && "font-medium")}>{step}</span>
                    {last && (
                      <Tag tone={tone}>
                        <span className="inline-flex items-center gap-1">
                          <Icon className="size-3" />
                          最终出站
                        </span>
                      </Tag>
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

        {/* Active rules */}
        <Section
          title={`生效规则 · ${filteredRules.length} / ${rules.length}`}
          action={
            <SearchField
              className="hidden w-64 md:flex"
              value={ruleSearch}
              onChange={setRuleSearch}
              placeholder="过滤规则类型、域名或策略"
            />
          }
        >
          <div className="mb-2 space-y-2">
            <SearchField
              className="w-full md:hidden"
              value={ruleSearch}
              onChange={setRuleSearch}
              placeholder="过滤规则类型、域名或策略"
            />
            <div className="flex items-center gap-1.5 overflow-x-auto py-0.5 scrollbar-none md:flex-wrap md:overflow-visible" aria-label="规则类型筛选">
              {RULE_TYPES.map((value) => (
                <Button
                  key={value}
                  pill
                  active={type === value}
                  aria-pressed={type === value}
                  className="shrink-0 max-md:min-h-11"
                  onClick={() => setType(value)}
                >
                  {value}
                </Button>
              ))}
            </div>
          </div>

          {/* Desktop 6-column table */}
          <Card className="hidden max-h-[68vh] min-h-[340px] overflow-auto md:block">
            <div className={cn(RULE_COLUMNS, "thead sticky top-0 z-10 h-6 border-b border-separator text-caption font-medium text-secondary")}>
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
                    ref={marked ? matchedDesktopRow : undefined}
                    className={cn(
                      RULE_COLUMNS,
                      "min-h-7 scroll-mt-7 py-1 font-mono text-xs transition-colors hover:bg-hover",
                      marked && "bg-selected-soft outline-1 -outline-offset-1 outline-accent/40 motion-safe:animate-pulse"
                    )}
                  >
                    <span className={cn(NUM, "text-tertiary")}>#{rule.id}</span>
                    <span className={cn(NUM, "text-tertiary")}>L{rule.lineNumber}</span>
                    <span><Tag mono tone={TYPE_TONES[ruleType(rule.kind)]}>{rule.kind}</Tag></span>
                    <span className="min-w-0">
                      <span className="flex min-w-0 items-center gap-1.5">
                        <span className="truncate" title={pattern}>{pattern}</span>
                        {resource && <ResourceIssueDot status={resource.status} />}
                      </span>
                      {options.length > 0 && (
                        <span className="mt-0.5 flex flex-wrap gap-1">
                          {options.map((option) => (
                            <Tag key={option} mono>{sanitizeRemoteText(option)}</Tag>
                          ))}
                        </span>
                      )}
                    </span>
                    <span className="min-w-0">
                      <Tag tone={policyTone(rule.policy)} title={sanitizeRemoteText(rule.policy)}>
                        {sanitizeRemoteText(rule.policy)}
                      </Tag>
                    </span>
                    <span className="min-w-0 max-w-full justify-self-end">
                      <Tag tone={rule.source.startsWith("module:") ? "purple" : "gray"}>{sanitizeRemoteText(rule.source)}</Tag>
                    </span>
                  </div>
                );
              })}
            </div>
          </Card>

          {/* Mobile 3-line rule cards */}
          <div className="space-y-2 md:hidden">
            {filteredRules.length === 0 ? (
              <Card>
                <EmptyState title="没有匹配的规则" action={<Button onClick={clearFilters}>清除筛选</Button>} />
              </Card>
            ) : (
              filteredRules.map((rule) => {
                const marked = highlight?.id === rule.id && highlight.source === rule.source;
                const options = [...new Set([...(rule.options ?? []), ...(rule.noResolve ? ["no-resolve"] : [])])];
                const remote = isExternalRule(rule);
                const resource = remote ? resourcesByLine.get(rule.lineNumber) : null;
                const pattern = remote ? sanitizeRemoteUrl(resource?.displayLabel ?? rule.pattern) : sanitizeRemoteText(rule.pattern);
                return (
                  <div
                    key={`${rule.source}:${rule.id}`}
                    ref={marked ? matchedMobileCard : undefined}
                    className={cn(
                      "space-y-1.5 rounded-xl border border-outline bg-surface p-3 text-xs shadow-card transition-colors",
                      marked && "border-accent bg-selected-soft motion-safe:animate-pulse"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5 font-mono text-caption text-tertiary tabular-nums">
                        <span>#{rule.id}</span>
                        <span>·</span>
                        <span>L{rule.lineNumber}</span>
                        <Tag mono tone={TYPE_TONES[ruleType(rule.kind)]}>{rule.kind}</Tag>
                      </div>
                      <Tag tone={policyTone(rule.policy)}>{sanitizeRemoteText(rule.policy)}</Tag>
                    </div>
                    <div className="flex items-center gap-1.5 font-mono text-xs break-all text-primary">
                      <span className="min-w-0 flex-1">{pattern || "—"}</span>
                      {resource && <ResourceIssueDot status={resource.status} />}
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex flex-wrap gap-1">
                        {options.map((option) => (
                          <Tag key={option} mono>{sanitizeRemoteText(option)}</Tag>
                        ))}
                      </div>
                      <Tag tone={rule.source.startsWith("module:") ? "purple" : "gray"}>
                        {sanitizeRemoteText(rule.source)}
                      </Tag>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </Section>
      </div>
    </div>
  );
}
