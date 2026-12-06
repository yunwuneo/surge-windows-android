import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Sparkles } from "lucide-react";
import type { ExternalResourceItem, ExternalResourcesSnapshot, ProfileSummary, RuleEvalInput, RuleTraceResult, SurgeRule } from "../types/surge";
import { sanitizeRemoteText, sanitizeRemoteUrl } from "../lib/format";
import { isReject } from "../lib/policy";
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
  TextField,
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

function isExternalRule(rule: SurgeRule) {
  const kind = rule.kind.toUpperCase();
  return kind === "DOMAIN-SET" || (kind === "RULE-SET" && rule.pattern.trim().toUpperCase() !== "LAN");
}

export function RulesView({ profile, externalResources, resourceActions, prefillHost, prefillProcess, onEvaluate }: RulesViewProps) {
  const [urlOrHost, setUrlOrHost] = useState(prefillHost || "https://api.openai.com/v1/responses");
  const [processPath, setProcessPath] = useState(prefillProcess ?? "");
  const [resolvedIp, setResolvedIp] = useState("");
  const [trace, setTrace] = useState<RuleTraceResult | null>(null);
  const latestTest = useRef(0);
  const lastPrefill = useRef({ host: prefillHost, process: prefillProcess });
  const [ruleSearch, setRuleSearch] = useState("");
  const [ruleSetsOpen, setRuleSetsOpen] = useState<{ profile: string | undefined; open: boolean }>();
  const ruleSetsId = useId();

  const runTest = async (host = urlOrHost, process = processPath) => {
    const request = ++latestTest.current;
    if (!host.trim()) return;
    try {
      const res = await onEvaluate({
        urlOrHost: host,
        processPath: process.trim() || null,
        resolvedIp: resolvedIp.trim() || null,
      });
      if (request === latestTest.current) setTrace(res);
    } catch {
      if (request === latestTest.current) setTrace(null);
    }
  };

  useEffect(() => {
    const prefillChanged = lastPrefill.current.host !== prefillHost || lastPrefill.current.process !== prefillProcess;
    lastPrefill.current = { host: prefillHost, process: prefillProcess };
    if (prefillChanged && prefillHost) {
      setUrlOrHost(prefillHost);
      setProcessPath(prefillProcess ?? "");
      void runTest(prefillHost, prefillProcess ?? "");
    } else if (profile) {
      void runTest();
    }
    // Run after configuration changes or navigation from Requests, and keep explicit tests on demand.
  }, [profile?.name, profile?.profileRevision, prefillHost, prefillProcess]);

  const { remoteRuleSets, resourcesByLine, health, entryCount } = useMemo(() => {
    const remoteRuleSets = externalResources.items.filter((item) => item.kind !== "policy-path");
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
    if (!q) return rules;
    return rules.filter(
      (r) =>
        (isExternalRule(r) ? `${r.kind} ${sanitizeRemoteUrl(r.pattern)}` : r.raw).toLowerCase().includes(q) ||
        r.policy.toLowerCase().includes(q) ||
        r.source.toLowerCase().includes(q)
    );
  }, [rules, ruleSearch]);

  const onEnter = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") void runTest();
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
          <Card className="grid grid-cols-[minmax(0,5fr)_minmax(0,4fr)_minmax(0,3fr)_auto] items-end gap-3 p-4">
            <Field label="目标 URL / 域名 / IP:端口">
              <TextField
                mono
                value={urlOrHost}
                onChange={(e) => setUrlOrHost(e.target.value)}
                onKeyDown={onEnter}
                placeholder="例如 https://claude.ai 或 192.168.1.1:80"
              />
            </Field>
            <Field label="本地进程名或路径（可选）">
              <TextField
                mono
                value={processPath}
                onChange={(e) => setProcessPath(e.target.value)}
                onKeyDown={onEnter}
                placeholder="例如 Telegram.exe"
              />
            </Field>
            <Field label="解析 IP（可选）">
              <TextField
                mono
                value={resolvedIp}
                onChange={(e) => setResolvedIp(e.target.value)}
                onKeyDown={onEnter}
                placeholder="10.0.0.5"
              />
            </Field>
            <Button variant="primary" size="md" onClick={() => void runTest()}>
              测试
            </Button>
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
                    <Tag tone="accent" mono>
                      L{matchedRule.lineNumber}
                    </Tag>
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
                <div key={idx} className="flex items-center gap-2 px-3.5 py-1.5 text-xs text-orange">
                  <Sparkles className="size-3 shrink-0" />
                  {sanitizeRemoteText(n)}
                </div>
              ))}

              {trace.policyChain.map((step, i) => {
                const last = i === trace.policyChain.length - 1;
                return (
                  <div
                    key={`${step}-${i}`}
                    className={cn(
                      "flex h-8 items-center gap-3 px-3.5",
                      last && "bg-green/10"
                    )}
                  >
                    <span className="w-14 shrink-0 text-xs text-secondary tabular-nums">
                      {i === 0 ? "策略链路" : ""}
                    </span>
                    <span className="w-4 shrink-0 text-caption text-secondary tabular-nums">{i + 1}</span>
                    <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", last && "font-medium text-green")}>
                      {step}
                    </span>
                    {last && (
                      <span className="flex items-center gap-1 text-caption text-green">
                        <Check className="size-3" strokeWidth={2.5} />
                        最终出站
                      </span>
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
          <Card className="max-h-[480px] overflow-y-auto">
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
            <div className="divide-y divide-separator">
              {filteredRules.map((rule) => {
                // colour only for a semantic state: REJECT is red, every other policy stays neutral
                const policyTone = isReject(rule.policy) ? "text-red" : "text-label";
                const remote = isExternalRule(rule);
                const resource = remote ? resourcesByLine.get(rule.lineNumber) : null;
                const pattern = remote ? sanitizeRemoteUrl(resource?.displayLabel ?? rule.pattern) : sanitizeRemoteText(rule.pattern);
                return (
                  <div
                    key={rule.id}
                    className={cn(RULE_COLUMNS, "min-h-7 py-1 font-mono text-xs transition-colors duration-120 hover:bg-hover active:bg-pressed")}
                  >
                    <span className={cn(NUM, "text-tertiary")}>#{rule.id}</span>
                    <span className={cn(NUM, "text-tertiary")}>L{rule.lineNumber}</span>
                    <span className="truncate text-secondary">{rule.kind}</span>
                    <span className="flex min-w-0 items-center gap-1.5">
                      <span className="truncate" title={pattern}>{pattern}</span>
                      {resource && <ResourceIssueDot status={resource.status} />}
                    </span>
                    <span className={cn("truncate", policyTone)}>{sanitizeRemoteText(rule.policy)}</span>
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
