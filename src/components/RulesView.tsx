import { useEffect, useMemo, useState } from "react";
import { Check, Sparkles } from "lucide-react";
import type { ProfileSummary, RuleEvalInput, RuleTraceResult } from "../types/surge";
import { isReject } from "../lib/policy";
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
  prefillHost?: string;
  prefillProcess?: string | null;
  onEvaluate: (input: RuleEvalInput) => Promise<RuleTraceResult>;
}

const RULE_COLUMNS =
  "grid grid-cols-[44px_48px_128px_minmax(140px,1fr)_100px_minmax(80px,140px)] items-center gap-3 px-3.5";
const NUM = "text-end tabular-nums";

export function RulesView({ profile, prefillHost, prefillProcess, onEvaluate }: RulesViewProps) {
  const [urlOrHost, setUrlOrHost] = useState(prefillHost || "https://api.openai.com/v1/responses");
  const [processPath, setProcessPath] = useState(prefillProcess ?? "");
  const [resolvedIp, setResolvedIp] = useState("");
  const [trace, setTrace] = useState<RuleTraceResult | null>(null);
  const [ruleSearch, setRuleSearch] = useState("");

  useEffect(() => {
    if (prefillHost) {
      setUrlOrHost(prefillHost);
      setProcessPath(prefillProcess ?? "");
    }
  }, [prefillHost, prefillProcess]);

  const runTest = async () => {
    if (!urlOrHost.trim()) return;
    const res = await onEvaluate({
      urlOrHost,
      processPath: processPath.trim() ? processPath.trim() : null,
      resolvedIp: resolvedIp.trim() ? resolvedIp.trim() : null,
    });
    setTrace(res);
  };

  useEffect(() => {
    void runTest();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.name, prefillHost]);

  const rules = profile?.parsed.rules ?? [];
  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    if (!q) return rules;
    return rules.filter(
      (r) =>
        r.raw.toLowerCase().includes(q) ||
        r.policy.toLowerCase().includes(q) ||
        r.source.toLowerCase().includes(q)
    );
  }, [rules, ruleSearch]);

  const onEnter = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") void runTest();
  };

  return (
    <div className="flex h-full flex-col">
      <PageHeader title="规则" subtitle="规则测试器与当前生效的规则列表" />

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
            <Button variant="primary" size="md" onClick={runTest}>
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
                {trace.matchedRule ? (
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <Tag tone="accent" mono>
                      L{trace.matchedRule.lineNumber}
                    </Tag>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs select-text">
                      {trace.matchedRule.raw}
                    </span>
                    <Tag tone={trace.matchedRule.source.startsWith("module:") ? "purple" : "gray"}>
                      {trace.matchedRule.source}
                    </Tag>
                  </div>
                ) : (
                  <span className="text-body text-secondary">未命中任何显式规则，默认回退 DIRECT</span>
                )}
              </div>

              {trace.notes.map((n, idx) => (
                <div key={idx} className="flex items-center gap-2 px-3.5 py-1.5 text-xs text-orange">
                  <Sparkles className="size-3 shrink-0" />
                  {n}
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
                return (
                  <div
                    key={rule.id}
                    className={cn(RULE_COLUMNS, "min-h-7 py-1 font-mono text-xs transition-colors duration-120 hover:bg-hover active:bg-pressed")}
                  >
                    <span className={cn(NUM, "text-tertiary")}>#{rule.id}</span>
                    <span className={cn(NUM, "text-tertiary")}>L{rule.lineNumber}</span>
                    <span className="truncate text-secondary">{rule.kind}</span>
                    <span className="truncate" title={rule.pattern}>
                      {rule.pattern}
                    </span>
                    <span className={cn("truncate", policyTone)}>{rule.policy}</span>
                    <span className="justify-self-end">
                      <Tag tone={rule.source.startsWith("module:") ? "purple" : "gray"}>{rule.source}</Tag>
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
