import { useState } from "react";
import { ArrowRight, Ban, Check, Layers, Loader2, Zap } from "lucide-react";
import { formatProtocolLabel } from "../lib/format";
import { isReject } from "../lib/policy";
import type { ProfileSummary, RuntimeStatus } from "../types/surge";
import { Button, cn, EmptyState, GroupedList, PageHeader, Section, Tag } from "./ui";

interface PoliciesViewProps {
  profile: ProfileSummary | null;
  status: RuntimeStatus;
  nodeDelaysMs: Record<string, number | null>;
  onSelectPolicy: (groupName: string, policyName: string) => Promise<void>;
  onTestGroup: (groupName: string) => Promise<void>;
}

export function PoliciesView({
  profile,
  status,
  nodeDelaysMs,
  onSelectPolicy,
  onTestGroup,
}: PoliciesViewProps) {
  const [testingGroup, setTestingGroup] = useState<string | null>(null);

  if (!profile) {
    return (
      <div className="flex h-full flex-col">
        <PageHeader title="策略组" />
        <EmptyState title="正在加载策略配置…" />
      </div>
    );
  }

  const groupNames = new Set(profile.parsed.proxyGroups.map((g) => g.name));
  const nodeProtoLookup = new Map<string, string>();
  for (const n of profile.parsed.proxies) {
    nodeProtoLookup.set(n.name, formatProtocolLabel(n.protocol));
  }
  for (const g of profile.parsed.proxyGroups) {
    nodeProtoLookup.set(g.name, `策略组 · ${g.kind.toUpperCase()}`);
  }
  nodeProtoLookup.set("DIRECT", "直连出站");
  nodeProtoLookup.set("REJECT", "拒绝连接");

  const handleTest = async (groupName: string) => {
    setTestingGroup(groupName);
    try {
      await onTestGroup(groupName);
    } finally {
      setTestingGroup(null);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <PageHeader title="策略组" subtitle="点击策略即可热切换出站落点" />

      <div className="flex-1 space-y-6 overflow-y-auto px-7 pb-7">
        {profile.parsed.proxyGroups.map((group) => {
          const currentChoice = status.selectedPolicies[group.name] ?? group.proxies[0] ?? "DIRECT";
          const isTesting = testingGroup === group.name;

          return (
            <section key={group.name}>
              {/* SGMPanelView-style header row */}
              <div className="mb-2.5 flex min-h-8 items-center justify-between gap-3 border-b border-separator pb-1.5">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate text-body font-semibold text-primary">{group.name}</span>
                  <Tag mono>{group.kind}</Tag>
                  <span className="min-w-0 truncate text-xs text-secondary">
                    当前 <span className="font-mono text-primary">{currentChoice}</span>
                  </span>
                </div>
                <Button
                  variant="plain"
                  onClick={() => handleTest(group.name)}
                  disabled={isTesting}
                  icon={
                    isTesting ? (
                      <Loader2 className="size-3.5 animate-spin" />
                    ) : (
                      <Zap className="size-3.5" />
                    )
                  }
                >
                  测试延迟
                </Button>
              </div>

              <div className="grid grid-cols-2 gap-2 lg:grid-cols-3 xl:grid-cols-4">
                {group.proxies.map((member) => {
                  const selected = currentChoice === member;
                  return (
                    <button
                      key={member}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => onSelectPolicy(group.name, member)}
                      className={cn(
                        // SGMProxyTile: ActivityCardBackground + ActivityButtonBorder, hover/pressed overlays,
                        // selected = 1.5px system-accent ring + checkmark.
                        "flex items-center gap-2.5 rounded-xl border bg-surface px-3 py-2 text-left shadow-card transition-colors duration-120 hover:bg-hover active:bg-pressed",
                        selected ? "border-transparent ring-[1.5px] ring-accent" : "border-outline"
                      )}
                    >
                      <PolicyGlyph name={member} isGroup={groupNames.has(member)} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-body leading-tight font-medium text-label">{member}</div>
                        <div className="mt-0.5 truncate text-caption leading-tight text-secondary">
                          {nodeProtoLookup.get(member) ?? "策略"}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5 text-caption">
                        {selected && (
                          <Check className="size-3.5 shrink-0 text-accent" strokeWidth={2.75} aria-label="已选中" />
                        )}
                        <Latency delay={nodeDelaysMs[member]} />
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          );
        })}

        <Section title={`节点清单 · ${profile.parsed.proxies.length}`}>
          <GroupedList>
            <div className="thead grid h-6 grid-cols-[88px_minmax(0,1fr)_minmax(0,auto)_40px] items-center gap-x-3 px-3.5 text-caption font-medium text-secondary">
              <span>协议</span>
              <span>名称</span>
              <span className="text-end">服务器</span>
              <span className="text-end">行</span>
            </div>
            {profile.parsed.proxies.map((node) => (
              <div
                key={node.name}
                className="grid min-h-8 grid-cols-[88px_minmax(0,1fr)_minmax(0,auto)_40px] items-center gap-x-3 px-3.5 py-1"
              >
                <span>
                  <Tag>{formatProtocolLabel(node.protocol)}</Tag>
                </span>
                <span className="truncate text-body text-label">{node.name}</span>
                <span className="truncate text-end font-mono text-xs text-secondary tabular-nums">
                  {node.server}:{node.port}
                </span>
                <span className="text-end font-mono text-xs text-tertiary tabular-nums">L{node.lineNumber}</span>
              </div>
            ))}
          </GroupedList>
        </Section>
      </div>
    </div>
  );
}

/** 2-letter initials of a node name ("HK-01" → "HK"). */
function initials(name: string): string {
  const chars = Array.from(name.replace(/[^\p{L}\p{N}]/gu, ""));
  return chars.slice(0, 2).join("").toUpperCase() || "··";
}

/** Leading 20px rounded-square image slot of a proxy tile: glyph by kind, initials for nodes. */
function PolicyGlyph({ name, isGroup }: { name: string; isGroup: boolean }) {
  const upper = name.toUpperCase();
  let content: React.ReactNode;
  let tone = "bg-control text-secondary";

  if (upper === "DIRECT") {
    content = <ArrowRight className="size-3" strokeWidth={2.5} />;
    tone = "bg-green/15 text-green";
  } else if (isReject(name)) {
    content = <Ban className="size-3" strokeWidth={2.5} />;
    tone = "bg-red/15 text-red";
  } else if (isGroup) {
    content = <Layers className="size-3" strokeWidth={2.25} />;
    tone = "bg-purple/15 text-purple";
  } else {
    content = <span className="text-[9px] leading-none font-semibold tracking-tight">{initials(name)}</span>;
  }

  return (
    <span
      aria-hidden="true"
      className={cn("flex size-5 shrink-0 items-center justify-center rounded-[5px]", tone)}
    >
      {content}
    </span>
  );
}

function Latency({ delay }: { delay: number | null | undefined }) {
  if (delay === undefined) return <span className="text-tertiary">—</span>;
  if (delay === null) return <span className="font-medium text-red">超时</span>;
  const color = delay < 120 ? "text-green" : delay < 260 ? "text-orange" : "text-red";
  return <span className={cn("font-medium tabular-nums", color)}>{delay} ms</span>;
}
